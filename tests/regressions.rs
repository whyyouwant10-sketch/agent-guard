use agent_guard::{
    evaluate, invalid_decision, parse_policy, parse_request, AuditConfig, CommandRequest, Defaults,
    ExecutableRule, NetworkRule, Outcome, PathRule, Policy, Sandbox,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use tempfile::tempdir;

fn policy(root: &Path, audit: &Path) -> Policy {
    Policy {
        version: "0.1".to_string(),
        defaults: Defaults {
            executable: "deny".to_string(),
            filesystem: "deny".to_string(),
            network: "deny".to_string(),
            environment: "deny".to_string(),
            shell: "deny".to_string(),
            on_audit_error: "deny".to_string(),
        },
        sandbox: Sandbox {
            root: root.to_string_lossy().into_owned(),
            allow_cwd: Some(vec![".".to_string(), "src".to_string()]),
            follow_symlinks: false,
        },
        executables: vec![ExecutableRule {
            id: "cat".to_string(),
            path: "/bin/cat".to_string(),
            argv: Vec::new(),
        }],
        paths: vec![PathRule {
            id: "source-read".to_string(),
            operation: "read".to_string(),
            prefix: "src".to_string(),
        }],
        network: Vec::new(),
        audit: AuditConfig {
            path: audit.to_string_lossy().into_owned(),
            include_arguments: false,
            hash_arguments: true,
            sync: true,
        },
    }
}

fn request(argv: &[&str]) -> CommandRequest {
    CommandRequest {
        request_id: Some("req-test".to_string()),
        argv: argv.iter().map(|value| (*value).to_string()).collect(),
        cwd: None,
        env: BTreeMap::new(),
        shell: false,
        source: Some("regression".to_string()),
        syntax_error: None,
    }
}

fn codes(decision: &agent_guard::Decision) -> Vec<&str> {
    decision
        .reasons
        .iter()
        .map(|reason| reason.code.as_str())
        .collect()
}

fn assert_denied_with(decision: &agent_guard::Decision, expected: &str) {
    assert!(matches!(decision.outcome, Outcome::Deny), "{decision:?}");
    assert!(codes(decision).contains(&expected), "{decision:?}");
}

fn create_source_tree(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
}

#[test]
fn deny_by_default_rejects_unlisted_capabilities() {
    let dir = tempdir().unwrap();
    create_source_tree(dir.path());
    let audit = dir.path().join("events.jsonl");
    let mut p = policy(dir.path(), &audit);
    p.executables.clear();
    p.paths.clear();

    let mut denied = request(&["/bin/cat", "src/main.rs"]);
    denied.shell = true;
    denied
        .env
        .insert("PATH".to_string(), "/tmp/unsafe".to_string());
    let decision = evaluate(&p, "policy-digest", denied);

    assert_denied_with(&decision, "executable_not_allowlisted");
    assert!(codes(&decision).contains(&"path_not_allowlisted"));
    assert!(codes(&decision).contains(&"shell_not_allowed"));
    assert!(codes(&decision).contains(&"environment_not_allowlisted"));
    assert!(!decision.simulation.would_execute);
}

#[test]
fn toml_and_json_policies_parse_with_the_same_schema() {
    let dir = tempdir().unwrap();
    let p = policy(dir.path(), &dir.path().join("events.jsonl"));
    let toml = format!(
        r#"version = "0.1"

[defaults]
executable = "deny"
filesystem = "deny"
network = "deny"
environment = "deny"
shell = "deny"
on_audit_error = "deny"

[sandbox]
root = {root:?}
allow_cwd = [".", "src"]
follow_symlinks = false

[[executables]]
id = "cat"
path = "/bin/cat"

[[paths]]
id = "source-read"
operation = "read"
prefix = "src"

[audit]
path = {audit:?}
include_arguments = false
hash_arguments = true
sync = true
"#,
        root = p.sandbox.root,
        audit = p.audit.path
    );
    let (from_toml, toml_digest) =
        parse_policy(toml.as_bytes(), Some(Path::new("policy.toml"))).unwrap();
    let json_bytes = serde_json::to_vec(&p).unwrap();
    let (from_json, json_digest) =
        parse_policy(&json_bytes, Some(Path::new("policy.json"))).unwrap();

    assert_eq!(from_toml.version, from_json.version);
    assert_eq!(from_toml.sandbox.root, from_json.sandbox.root);
    assert_eq!(
        serde_json::to_value(&from_toml.executables).unwrap(),
        serde_json::to_value(&from_json.executables).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&from_toml.paths).unwrap(),
        serde_json::to_value(&from_json.paths).unwrap()
    );
    assert_ne!(toml_digest, json_digest);
}

#[test]
fn executable_path_network_environment_and_cwd_rules_are_independent() {
    let dir = tempdir().unwrap();
    create_source_tree(dir.path());
    let audit = dir.path().join("events.jsonl");
    let p = policy(dir.path(), &audit);

    let allowed = evaluate(&p, "digest", request(&["/bin/cat", "src/main.rs"]));
    assert!(matches!(allowed.outcome, Outcome::Allow), "{allowed:?}");
    assert_eq!(allowed.simulation.filesystem[0].path, "src/main.rs");

    let wrong_executable = evaluate(&p, "digest", request(&["/bin/echo"]));
    assert_denied_with(&wrong_executable, "executable_not_allowlisted");

    let outside = evaluate(&p, "digest", request(&["/bin/cat", "/etc/passwd"]));
    assert_denied_with(&outside, "path_outside_sandbox");

    let mut env_request = request(&["/bin/cat"]);
    env_request.env.insert("LANG".to_string(), "C".to_string());
    let env_denied = evaluate(&p, "digest", env_request);
    assert_denied_with(&env_denied, "environment_not_allowlisted");

    let mut cwd_request = request(&["/bin/cat"]);
    cwd_request.cwd = Some("tests".to_string());
    let mut cwd_policy = p.clone();
    cwd_policy.sandbox.allow_cwd = Some(vec!["src".to_string()]);
    let cwd_denied = evaluate(&cwd_policy, "digest", cwd_request);
    assert_denied_with(&cwd_denied, "cwd_not_allowlisted");
}

#[test]
fn network_rules_match_exact_host_port_and_protocol_without_io() {
    let dir = tempdir().unwrap();
    let curl = dir.path().join("curl");
    fs::write(&curl, "placeholder executable").unwrap();
    let audit = dir.path().join("events.jsonl");
    let mut p = policy(dir.path(), &audit);
    p.executables.push(ExecutableRule {
        id: "curl".to_string(),
        path: curl.to_string_lossy().into_owned(),
        argv: Vec::new(),
    });
    p.network.push(NetworkRule {
        id: "docs".to_string(),
        host: "docs.example.test".to_string(),
        ports: vec![443],
        protocols: vec!["https".to_string()],
    });

    let allowed = evaluate(
        &p,
        "digest",
        request(&[curl.to_str().unwrap(), "https://docs.example.test/manual"]),
    );
    assert!(matches!(allowed.outcome, Outcome::Allow), "{allowed:?}");
    assert_eq!(allowed.simulation.network[0].host, "docs.example.test");
    assert_eq!(allowed.simulation.network[0].port, 443);

    let subdomain = evaluate(
        &p,
        "digest",
        request(&[
            curl.to_str().unwrap(),
            "https://sub.docs.example.test/manual",
        ]),
    );
    assert_denied_with(&subdomain, "network_not_allowlisted");

    let wrong_port = evaluate(
        &p,
        "digest",
        request(&[
            curl.to_str().unwrap(),
            "https://docs.example.test:8443/manual",
        ]),
    );
    assert_denied_with(&wrong_port, "network_not_allowlisted");
}

#[test]
fn shell_syntax_is_rejected_but_quoted_argv_remains_literal() {
    let dir = tempdir().unwrap();
    create_source_tree(dir.path());
    let p = policy(dir.path(), &dir.path().join("events.jsonl"));

    let shell_request =
        parse_request(br#"{"request_id":"req-shell","command":"/bin/cat src/main.rs | /bin/cat"}"#)
            .unwrap();
    let rejected = evaluate(&p, "digest", shell_request);
    assert_denied_with(&rejected, "shell_syntax_not_allowed");

    let quoted = parse_request(br#"{"command":"/bin/cat 'src/main.rs'"}"#).unwrap();
    let allowed = evaluate(&p, "digest", quoted);
    assert!(matches!(allowed.outcome, Outcome::Allow), "{allowed:?}");
    assert_eq!(allowed.simulation.argv, vec!["/bin/cat", "src/main.rs"]);
}

#[test]
fn relative_paths_are_normalized_and_component_aware() {
    let dir = tempdir().unwrap();
    create_source_tree(dir.path());
    fs::create_dir_all(dir.path().join("src-old")).unwrap();
    fs::write(dir.path().join("src-old/main.rs"), "old").unwrap();
    let p = policy(dir.path(), &dir.path().join("events.jsonl"));

    let mut normalized = request(&["/bin/cat", "./src/../src/main.rs"]);
    normalized.cwd = Some("src/..".to_string());
    let allowed = evaluate(&p, "digest", normalized);
    assert!(matches!(allowed.outcome, Outcome::Allow), "{allowed:?}");
    assert_eq!(allowed.simulation.filesystem[0].path, "src/main.rs");

    let relative_executable = evaluate(&p, "digest", request(&["cat", "src/main.rs"]));
    assert_denied_with(&relative_executable, "relative_executable");

    let sibling_prefix = evaluate(&p, "digest", request(&["/bin/cat", "src-old/main.rs"]));
    assert_denied_with(&sibling_prefix, "path_not_allowlisted");

    let mut escaped_cwd = request(&["/bin/cat"]);
    escaped_cwd.cwd = Some("../outside".to_string());
    let cwd_denied = evaluate(&p, "digest", escaped_cwd);
    assert_denied_with(&cwd_denied, "cwd_outside_sandbox");
}

#[test]
fn evaluation_is_a_dry_run_and_does_not_spawn_an_allowlisted_program() {
    let dir = tempdir().unwrap();
    let marker = dir.path().join("marker.sh");
    let ran_marker = dir.path().join("ran");
    fs::write(
        &marker,
        format!("#!/bin/sh\nprintf ran > {}\n", ran_marker.display()),
    )
    .unwrap();
    let audit = dir.path().join("events.jsonl");
    let mut p = policy(dir.path(), &audit);
    p.executables[0].path = marker.to_string_lossy().into_owned();
    p.executables[0].id = "marker".to_string();
    let before = fs::read(&marker).unwrap();

    let decision = evaluate(&p, "digest", request(&[marker.to_str().unwrap()]));

    assert!(matches!(decision.outcome, Outcome::Allow), "{decision:?}");
    assert!(!decision.simulation.would_execute);
    assert_eq!(fs::read(&marker).unwrap(), before);
    assert!(!ran_marker.exists());
}

#[test]
fn jsonl_audit_appends_complete_lines_under_concurrency() {
    let dir = tempdir().unwrap();
    let audit = dir.path().join("events.jsonl");
    let p = Arc::new(policy(dir.path(), &audit));
    let start = Arc::new(Barrier::new(12));
    let mut handles = Vec::new();
    for index in 0..12 {
        let p = Arc::clone(&p);
        let start = Arc::clone(&start);
        handles.push(thread::spawn(move || {
            start.wait();
            let mut request = request(&["/bin/cat"]);
            request.request_id = Some(format!("req-{index}"));
            evaluate(&p, "digest", request)
        }));
    }
    for handle in handles {
        let decision = handle.join().unwrap();
        assert!(matches!(decision.outcome, Outcome::Allow), "{decision:?}");
    }

    let audit_text = fs::read_to_string(&audit).unwrap();
    let lines: Vec<_> = audit_text.lines().collect();
    assert_eq!(lines.len(), 12);
    let mut request_ids = Vec::new();
    for line in lines {
        let event: Value = serde_json::from_str(line).unwrap();
        assert_eq!(event["schema"], "agent-guard.audit/0.1");
        assert_eq!(event["simulation"]["would_execute"], false);
        request_ids.push(event["request_id"].as_str().unwrap().to_string());
    }
    request_ids.sort_by_key(|id| id.strip_prefix("req-").unwrap().parse::<u32>().unwrap());
    assert_eq!(
        request_ids,
        (0..12).map(|i| format!("req-{i}")).collect::<Vec<_>>()
    );
}

#[test]
fn audit_failure_denies_and_does_not_create_missing_parent() {
    let dir = tempdir().unwrap();
    let audit = dir.path().join("missing").join("events.jsonl");
    let p = policy(dir.path(), &audit);
    let decision = evaluate(&p, "digest", request(&["/bin/cat"]));

    assert_denied_with(&decision, "audit_unavailable");
    assert!(!audit.parent().unwrap().exists());
}

#[test]
fn malformed_policy_and_request_inputs_fail_closed() {
    let dir = tempdir().unwrap();
    let p = policy(dir.path(), &dir.path().join("events.jsonl"));

    let mut json_policy = serde_json::to_value(&p).unwrap();
    json_policy["unexpected"] = json!(true);
    assert!(parse_policy(
        &serde_json::to_vec(&json_policy).unwrap(),
        Some(Path::new("policy.json"))
    )
    .is_err());

    let mut unsupported = p.clone();
    unsupported.version = "0.2".to_string();
    assert!(parse_policy(
        &serde_json::to_vec(&unsupported).unwrap(),
        Some(Path::new("policy.json"))
    )
    .is_err());

    assert!(parse_request(br#"{"request_id":"req-bad","argv":"not-an-array"}"#).is_err());
    assert!(parse_request(br#"{"argv":[],"source":"empty"}"#).is_err());
    assert!(parse_request(br#"{"argv":["/bin/cat"],"command":"cat"}"#).is_err());
    assert!(parse_request(br#"{"argv":["/bin/cat\u0000"]}"#).is_err());

    let (request_id, source) =
        agent_guard::request_metadata(br#"{"request_id":"recover-me","argv":"not-an-array"}"#);
    assert_eq!(request_id.as_deref(), Some("recover-me"));
    assert_eq!(source, None);
    let invalid = invalid_decision(&p, "digest", request_id, source, "request_invalid");
    assert!(matches!(invalid.outcome, Outcome::Invalid));
    assert!(invalid.reasons.iter().any(|r| r.code == "request_invalid"));
}

#[test]
fn duplicate_json_policy_keys_are_rejected() {
    let json = br#"{
      "version": "0.1",
      "version": "0.1"
    }"#;
    let error = parse_policy(json, Some(Path::new("policy.json"))).unwrap_err();
    assert!(error.0.contains("duplicate JSON object key"), "{error:?}");
}

#[test]
fn simulation_and_serialized_audit_content_are_deterministic() {
    let dir = tempdir().unwrap();
    create_source_tree(dir.path());
    let audit = dir.path().join("events.jsonl");
    let p = policy(dir.path(), &audit);
    let mut first_request = request(&["/bin/cat", "src/main.rs"]);
    first_request
        .env
        .insert("Z_VAR".to_string(), "z".to_string());
    first_request
        .env
        .insert("A_VAR".to_string(), "a".to_string());
    let second_request = first_request.clone();

    let first = evaluate(&p, "digest", first_request);
    let second = evaluate(&p, "digest", second_request);
    assert_eq!(
        serde_json::to_string(&first.simulation).unwrap(),
        serde_json::to_string(&second.simulation).unwrap()
    );
    assert_eq!(codes(&first), codes(&second));
    assert_eq!(first.simulation.environment, vec!["A_VAR", "Z_VAR"]);

    let events: Vec<Value> = fs::read_to_string(audit)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .map(|mut event: Value| {
            event.as_object_mut().unwrap().remove("event_id");
            event.as_object_mut().unwrap().remove("timestamp");
            event
        })
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], events[1]);
}

#[test]
fn cli_smoke_returns_json_and_rejects_execution_interface() {
    let dir = tempdir().unwrap();
    create_source_tree(dir.path());
    let policy_path = dir.path().join("policy.toml");
    let request_path = dir.path().join("request.json");
    let audit_path = dir.path().join("events.jsonl");
    let p = policy(dir.path(), &audit_path);
    let policy_text = format!(
        r#"version = "0.1"

[defaults]
executable = "deny"
filesystem = "deny"
network = "deny"
environment = "deny"
shell = "deny"
on_audit_error = "deny"

[sandbox]
root = {root:?}
allow_cwd = [".", "src"]
follow_symlinks = false

[[executables]]
id = "cat"
path = "/bin/cat"

[[paths]]
id = "source-read"
operation = "read"
prefix = "src"

[audit]
path = {audit:?}
sync = true
"#,
        root = p.sandbox.root,
        audit = p.audit.path
    );
    fs::write(&policy_path, policy_text).unwrap();
    fs::write(
        &request_path,
        br#"{"request_id":"req-cli","argv":["/bin/cat","src/main.rs"]}"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_agent-guard"))
        .args([
            "check",
            "--policy",
            policy_path.to_str().unwrap(),
            "--request",
            request_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "allow");
    assert_eq!(result["simulation"]["would_execute"], false);

    let run = Command::new(env!("CARGO_BIN_EXE_agent-guard"))
        .arg("run")
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(64));
}
