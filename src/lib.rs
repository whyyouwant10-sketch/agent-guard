//! Pure policy evaluation for command requests. This crate never executes a command.

use fs2::FileExt;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const POLICY_VERSION: &str = "0.1";
pub const INPUT_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: String,
    pub defaults: Defaults,
    pub sandbox: Sandbox,
    #[serde(default)]
    pub executables: Vec<ExecutableRule>,
    #[serde(default)]
    pub paths: Vec<PathRule>,
    #[serde(default)]
    pub network: Vec<NetworkRule>,
    pub audit: AuditConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    pub executable: String,
    pub filesystem: String,
    pub network: String,
    pub environment: String,
    pub shell: String,
    pub on_audit_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sandbox {
    pub root: String,
    #[serde(default)]
    pub allow_cwd: Option<Vec<String>>,
    #[serde(default)]
    pub follow_symlinks: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableRule {
    pub id: String,
    pub path: String,
    #[serde(default)]
    pub argv: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRule {
    pub id: String,
    pub operation: String,
    pub prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRule {
    pub id: String,
    pub host: String,
    pub ports: Vec<u16>,
    pub protocols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub path: String,
    #[serde(default)]
    pub include_arguments: bool,
    #[serde(default)]
    pub hash_arguments: bool,
    #[serde(default)]
    pub sync: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestInput {
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub shell: Option<bool>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CommandRequest {
    pub request_id: Option<String>,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub shell: bool,
    pub source: Option<String>,
    pub syntax_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allow,
    Deny,
    Invalid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemAccess {
    pub operation: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAccess {
    pub protocol: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Simulation {
    pub would_execute: bool,
    pub program: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub filesystem: Vec<FilesystemAccess>,
    pub network: Vec<NetworkAccess>,
    pub environment: Vec<String>,
    pub side_effects: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub request_id: String,
    pub outcome: Outcome,
    pub reasons: Vec<Reason>,
    pub policy_version: String,
    pub simulation: Simulation,
    pub audit_event_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
}

#[derive(Debug)]
pub struct EngineError(pub String);

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EngineError {}

#[derive(Debug, Clone, Serialize)]
struct AuditEvent {
    schema: &'static str,
    event_id: String,
    timestamp: String,
    request_id: String,
    source: String,
    outcome: Outcome,
    reason_codes: Vec<String>,
    policy_version: String,
    policy_sha256: String,
    sandbox_root: String,
    normalized: AuditNormalized,
    simulation: Simulation,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
struct AuditNormalized {
    program: String,
    argv_sha256: String,
    cwd: String,
}

pub fn parse_policy(bytes: &[u8], path: Option<&Path>) -> Result<(Policy, String), EngineError> {
    if bytes.len() > INPUT_LIMIT {
        return Err(EngineError("policy_too_large".to_string()));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| EngineError("policy_invalid_utf8".to_string()))?;
    let policy = if path
        .map(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .unwrap_or(false)
    {
        reject_duplicate_json_keys(text)?;
        serde_json::from_str(text).map_err(|e| EngineError(format!("policy_invalid: {e}")))?
    } else {
        toml::from_str(text).map_err(|e| EngineError(format!("policy_invalid: {e}")))?
    };
    validate_policy(&policy)?;
    Ok((policy, hex_digest(bytes)))
}

fn reject_duplicate_json_keys(text: &str) -> Result<(), EngineError> {
    struct NoDuplicateKeys;

    impl<'de> DeserializeSeed<'de> for NoDuplicateKeys {
        type Value = ();

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_any(NoDuplicateKeys)
        }
    }

    impl<'de> Visitor<'de> for NoDuplicateKeys {
        type Value = ();

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(())
        }

        fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(())
        }

        fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(())
        }

        fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(())
        }

        fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(())
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(())
        }

        fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            while sequence.next_element_seed(NoDuplicateKeys)?.is_some() {}
            Ok(())
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut keys = BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key) {
                    return Err(de::Error::custom("duplicate JSON object key"));
                }
                map.next_value_seed(NoDuplicateKeys)?;
            }
            Ok(())
        }
    }

    let mut deserializer = serde_json::Deserializer::from_str(text);
    deserializer
        .deserialize_any(NoDuplicateKeys)
        .map_err(|error| EngineError(format!("policy_invalid: {error}")))?;
    deserializer
        .end()
        .map_err(|error| EngineError(format!("policy_invalid: {error}")))
}

pub fn parse_request(bytes: &[u8]) -> Result<CommandRequest, EngineError> {
    if bytes.len() > INPUT_LIMIT {
        return Err(EngineError("input_too_large".to_string()));
    }
    let input: RequestInput =
        serde_json::from_slice(bytes).map_err(|e| EngineError(format!("request_invalid: {e}")))?;
    request_from_input(input)
}

/// Recover bounded audit metadata from a malformed JSON request when possible.
pub fn request_metadata(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let value = match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(value) => value,
        Err(_) => return (None, None),
    };
    let string_field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(|value| bounded(value.to_string()))
    };
    (string_field("request_id"), string_field("source"))
}

/// Build and audit an invalid decision when decoding a request fails.
pub fn invalid_decision(
    policy: &Policy,
    policy_sha256: &str,
    request_id: Option<String>,
    source: Option<String>,
    code: &str,
) -> Decision {
    decision_with_audit(
        policy,
        policy_sha256,
        bounded(request_id.unwrap_or_else(|| "req-invalid".to_string())),
        bounded(source.unwrap_or_else(|| "unknown".to_string())),
        Outcome::Invalid,
        vec![reason(code, None)],
        Simulation {
            would_execute: false,
            program: String::new(),
            argv: Vec::new(),
            cwd: policy.sandbox.root.clone(),
            filesystem: Vec::new(),
            network: Vec::new(),
            environment: Vec::new(),
            side_effects: vec!["none: execution is disabled in v0.1".to_string()],
        },
    )
}

pub fn request_from_argv(argv: Vec<String>) -> CommandRequest {
    CommandRequest {
        request_id: None,
        argv,
        cwd: None,
        env: BTreeMap::new(),
        shell: false,
        source: Some("cli".to_string()),
        syntax_error: None,
    }
}

fn request_from_input(input: RequestInput) -> Result<CommandRequest, EngineError> {
    let (argv, syntax_error) = match (input.argv, input.command) {
        (Some(_), Some(_)) => return Err(EngineError("request_has_argv_and_command".to_string())),
        (Some(argv), None) => (argv, None),
        (None, Some(command)) => match lex_command(&command) {
            Ok(argv) => (argv, None),
            Err(error) if error.0 == "shell_syntax_not_allowed" => (Vec::new(), Some(error.0)),
            Err(error) => return Err(error),
        },
        (None, None) => return Err(EngineError("empty_argv".to_string())),
    };
    if argv.is_empty() && syntax_error.is_none() {
        return Err(EngineError("empty_argv".to_string()));
    }
    let request = CommandRequest {
        request_id: input.request_id,
        argv,
        cwd: input.cwd,
        env: input.env,
        shell: input.shell.unwrap_or(false),
        source: input.source,
        syntax_error,
    };
    validate_strings(&request)?;
    Ok(request)
}

fn validate_policy(policy: &Policy) -> Result<(), EngineError> {
    if policy.version != POLICY_VERSION {
        return Err(EngineError("policy_unsupported_version".to_string()));
    }
    for value in [
        &policy.defaults.executable,
        &policy.defaults.filesystem,
        &policy.defaults.network,
        &policy.defaults.environment,
        &policy.defaults.shell,
        &policy.defaults.on_audit_error,
    ] {
        if value != "deny" {
            return Err(EngineError("policy_defaults_must_deny".to_string()));
        }
    }
    if !Path::new(&policy.sandbox.root).is_absolute() {
        return Err(EngineError("policy_root_not_absolute".to_string()));
    }
    if policy.audit.path.is_empty() {
        return Err(EngineError("policy_audit_path_empty".to_string()));
    }
    let mut ids = BTreeSet::new();
    for id in policy
        .executables
        .iter()
        .map(|r| &r.id)
        .chain(policy.paths.iter().map(|r| &r.id))
        .chain(policy.network.iter().map(|r| &r.id))
    {
        if id.is_empty() || id.len() > 128 || !id.is_ascii() || id.chars().any(|c| c.is_control()) {
            return Err(EngineError("policy_invalid_rule_id".to_string()));
        }
        if !ids.insert(id.clone()) {
            return Err(EngineError("policy_duplicate_rule_id".to_string()));
        }
    }
    for rule in &policy.executables {
        if !Path::new(&rule.path).is_absolute() || rule.path.contains('\0') {
            return Err(EngineError("policy_executable_path_invalid".to_string()));
        }
    }
    for rule in &policy.paths {
        if !matches!(
            rule.operation.as_str(),
            "read" | "write" | "create" | "delete"
        ) {
            return Err(EngineError("policy_path_operation_invalid".to_string()));
        }
        if rule.prefix.starts_with('/') || rule.prefix.contains('\0') {
            return Err(EngineError("policy_path_prefix_invalid".to_string()));
        }
        if normalize_relative(&rule.prefix).is_none() {
            return Err(EngineError("policy_path_prefix_invalid".to_string()));
        }
    }
    for rule in &policy.network {
        if rule.host.is_empty()
            || rule.host != normalize_host(&rule.host)
            || rule.ports.is_empty()
            || rule.protocols.is_empty()
        {
            return Err(EngineError("policy_network_rule_invalid".to_string()));
        }
        for protocol in &rule.protocols {
            if !matches!(protocol.as_str(), "http" | "https" | "tcp" | "udp") {
                return Err(EngineError("policy_network_protocol_invalid".to_string()));
            }
        }
    }
    Ok(())
}

fn validate_strings(request: &CommandRequest) -> Result<(), EngineError> {
    let mut total = 0usize;
    for value in request
        .argv
        .iter()
        .chain(request.cwd.iter())
        .chain(request.request_id.iter())
        .chain(request.source.iter())
        .chain(request.env.keys())
        .chain(request.env.values())
    {
        if value.contains('\0') {
            return Err(EngineError("nul_in_input".to_string()));
        }
        total = total.saturating_add(value.len());
    }
    if total > INPUT_LIMIT || request.argv.len() > 4096 {
        return Err(EngineError("input_too_large".to_string()));
    }
    Ok(())
}

fn lex_command(command: &str) -> Result<Vec<String>, EngineError> {
    if command.is_empty() {
        return Err(EngineError("empty_argv".to_string()));
    }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if escaped {
            if "|;&<>$`()".contains(c) {
                return Err(EngineError("shell_syntax_not_allowed".to_string()));
            }
            word.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                word.push(c);
            }
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            i += 1;
            continue;
        }
        if "|;&<>".contains(c) || c == '$' || c == '`' || c == '(' || c == ')' {
            return Err(EngineError("shell_syntax_not_allowed".to_string()));
        }
        word.push(c);
        i += 1;
    }
    if escaped || quote.is_some() {
        return Err(EngineError("shell_syntax_not_allowed".to_string()));
    }
    if !word.is_empty() {
        words.push(word);
    }
    if words.is_empty() {
        return Err(EngineError("empty_argv".to_string()));
    }
    Ok(words)
}

pub fn evaluate(policy: &Policy, policy_sha256: &str, request: CommandRequest) -> Decision {
    let mut reasons = Vec::new();
    let request_id = bounded(
        request
            .request_id
            .clone()
            .unwrap_or_else(|| "req-generated".to_string()),
    );
    let source = bounded(
        request
            .source
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
    );
    let root = lexical_absolute(Path::new(&policy.sandbox.root))
        .unwrap_or_else(|| PathBuf::from(&policy.sandbox.root));
    let cwd_path = normalize_cwd(&root, request.cwd.as_deref().unwrap_or(""), &mut reasons);
    let cwd = cwd_path
        .clone()
        .unwrap_or_else(|| root.clone())
        .to_string_lossy()
        .replace('\\', "/");
    let argv = request.argv.clone();
    let program_raw = argv.first().cloned().unwrap_or_default();
    let program_path = if Path::new(&program_raw).is_absolute() {
        lexical_absolute(Path::new(&program_raw)).unwrap_or_else(|| PathBuf::from(&program_raw))
    } else {
        PathBuf::from(&program_raw)
    };
    let program = program_path.to_string_lossy().replace('\\', "/");
    if let Some(error) = &request.syntax_error {
        reasons.push(reason(error, Some("command")));
    }
    if argv.is_empty() && request.syntax_error.is_none() {
        reasons.push(reason("empty_argv", None));
    }
    if request.shell {
        reasons.push(reason("shell_not_allowed", Some("shell")));
    }
    if !request.env.is_empty() {
        reasons.push(reason("environment_not_allowlisted", Some("env")));
    }
    if let Some(path) = &cwd_path {
        if !under_root(path, &root) {
            reasons.push(reason("cwd_outside_sandbox", Some("cwd")));
        }
        if let Some(allowed) = &policy.sandbox.allow_cwd {
            let allowed_match = allowed.iter().any(|entry| {
                normalize_relative(entry)
                    .map(|p| under_root(path, &root.join(p)))
                    .unwrap_or(false)
            });
            if !allowed_match {
                reasons.push(reason("cwd_not_allowlisted", Some("cwd")));
            }
        }
    }
    let executable_rule = policy
        .executables
        .iter()
        .find(|rule| lexical_string(&rule.path) == program);
    if !Path::new(&program).is_absolute() {
        reasons.push(reason("relative_executable", Some("argv[0]")));
    }
    if executable_rule.is_none() {
        reasons.push(reason("executable_not_allowlisted", Some("argv[0]")));
    } else if let Some(rule) = executable_rule {
        if argv.len() < rule.argv.len() + 1
            || rule
                .argv
                .iter()
                .zip(argv.iter().skip(1))
                .any(|(a, b)| a != b)
        {
            reasons.push(reason("executable_arguments_not_allowlisted", Some("argv")));
        }
    }
    if Path::new(&program).is_absolute() {
        match fs::metadata(&program) {
            Ok(metadata) if metadata.is_file() => {}
            _ => reasons.push(reason("executable_not_regular", Some("argv[0]"))),
        }
    }
    let adapter = adapter_for(&program);
    let (filesystem, network) =
        classify_access(&argv, &cwd_path, &root, adapter, policy, &mut reasons);
    let simulation = Simulation {
        would_execute: false,
        program: program.clone(),
        argv: argv.clone(),
        cwd: cwd.clone(),
        filesystem,
        network,
        environment: request.env.keys().cloned().collect(),
        side_effects: vec!["none: execution is disabled in v0.1".to_string()],
    };
    if !reasons.is_empty() {
        return decision_with_audit(
            policy,
            policy_sha256,
            request_id,
            source,
            Outcome::Deny,
            reasons,
            simulation,
        );
    }
    decision_with_audit(
        policy,
        policy_sha256,
        request_id,
        source,
        Outcome::Allow,
        reasons,
        simulation,
    )
}

fn normalize_cwd(root: &Path, cwd: &str, reasons: &mut Vec<Reason>) -> Option<PathBuf> {
    let candidate = if cwd.is_empty() || cwd == "." {
        root.to_path_buf()
    } else if Path::new(cwd).is_absolute() {
        lexical_absolute(Path::new(cwd)).unwrap_or_else(|| PathBuf::from(cwd))
    } else {
        root.join(cwd)
    };
    let normalized = lexical_absolute(&candidate);
    if normalized.is_none() {
        reasons.push(reason("cwd_outside_sandbox", Some("cwd")));
    }
    normalized
}

fn classify_access(
    argv: &[String],
    cwd: &Option<PathBuf>,
    root: &Path,
    adapter: Option<&str>,
    policy: &Policy,
    reasons: &mut Vec<Reason>,
) -> (Vec<FilesystemAccess>, Vec<NetworkAccess>) {
    let mut filesystem = Vec::new();
    let mut network = Vec::new();
    if argv.is_empty() {
        return (filesystem, network);
    }
    let mut candidates = Vec::new();
    match adapter {
        Some("cat") => {
            candidates.extend(argv.iter().skip(1).filter(|s| !s.starts_with('-')).cloned())
        }
        Some("grep") => {
            if let Some(last) = argv.iter().skip(1).filter(|s| !s.starts_with('-')).last() {
                candidates.push(last.clone());
            }
        }
        Some("rustfmt") => {
            if let Some(last) = argv.iter().skip(1).filter(|s| !s.starts_with('-')).last() {
                candidates.push(last.clone());
            }
        }
        Some("curl") => {
            for value in argv.iter().skip(1) {
                if value.starts_with("http://") || value.starts_with("https://") {
                    match parse_url(value) {
                        Some(access) => network.push(access),
                        None => reasons.push(reason("network_destination_invalid", Some("argv"))),
                    }
                }
            }
            if network.is_empty() {
                reasons.push(reason("network_destination_unidentified", Some("argv")));
            }
        }
        _ => {
            for (index, value) in argv.iter().enumerate().skip(1) {
                if looks_like_path(value) {
                    reasons.push(Reason {
                        code: "unclassified_path".to_string(),
                        field: Some(format!("argv[{index}]")),
                        detail: None,
                    });
                }
            }
        }
    }
    for (index, value) in candidates.iter().enumerate() {
        let cwd = match cwd {
            Some(value) => value,
            None => {
                reasons.push(reason(
                    "path_outside_sandbox",
                    Some(&format!("argv[{}]", index + 1)),
                ));
                continue;
            }
        };
        let path = if Path::new(value).is_absolute() {
            lexical_absolute(Path::new(value))
        } else {
            lexical_absolute(&cwd.join(value))
        };
        let path = match path {
            Some(value) => value,
            None => {
                reasons.push(reason(
                    "path_outside_sandbox",
                    Some(&format!("argv[{}]", index + 1)),
                ));
                continue;
            }
        };
        let field = Some(format!("argv[{}]", index + 1));
        if !under_root(&path, root) {
            reasons.push(reason("path_outside_sandbox", field.as_deref()));
            continue;
        }
        if !policy.sandbox.follow_symlinks && has_symlink_component(&path, root) {
            reasons.push(reason("symlink_forbidden", field.as_deref()));
        }
        if !matches!(fs::metadata(&path), Ok(metadata) if metadata.is_file() || metadata.is_dir()) {
            reasons.push(reason("path_not_found", field.as_deref()));
        }
        let relative = path.strip_prefix(root).unwrap_or(Path::new(""));
        let relative_string = relative.to_string_lossy().replace('\\', "/");
        let operation = if adapter == Some("rustfmt") {
            "write"
        } else {
            "read"
        };
        filesystem.push(FilesystemAccess {
            operation: operation.to_string(),
            path: relative_string.clone(),
        });
        if !policy
            .paths
            .iter()
            .any(|rule| rule.operation == operation && prefix_match(&rule.prefix, &relative_string))
        {
            reasons.push(reason("path_not_allowlisted", field.as_deref()));
        }
    }
    for access in &network {
        let matched = policy.network.iter().any(|rule| {
            rule.host == access.host
                && rule.ports.contains(&access.port)
                && rule.protocols.iter().any(|p| p == &access.protocol)
        });
        if !matched {
            reasons.push(reason("network_not_allowlisted", Some("network")));
        }
    }
    (filesystem, network)
}

fn decision_with_audit(
    policy: &Policy,
    policy_sha256: &str,
    request_id: String,
    source: String,
    mut outcome: Outcome,
    mut reasons: Vec<Reason>,
    simulation: Simulation,
) -> Decision {
    let event_id = format!("evt-{}", unique_suffix());
    let audit = AuditEvent {
        schema: "agent-guard.audit/0.1",
        event_id: event_id.clone(),
        timestamp: now_timestamp(),
        request_id: request_id.clone(),
        source,
        outcome: outcome.clone(),
        reason_codes: reasons.iter().map(|r| r.code.clone()).collect(),
        policy_version: policy.version.clone(),
        policy_sha256: policy_sha256.to_string(),
        sandbox_root: policy.sandbox.root.clone(),
        normalized: AuditNormalized {
            program: simulation.program.clone(),
            argv_sha256: hash_argv(&simulation.argv),
            cwd: simulation.cwd.clone(),
        },
        simulation: simulation.clone(),
        arguments: if policy.audit.include_arguments {
            Some(simulation.argv.clone())
        } else {
            None
        },
    };
    if append_audit(&policy.audit, &audit).is_err()
        && !reasons.iter().any(|r| r.code == "audit_unavailable")
    {
        outcome = Outcome::Deny;
        reasons.push(reason("audit_unavailable", Some("audit")));
    }
    Decision {
        request_id,
        outcome,
        reasons,
        policy_version: policy.version.clone(),
        simulation,
        audit_event_id: event_id,
        build: Some(env!("AGENT_GUARD_BUILD").to_string()),
    }
}

fn append_audit(config: &AuditConfig, event: &AuditEvent) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&config.path)?;
    file.lock_exclusive()?;
    let result = (|| {
        let line = serde_json::to_string(event)
            .map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;
        if config.sync {
            file.sync_all()?;
        }
        Ok(())
    })();
    let _ = file.unlock();
    result
}

fn parse_url(value: &str) -> Option<NetworkAccess> {
    let (protocol, rest) = if let Some(rest) = value.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        ("http", rest)
    } else {
        return None;
    };
    if rest.contains('@') || rest.contains('#') || rest.is_empty() {
        return None;
    }
    let authority = rest.split('/').next()?;
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = authority[1..end]
            .parse::<std::net::IpAddr>()
            .ok()?
            .to_string();
        let port = authority[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(if protocol == "https" { 443 } else { 80 });
        (host, port)
    } else {
        let mut parts = authority.split(':');
        let host = normalize_host(parts.next()?);
        let port = match parts.next() {
            Some(p) => p.parse().ok()?,
            None => {
                if protocol == "https" {
                    443
                } else {
                    80
                }
            }
        };
        if parts.next().is_some() {
            return None;
        }
        (host, port)
    };
    Some(NetworkAccess {
        protocol: protocol.to_string(),
        host,
        port,
    })
}

fn adapter_for(program: &str) -> Option<&str> {
    Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|name| match name {
            "cat" => Some("cat"),
            "grep" => Some("grep"),
            "rustfmt" => Some("rustfmt"),
            "curl" => Some("curl"),
            _ => None,
        })
}

fn has_symlink_component(path: &Path, root: &Path) -> bool {
    let relative = match path.strip_prefix(root) {
        Ok(r) => r,
        Err(_) => return true,
    };
    let mut current = root.to_path_buf();
    for component in relative.components() {
        if let Component::Normal(value) = component {
            current.push(value);
            if fs::symlink_metadata(&current)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    false
}

fn looks_like_path(value: &str) -> bool {
    value.starts_with('/')
        || value.starts_with('.')
        || value.contains('/')
        || value.ends_with(".rs")
        || value.ends_with(".txt")
}

fn prefix_match(prefix: &str, value: &str) -> bool {
    let prefix = normalize_relative(prefix).unwrap_or_else(|| PathBuf::from(prefix));
    let value = normalize_relative(value).unwrap_or_else(|| PathBuf::from(value));
    value == prefix || value.starts_with(&(prefix.to_string_lossy().to_string() + "/"))
}

fn under_root(path: &Path, root: &Path) -> bool {
    path == root || path.strip_prefix(root).is_ok()
}

fn normalize_relative(value: &str) -> Option<PathBuf> {
    let mut output = PathBuf::new();
    for component in Path::new(value).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(c) => output.push(c),
            Component::ParentDir => {
                if !output.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(output)
}

fn lexical_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => output.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(c) => output.push(c),
            Component::ParentDir => {
                if !output.pop() {
                    return None;
                }
            }
        }
    }
    Some(output)
}

fn lexical_string(value: &str) -> String {
    lexical_absolute(Path::new(value))
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| value.to_string())
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn reason(code: &str, field: Option<&str>) -> Reason {
    Reason {
        code: code.to_string(),
        field: field.map(|value| bounded(value.to_string())),
        detail: None,
    }
}

fn bounded(value: String) -> String {
    value.chars().take(256).collect()
}

fn hash_argv(argv: &[String]) -> String {
    let mut hasher = Sha256::new();
    for arg in argv {
        hasher.update((arg.len() as u64).to_be_bytes());
        hasher.update(arg.as_bytes());
    }
    hex_bytes(&hasher.finalize())
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_bytes(&hasher.finalize())
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unique_suffix() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

fn now_timestamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| format!("{}Z", d.as_secs()))
        .unwrap_or_else(|_| "0Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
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
                root: root.to_string_lossy().to_string(),
                allow_cwd: Some(vec![".".to_string(), "src".to_string()]),
                follow_symlinks: false,
            },
            executables: vec![ExecutableRule {
                id: "cat".to_string(),
                path: "/bin/cat".to_string(),
                argv: vec![],
            }],
            paths: vec![PathRule {
                id: "source-read".to_string(),
                operation: "read".to_string(),
                prefix: "src".to_string(),
            }],
            network: vec![],
            audit: AuditConfig {
                path: audit.to_string_lossy().to_string(),
                include_arguments: false,
                hash_arguments: true,
                sync: true,
            },
        }
    }

    #[test]
    fn allows_read_and_writes_one_audit_event() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
        let audit = dir.path().join("events.jsonl");
        let p = policy(dir.path(), &audit);
        let request = CommandRequest {
            request_id: Some("req-1".to_string()),
            argv: vec!["/bin/cat".to_string(), "src/main.rs".to_string()],
            cwd: None,
            env: BTreeMap::new(),
            shell: false,
            source: Some("test".to_string()),
            syntax_error: None,
        };
        let decision = evaluate(&p, "digest", request);
        assert!(
            matches!(decision.outcome, Outcome::Allow),
            "{:?}",
            decision.reasons
        );
        assert!(!decision.simulation.would_execute);
        assert_eq!(fs::read_to_string(audit).unwrap().lines().count(), 1);
    }

    #[test]
    fn rejects_escape_and_shell_syntax() {
        let dir = tempdir().unwrap();
        let audit = dir.path().join("events.jsonl");
        let p = policy(dir.path(), &audit);
        let request = CommandRequest {
            request_id: None,
            argv: vec!["/bin/cat".to_string(), "../../secret".to_string()],
            cwd: None,
            env: BTreeMap::new(),
            shell: true,
            source: None,
            syntax_error: None,
        };
        let decision = evaluate(&p, "digest", request);
        let codes: Vec<_> = decision.reasons.iter().map(|r| r.code.as_str()).collect();
        assert!(codes.contains(&"shell_not_allowed"));
        assert!(codes.contains(&"path_outside_sandbox"));
    }

    #[test]
    fn command_lexer_keeps_literal_quotes_but_rejects_operators() {
        assert_eq!(
            lex_command("/bin/cat 'src/main.rs'").unwrap(),
            vec!["/bin/cat", "src/main.rs"]
        );
        assert_eq!(
            lex_command("/bin/cat a | cat b").unwrap_err().0,
            "shell_syntax_not_allowed"
        );
        assert_eq!(
            lex_command("/bin/cat a \\| cat b").unwrap_err().0,
            "shell_syntax_not_allowed"
        );
    }

    #[test]
    fn network_matching_is_exact() {
        assert_eq!(
            parse_url("https://docs.example.test/path").unwrap().host,
            "docs.example.test"
        );
        assert!(parse_url("https://user@example.test").is_none());
    }

    #[test]
    fn policy_rejects_unknown_fields_and_audit_failure_denies() {
        let invalid = br#"version = "0.1"
[defaults]
executable = "deny"
filesystem = "deny"
network = "deny"
environment = "deny"
shell = "deny"
on_audit_error = "deny"
[sandbox]
root = "/tmp"
[audit]
path = "/tmp/events.jsonl"
unexpected = true
"#;
        assert!(parse_policy(invalid, None).is_err());

        let dir = tempdir().unwrap();
        let p = policy(dir.path(), &dir.path().join("missing-parent/events.jsonl"));
        let request = CommandRequest {
            request_id: Some("req-audit-failure".to_string()),
            argv: vec!["/bin/cat".to_string()],
            cwd: None,
            env: BTreeMap::new(),
            shell: false,
            source: None,
            syntax_error: None,
        };
        let decision = evaluate(&p, "digest", request);
        assert!(matches!(decision.outcome, Outcome::Deny));
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason.code == "audit_unavailable"));
    }
}
