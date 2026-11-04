use agent_guard::{
    evaluate, invalid_decision, parse_policy, parse_request, request_from_argv, request_metadata,
    Decision, Outcome, INPUT_LIMIT,
};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!(
            "agent-guard {} (build {})",
            env!("CARGO_PKG_VERSION"),
            env!("AGENT_GUARD_BUILD")
        );
        return ExitCode::SUCCESS;
    }
    match run(args) {
        Ok((decision, code)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&decision)
                    .unwrap_or_else(|_| "{\"outcome\":\"invalid\"}".to_string())
            );
            ExitCode::from(code)
        }
        Err((message, code)) => {
            eprintln!("agent-guard: {message}");
            ExitCode::from(code)
        }
    }
}

fn run(args: Vec<String>) -> Result<(Decision, u8), (String, u8)> {
    let command = args.first().cloned().ok_or_else(|| ("usage: agent-guard <check|simulate> --policy POLICY (--request REQUEST | --argv PROGRAM -- ARGS...)".to_string(), 64))?;
    if command != "check" && command != "simulate" {
        return Err((format!("unknown command '{command}'"), 64));
    }
    let mut policy_path: Option<PathBuf> = None;
    let mut request_path: Option<PathBuf> = None;
    let mut argv: Option<Vec<String>> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                i += 1;
                policy_path =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        ("--policy requires a path".to_string(), 64)
                    })?));
            }
            "--request" => {
                i += 1;
                request_path =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        ("--request requires a path".to_string(), 64)
                    })?));
            }
            "--argv" => {
                if argv.is_some() || request_path.is_some() {
                    return Err(("exactly one request source is required".to_string(), 64));
                }
                i += 1;
                let program = args
                    .get(i)
                    .ok_or_else(|| ("--argv requires a program".to_string(), 64))?
                    .clone();
                let mut values = vec![program];
                i += 1;
                if i < args.len() {
                    if args[i] != "--" {
                        return Err(("--argv arguments must follow --".to_string(), 64));
                    }
                    i += 1;
                    values.extend(args[i..].iter().cloned());
                    i = args.len();
                }
                argv = Some(values);
            }
            "--format" => {
                i += 1;
                if args.get(i).map(String::as_str) != Some("json") {
                    return Err(("only --format json is supported".to_string(), 64));
                }
            }
            flag if flag.starts_with('-') => return Err((format!("unknown option '{flag}'"), 64)),
            value => return Err((format!("unexpected argument '{value}'"), 64)),
        }
        i += 1;
    }
    let policy_path = policy_path.ok_or_else(|| ("--policy is required".to_string(), 64))?;
    if request_path.is_some() == argv.is_some() {
        return Err(("exactly one request source is required".to_string(), 64));
    }
    let policy_bytes =
        fs::read(&policy_path).map_err(|e| (format!("cannot read policy: {e}"), 11))?;
    if policy_bytes.len() > INPUT_LIMIT {
        return Err(("policy_too_large".to_string(), 11));
    }
    let (policy, digest) =
        parse_policy(&policy_bytes, Some(&policy_path)).map_err(|e| (e.0, 11))?;
    let request = if let Some(path) = request_path {
        let bytes = fs::read(path).map_err(|e| (format!("cannot read request: {e}"), 11))?;
        match parse_request(&bytes) {
            Ok(request) => request,
            Err(error) => {
                let (request_id, source) = request_metadata(&bytes);
                let code = stable_request_error(&error.0);
                let decision = invalid_decision(&policy, &digest, request_id, source, code);
                return Ok((decision, 11));
            }
        }
    } else {
        request_from_argv(argv.unwrap())
    };
    let decision = evaluate(&policy, &digest, request);
    let code = match decision.outcome {
        Outcome::Allow => 0,
        Outcome::Deny => 10,
        Outcome::Invalid => 11,
    };
    Ok((decision, code))
}

fn stable_request_error(message: &str) -> &str {
    if message.contains("empty_argv") {
        "empty_argv"
    } else if message.contains("shell_syntax_not_allowed") {
        "shell_syntax_not_allowed"
    } else if message.contains("nul_in_input") {
        "nul_in_input"
    } else if message.contains("input_too_large") {
        "input_too_large"
    } else {
        "request_invalid"
    }
}
