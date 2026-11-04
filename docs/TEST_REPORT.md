# Test report

Commit under test: `494bee1`

## Regression coverage

Added `tests/regressions.rs` with 13 integration tests covering:

- deny-by-default capability decisions;
- TOML and JSON policy parsing, including duplicate JSON keys;
- executable, filesystem path, network, environment, and cwd rules;
- shell syntax rejection and literal quoted arguments;
- relative path normalization and component-aware prefixes;
- dry-run non-execution and unchanged target files;
- concurrent JSONL appends and audit append failure;
- malformed policy/request inputs and recovered request metadata; and
- deterministic simulation, environment ordering, and audit content.

## Commands and results

All commands were run from the repository root `/home/_a_h/projects_git/agent-guard`.

### Formatting

```text
$ cargo fmt --check
```

Result: exit `0`.

### Tests

```text
$ cargo test
```

Result: exit `0`; 5 library tests passed, 13 regression tests passed, 0 binary
unit tests, and 0 doc tests.

### Release build

```text
$ cargo build --release
```

Result: exit `0`; release binary built at `target/release/agent-guard`.

### CLI smoke

The following exact smoke command prepared the fixture sandbox, ran allow,
simulate, deny, and unsupported-command cases, and checked their observable
results:

```text
$ rm -rf /tmp/agent-guard-fixture
$ mkdir -p /tmp/agent-guard-fixture/src
$ printf 'fn main() {}\n' > /tmp/agent-guard-fixture/src/main.rs
$ ./target/release/agent-guard check --policy fixtures/allow-read-under-root/policy.toml --request fixtures/allow-read-under-root/request.json > /tmp/opencode/agent-guard-check.json
$ check_status=$?
$ ./target/release/agent-guard simulate --policy fixtures/allow-read-under-root/policy.toml --request fixtures/allow-read-under-root/request.json > /tmp/opencode/agent-guard-simulate.json
$ simulate_status=$?
$ ./target/release/agent-guard check --policy fixtures/allow-read-under-root/policy.toml --request fixtures/deny-shell-operator/request.json > /tmp/opencode/agent-guard-deny.json
$ deny_status=$?
$ ./target/release/agent-guard run >/tmp/opencode/agent-guard-run.out 2>/tmp/opencode/agent-guard-run.err
$ run_status=$?
$ printf 'check=%s simulate=%s deny=%s run=%s\n' "$check_status" "$simulate_status" "$deny_status" "$run_status"
check=0 simulate=0 deny=10 run=64
$ printf 'check_outcome=%s\n' "$(python3 -c 'import json; print(json.load(open("/tmp/opencode/agent-guard-check.json"))["outcome"])')"
check_outcome=allow
$ printf 'simulate_would_execute=%s\n' "$(python3 -c 'import json; print(json.load(open("/tmp/opencode/agent-guard-simulate.json"))["simulation"]["would_execute"])')"
simulate_would_execute=False
$ printf 'deny_outcome=%s\n' "$(python3 -c 'import json; print(json.load(open("/tmp/opencode/agent-guard-deny.json"))["outcome"])')"
deny_outcome=deny
$ printf 'audit_lines=%s\n' "$(wc -l < /tmp/agent-guard-fixture/events.jsonl)"
audit_lines=3
```

The allow and simulate commands returned JSON with `allow` and
`would_execute: false`; the shell-operator request returned `deny` with exit
`10`; the unsupported `run` command returned exit `64`; and three evaluations
produced three JSONL audit records.

## Defect fixed

The JSON policy path previously accepted duplicate object keys because the
default `serde_json` deserializer kept the last value. JSON policy parsing now
performs a duplicate-key validation pass and rejects the policy, as required by
the specification.
