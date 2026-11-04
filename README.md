# Agent Guard

Agent Guard is a small Rust policy decision point for untrusted command
requests. It is deny-by-default and **never executes commands**. Evaluation
only returns a decision, a dry-run simulation, and appends one JSONL audit
event.

## Build and test

```text
cargo fmt --check
cargo test
cargo build --release
```

## CLI

The JSON request form is evaluated with:

```text
agent-guard check --policy policy.toml --request request.json
agent-guard simulate --policy policy.toml --request request.json
```

The policy can be TOML or JSON (a `.json` policy is decoded as JSON). Literal
argv can be supplied without shell interpretation:

```text
agent-guard check --policy policy.toml --argv /bin/cat -- src/main.rs
```

There is deliberately no execution subcommand or execution flag. Exit status
`0` means allow, `10` means deny, `11` means invalid/audit failure, and `64`
means CLI usage error. stdout is the JSON decision; diagnostics go to stderr.

See `docs/SPEC.md` and `fixtures/` for the policy shape and examples.
