# Fixtures

The fixture directories contain representative request JSON and expected
decision fragments from `docs/SPEC.md`. The allow-read fixture uses a sandbox
at `/tmp/agent-guard-fixture`; create its `src/main.rs` before trying it from a
local checkout. Every command remains a dry-run and appends only an audit
record.
