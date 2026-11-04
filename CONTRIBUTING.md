# Contributing to Agent Guard

Thanks for helping improve Agent Guard. It is a security-sensitive policy
decision layer, so small, reviewable changes and explicit failure behavior are
preferred.

## Development setup

Install a stable Rust toolchain with `cargo` and `rustfmt`, then run the checks
from the repository root:

```sh
cargo fmt --all -- --check
cargo test --all-targets --locked
cargo build --release --locked
```

Run `cargo fmt --all` before committing if formatting needs to be fixed.

## Safety invariants

Changes must preserve the v0.1 safety boundary:

* Policy evaluation must never spawn a process, invoke a shell, open a socket,
  perform DNS, or execute a requested command.
* There is no execution escape hatch. An allow result is a policy decision and
  dry-run description, not proof that a command ran.
* New capabilities must remain explicit, deny-by-default, bounded, and
  fail-closed when validation or audit persistence fails.
* Do not introduce ambient `PATH`, inherited environment, current-directory,
  DNS, or network dependencies into matching.

If a change affects the policy schema or CLI contract, update `docs/SPEC.md`,
the README, and representative fixtures together. Keep examples runnable and
avoid documenting commands that could be mistaken for an execution interface.

## Pull requests

1. Describe the user-visible behavior and the security boundary affected.
2. Keep commits focused and avoid unrelated formatting or dependency changes.
3. Add or update meaningful tests and fixtures for new decision behavior.
4. Include the exact checks you ran in the pull request description.

Please do not include secrets, private audit records, generated `target/`
files, or local cache files in a change. By contributing, you agree that your
work may be distributed under the repository's MIT License.
