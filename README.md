# Agent Guard

Agent Guard is a small Rust policy decision point for untrusted command
requests. It evaluates structured argv or a deliberately restricted command
string against a deny-by-default TOML policy, returns a JSON decision, and
appends a JSONL audit event.

## Safety guarantee: evaluation never executes

**Agent Guard v0.1 never executes a requested command.** Evaluation does not
spawn a process, invoke a shell, search `PATH`, open a network socket, perform
DNS, or mutate the requested sandbox. There is no `run` command and no
`--execute` escape hatch. An `allow` result means only that the request would
be permitted by policy; it does not mean that the program ran or that its
effects occurred.

Evaluation may inspect filesystem metadata needed for a decision and append
the configured audit record. The audit write is the only intentional write
performed by the v0.1 decision pipeline. A failed audit append is fail-closed
and cannot produce an allow result.

## Install

Install from a local checkout with a stable Rust toolchain (edition 2021):

```sh
cargo install --path . --locked
```

The `agent-guard` binary will be installed in Cargo's bin directory. To build
without installing it, use `cargo build --release --locked`; the binary is
then at `target/release/agent-guard`.

## Quick start

The following Linux example permits `/bin/cat` to read an existing file under
`/tmp/agent-guard-demo/src`, while denying every other capability. The same
policy is available as [`examples/policy.toml`](examples/policy.toml).

```sh
mkdir -p /tmp/agent-guard-demo/src
printf 'fn main() {}\n' > /tmp/agent-guard-demo/src/main.rs
```

Create `policy.toml`:

```toml
version = "0.1"

[defaults]
executable = "deny"
filesystem = "deny"
network = "deny"
environment = "deny"
shell = "deny"
on_audit_error = "deny"

[sandbox]
root = "/tmp/agent-guard-demo"
allow_cwd = ["."]
follow_symlinks = false

[[executables]]
id = "cat"
path = "/bin/cat"

[[paths]]
id = "source-read"
operation = "read"
prefix = "src"

[audit]
path = "/tmp/agent-guard-demo/events.jsonl"
hash_arguments = true
sync = true
```

Create `request.json`:

```json
{
  "request_id": "demo-allow",
  "argv": ["/bin/cat", "src/main.rs"],
  "source": "readme"
}
```

Evaluate the request:

```sh
agent-guard check --policy policy.toml --request request.json
```

The command emits only the decision JSON on stdout. The volatile event ID and
build string are omitted below; these are the relevant fields from an allow
response:

```json
{
  "outcome": "allow",
  "reasons": [],
  "simulation": {
    "would_execute": false,
    "program": "/bin/cat",
    "filesystem": [
      {"operation": "read", "path": "src/main.rs"}
    ],
    "network": [],
    "environment": [],
    "side_effects": ["none: execution is disabled in v0.1"]
  }
}
```

An unapproved path is denied and is still represented as a non-executing
simulation:

```json
{
  "outcome": "deny",
  "reasons": [
    {"code": "path_outside_sandbox", "field": "argv[1]"}
  ],
  "simulation": {
    "would_execute": false,
    "side_effects": ["none: execution is disabled in v0.1"]
  }
}
```

Use `simulate` when the caller wants to make the hypothetical operation plan
explicit. It runs the same policy evaluation and remains non-executing:

```sh
agent-guard simulate --policy policy.toml --request request.json
```

The simulation always contains `"would_execute": false`, including for an
allowed request:

```json
{
  "outcome": "allow",
  "simulation": {
    "would_execute": false,
    "program": "/bin/cat",
    "filesystem": [{"operation": "read", "path": "src/main.rs"}],
    "network": [],
    "environment": []
  }
}
```

`/bin/cat` is an absolute, platform-specific executable path. Adapt the path
and sandbox paths for another platform; Agent Guard never searches `PATH`.

## CLI

Evaluate a JSON request:

```text
agent-guard check --policy policy.toml --request request.json [--format json]
agent-guard simulate --policy policy.toml --request request.json [--format json]
```

Or provide literal argv without forming a shell command:

```text
agent-guard check --policy policy.toml --argv /bin/cat -- src/main.rs
```

The `--argv` values after `--` are literal arguments. A request may instead
contain `command`, but shell operators, substitutions, redirects, and other
unsupported syntax are rejected; the command is never passed to a shell.

Exit statuses are:

| Status | Meaning |
| ---: | --- |
| `0` | allow |
| `10` | understood request denied by policy |
| `11` | invalid request/policy or unavailable audit sink |
| `64` | CLI usage error |

Stdout contains the JSON decision document. Diagnostics and usage errors go to
stderr. TOML is the normal policy format; a policy whose filename ends in
`.json` is decoded as JSON.

## Policy model

The complete example policy is in [`examples/policy.toml`](examples/policy.toml)
and the normative schema is in [`docs/SPEC.md`](docs/SPEC.md). Policies must
declare version `0.1`, deny every default category, use an absolute sandbox
root, and provide an audit path.

Rules are explicit:

* Executable paths are absolute and must match exactly; no `PATH` lookup is
  performed. The target must be a regular file.
* Filesystem prefixes are sandbox-relative and component-aware. The initial
  adapters recognize filesystem arguments for `cat`, `grep`, and `rustfmt`.
* Network access is denied unless an exact host, port, and protocol rule
  matches a URL recognized by the `curl` adapter. No DNS or socket operation is
  performed.
* The inherited environment is always empty. Non-empty request environment
  data is denied in v0.1.
* Symlinks are rejected by default with `follow_symlinks = false`.

Every evaluation appends one JSONL event. Arguments are omitted unless the
policy opts into `include_arguments`; `hash_arguments` can record a stable
SHA-256 digest instead. Protect the audit sink because it contains request
metadata and decision information.

## Limitations

Agent Guard is a decision layer, not an executor or an OS sandbox. In
particular:

* v0.1 does not execute commands, supervise processes, enforce resource
  limits, or verify target behavior. A future executor would need its own
  OS-level isolation and a second set of checks.
* The command adapters are intentionally small (`cat`, `grep`, `rustfmt`, and
  `curl`). Unknown programs and unclassified path-like arguments are denied
  rather than guessed safe.
* Network matching is static and exact. There are no DNS lookups, wildcard
  hosts, CIDR ranges, proxy handling, redirect following, or secondary
  destination discovery.
* Decisions are made from a filesystem metadata snapshot and can race with
  later filesystem changes. An allow result is not a durable authorization
  against a changing path.
* Policy and audit files must be protected by the host. A privileged caller or
  process that can replace them can bypass or rewrite the decision layer.
* The audit sink is local JSONL in v0.1; rotation, encryption, retention, and
  remote shipping are deployment responsibilities.

## Development

Run the repository checks from the project root:

```sh
cargo fmt --all -- --check
cargo test --all-targets --locked
cargo build --release --locked
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution and safety
guidelines. The design and v0.1 acceptance criteria are documented in
[`docs/SPEC.md`](docs/SPEC.md); representative request and policy fixtures are
under [`fixtures/`](fixtures/).

Agent Guard is distributed under the [MIT License](LICENSE).
