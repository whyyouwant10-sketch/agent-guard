# Agent Guard Policy Layer Specification

**Status:** proposed
**Version:** v0.1
**Implementation target:** Rust library and command-line interface

## 1. Purpose

Agent Guard is a policy decision point for shell-command requests made by an
agent. It parses a request, normalizes it, evaluates executable, filesystem,
and network policy, produces a dry-run simulation, and appends a structured
audit event. It is deliberately a **non-executing** component.

The v0.1 product MUST NOT spawn a process, invoke a shell, open a socket, or
perform a filesystem mutation as a result of evaluating a request. An allowed
decision means “this request would be permitted by policy”, not “the request
was run”. A future executor may consume a decision, but execution is outside
this specification.

The words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are
normative requirements.

## 2. Goals and non-goals

### Goals

* Make deny-by-default decisions for untrusted agent input.
* Accept a structured argv request without requiring shell interpretation.
* Reject or explicitly account for shell syntax rather than guessing its
  meaning.
* Enforce executable, path, and network destination allowlists.
* Resolve paths relative to a configured sandbox root and prevent lexical and
  symlink escapes.
* Return a deterministic dry-run explanation suitable for a human or caller.
* Append one machine-readable audit record for every accepted or rejected
  request.
* Make policy and decision behavior testable without executing commands or
  contacting the network.

### Non-goals for v0.1

* Executing commands, including an `--execute` escape hatch.
* Implementing a shell, shell compatibility mode, or shell built-ins.
* Guaranteeing isolation from a privileged or compromised host process.
* Dynamic package installation, approval prompts, or policy editing.
* Discovering every filesystem path or network endpoint hidden inside arbitrary
  program data.
* DNS lookups, network probing, or contacting a remote policy service.
* Resource quotas, CPU/memory limits, or process supervision.
* Verifying executable content hashes at run time (the schema reserves this
  for a later version).

## 3. Architecture

The library is a pure decision pipeline:

```text
request bytes
    -> decode + schema validation
    -> command parsing
    -> normalization (no I/O except safe metadata checks described below)
    -> policy evaluation
    -> dry-run simulation
    -> audit event append
    -> decision response
```

The pipeline MUST be deterministic for the same request, policy, platform
profile, and filesystem metadata snapshot. It MUST NOT use the ambient shell,
`PATH`, environment variables, current directory, DNS, or network state unless
the caller supplies those values explicitly as policy inputs.

The reference CLI SHOULD use the Rust crate as follows:

* `agent-guard check` parses and evaluates a request.
* `agent-guard simulate` performs the same evaluation and emits a more verbose
  hypothetical operation plan.
* There is no `run` command in v0.1. Unknown commands fail closed.

## 4. Request model

The preferred API is a structured request. A shell command string is accepted
only as an explicitly selected input format and is parsed without execution.

### 4.1 JSON request

```json
{
  "request_id": "req-2026-0001",
  "argv": ["/usr/bin/grep", "-n", "TODO", "src/main.rs"],
  "cwd": "src",
  "env": {},
  "shell": false,
  "source": "agent"
}
```

Fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `request_id` | no | Caller-supplied identifier. If absent, the library generates a UUID-like opaque ID. It is treated as data, not a path. |
| `argv` | yes unless `command` is present | Program followed by literal arguments. Empty argv is invalid. |
| `command` | no | A command string parsed by the selected shell grammar. It MUST NOT be passed to a shell. |
| `shell` | no | Must be `false` or absent in v0.1. `true` is rejected. |
| `cwd` | no | Relative path beneath the policy sandbox root. Defaults to the root. |
| `env` | no | Explicit environment assignments. Empty by default; inherited environment is never used. |
| `source` | no | Audit metadata such as `agent`, `human`, or integration name. Length-limited and not authorization-bearing. |

`argv` and `command` MUST NOT both be supplied. Every string MUST be valid
UTF-8, contain no NUL, and be below the configured input length limit. The
default limits are 4096 argv entries and 64 KiB total UTF-8 input.

`argv` is authoritative: an argument such as `"; rm -rf /"` is one literal
argument, not syntax. A request with `command` uses a small POSIX-like lexer
only to identify words, quotes, escapes, pipes, redirects, substitutions, and
control operators. Any operator or expansion is rejected in v0.1; the parser
never attempts to emulate it.

### 4.2 Library API

The Rust API SHOULD expose types equivalent to:

```rust
pub struct CommandRequest {
    pub request_id: Option<String>,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub source: Option<String>,
}

pub struct Decision {
    pub request_id: String,
    pub outcome: Outcome, // Allow, Deny, Invalid
    pub reasons: Vec<Reason>,
    pub normalized: NormalizedRequest,
    pub simulation: Simulation,
    pub policy_version: String,
    pub audit_event_id: String,
}

pub trait PolicyEngine {
    fn evaluate(&self, request: CommandRequest) -> Result<Decision, EngineError>;
}
```

`evaluate` MUST append an audit event before returning. If audit append fails,
the result MUST be `Deny` (or an engine error represented as a denied request)
with reason `audit_unavailable`; callers MUST NOT be told that an allowed
request is safe when its audit record was not durable.

## 5. Policy format

Policy is TOML, loaded from an explicitly supplied path. It is immutable for
the lifetime of an engine instance. The loader MUST reject unknown fields by
default, duplicate keys, invalid UTF-8, and an unsupported `version`.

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
root = "/workspaces/project"
allow_cwd = [".", "src", "tests"]
follow_symlinks = false

[[executables]]
id = "grep"
path = "/usr/bin/grep"
argv = ["-n", "--fixed-strings"]

[[executables]]
id = "rustfmt"
path = "/usr/bin/rustfmt"

[[paths]]
id = "source-read"
operation = "read"
prefix = "src"

[[paths]]
id = "test-write"
operation = "write"
prefix = "target/test-output"

[[network]]
id = "docs"
host = "docs.example.test"
ports = [443]
protocols = ["https"]

[audit]
path = "/var/log/agent-guard/events.jsonl"
include_arguments = false
hash_arguments = true
sync = true
```

### 5.1 Defaults and matching

* All categories are deny-by-default, including environment variables, shell
  syntax, and network access.
* An allowlist entry grants only the capability it names. Rules do not imply
  access to sibling paths, other executables, or other ports.
* A request MUST match at least one rule in every applicable category.
* Multiple matching rules are additive for allowed capabilities, but a
  malformed or contradictory rule invalidates the whole policy.
* Rule IDs are unique, ASCII, and limited to 128 characters.
* Globs are not supported in v0.1. Exact strings and directory prefixes only
  are intentional. A prefix is a path component prefix, so `src` matches
  `src/lib.rs` but not `src-old/file`.

### 5.2 Executable rules

An executable rule MUST contain an absolute `path` after normalization. The
engine does not search `PATH` or infer an executable from its basename. The
request's first argv item is normalized to an absolute path and must exactly
match a rule. The file type must be a regular file; directories and missing
files are denied.

`argv` on an executable rule, when present, is a list of literal argument
prefixes. It is useful for safe fixed modes (for example, requiring
`grep --fixed-strings`). A request may add arguments after the required
prefix. Exact argument constraints are reserved for a later schema extension.

The v0.1 engine MAY inspect metadata and symlink chains for the executable, but
MUST NOT execute it. An optional future `sha256` field is rejected in v0.1
rather than silently ignored.

### 5.3 Filesystem rules

Each path rule has:

* `operation`: `read`, `write`, `create`, or `delete`;
* `prefix`: a sandbox-relative path, normalized as described below.

The policy applies to `cwd` and path-like arguments that the command adapter
identifies. The executable file itself is authorized by its matching
`[[executables]]` rule and does not additionally need a sandbox `read` rule.
The generic engine MUST be conservative: a
path-like argument that cannot be classified is reported as
`unclassified_path` and denied when the command could perform filesystem I/O.
Command adapters for v0.1 MAY identify paths only for a small, documented set
of programs (for example `grep`, `cat`, and `rustfmt`). Unknown programs do
not receive implicit filesystem access.

`read` covers opening an existing file or listing an existing directory.
`write` covers modifying existing content. `create` covers creating a new
file or directory. `delete` covers unlink, rename-away, or removal. A write
or delete request also requires permission for the affected parent directory
when that can be determined.

`sandbox.allow_cwd` is an optional additional allowlist for working
directories. When present, the normalized `cwd` must be the root or a
component-aware descendant of one of its entries; when absent, any in-root
directory is eligible for the normal filesystem checks.

### 5.4 Network rules

Network is denied unless a request contains a destination that matches a
`[[network]]` rule. A rule MUST specify an exact lowercase DNS name or an
explicit IP/CIDR (CIDR support MAY be limited to single-address `/32` or
`/128` in the initial implementation), allowed ports, and protocol.

* Wildcard DNS names are not supported in v0.1.
* A name `example.test` does not match `sub.example.test`.
* Hostnames are compared after lowercasing and removing one trailing dot.
* Ports are exact; an omitted port is not “any port”.
* `http`, `https`, `tcp`, and `udp` are distinct protocols.
* Redirects, proxy settings, DNS rebinding, and secondary destinations are
  not followed or resolved by the engine.
* A URL with credentials, a fragment, an ambiguous port, or an unsupported
  scheme is denied.

For v0.1, network detection is adapter-based and non-invasive. The engine
examines explicit URL/host arguments and known client options; it performs no
DNS lookup and no socket operation. A command whose network behavior cannot be
statically identified is denied rather than guessed safe.

### 5.5 Environment rules

Inherited environment is always empty. In v0.1, non-empty `env` in a request
is denied unless a future policy rule explicitly supports a named variable.
This avoids changing executable behavior through `PATH`, loaders, proxy
variables, locale settings, or command-specific configuration.

## 6. Normalization

Normalization produces a canonical representation used for matching and audit.
It MUST preserve the original request separately for diagnostics, subject to
redaction. The following steps are required:

1. Decode UTF-8 and reject NUL, control characters in policy identifiers, and
   over-limit input.
2. Preserve argv boundaries. Never concatenate argv into a shell command.
3. Normalize separators to `/` for policy comparison, while retaining the
   platform-native form only in platform-specific metadata.
4. Resolve `cwd` relative to the configured sandbox root. An empty value means
   the root; `.` is the root. `..` components are evaluated and rejected if
   they would leave the root.
5. Normalize executable paths to absolute paths. Relative executable names and
   `PATH` lookup are denied.
6. Collapse `.` and repeated separators. Reject `..` that escapes the root for
   sandbox-relative paths.
7. For an existing path, inspect every existing component and reject a
   symlink when `follow_symlinks = false`. If symlinks are enabled by policy,
   resolve the chain and verify the final target remains below the root.
8. For a not-yet-existing create target, resolve and validate the nearest
   existing parent, then validate every user-supplied remaining component.
   The parent itself MUST be allowed for the requested operation.
9. Lowercase network DNS names and canonicalize explicit IP addresses. Do not
   resolve hostnames to IPs.
10. Sort map keys and rule IDs in serialized output so equivalent inputs have
    stable audit representations.

The root comparison MUST be component-aware. String-prefix checks such as
`/work/a` matching `/work/agent` are forbidden. On platforms with case-folding
filesystems, the platform profile MUST define the comparison behavior; a
platform mismatch or unknown case behavior is a deny.

### 6.1 Symlink and TOCTOU boundary

Evaluation is a decision-time check, not an execution sandbox. The engine MUST
record whether path metadata was available and whether a path was existing or
prospective. A future executor MUST repeat path checks immediately before
opening resources using descriptor-relative, no-follow operations where the
platform supports them. v0.1 makes no claim that an allowed decision remains
safe after the filesystem changes.

## 7. Decision and simulation

The result is one of:

* `allow`: all applicable checks matched and the audit event was appended;
* `deny`: the request was understood but one or more policy checks failed;
* `invalid`: the input or policy was malformed. The CLI maps this to a nonzero
  exit status and emits no executable side effect.

Every result includes stable reason codes. Examples include:
`empty_argv`, `shell_not_allowed`, `executable_not_allowlisted`,
`cwd_outside_sandbox`, `path_not_allowlisted`, `symlink_forbidden`,
`network_not_allowlisted`, `environment_not_allowlisted`,
`unclassified_path`, `policy_invalid`, and `audit_unavailable`.

The simulation MUST include:

```json
{
  "would_execute": false,
  "program": "/usr/bin/grep",
  "argv": ["/usr/bin/grep", "-n", "TODO", "src/main.rs"],
  "cwd": "/workspaces/project",
  "filesystem": [{"operation": "read", "path": "src/main.rs"}],
  "network": [],
  "environment": [],
  "side_effects": ["none: execution is disabled in v0.1"]
}
```

`would_execute` MUST always be `false` in v0.1. The simulator reports
hypothetical accesses only; it MUST NOT create, delete, stat through an
untrusted path beyond the metadata needed to validate it, open a file for
reading, invoke a parser supplied by the target executable, or make a network
call.

## 8. CLI contract

```text
agent-guard check --policy policy.toml --request request.json [--format json]
agent-guard simulate --policy policy.toml --request request.json [--format json]
agent-guard check --policy policy.toml --argv /usr/bin/grep -- -n TODO src/main.rs
```

Rules:

* `--policy` and exactly one request source are required.
* `--argv` captures literal arguments after `--`; no shell string is formed.
* JSON is the default output. Human-readable output MAY be provided, but JSON
  remains the stable integration contract.
* stdout contains only the decision document; diagnostics go to stderr.
* Exit `0` means `allow`; exit `10` means `deny`; exit `11` means `invalid`
  or an unavailable audit sink; exit `64` means CLI usage error.
* The CLI MUST not alter the audit sink, policy, or sandbox.
* There is no execution flag or command in v0.1. A flag resembling one MUST be
  rejected rather than treated as a no-op.

Example allowed response:

```json
{
  "request_id": "req-2026-0001",
  "outcome": "allow",
  "reasons": [],
  "policy_version": "0.1",
  "simulation": {"would_execute": false, "network": []},
  "audit_event_id": "evt-..."
}
```

Example denied response:

```json
{
  "request_id": "req-2026-0002",
  "outcome": "deny",
  "reasons": [
    {"code": "path_outside_sandbox", "field": "argv[2]"},
    {"code": "network_not_allowlisted", "host": "example.com", "port": 443}
  ],
  "simulation": {"would_execute": false}
}
```

## 9. Audit events

The audit sink is newline-delimited JSON (JSONL). One event MUST be appended
for every evaluation, including malformed requests when a request ID can be
recovered. Events MUST be flushed and, when `sync = true`, synchronized before
an allow result is returned. An append failure is fail-closed.

Minimum event shape:

```json
{
  "schema": "agent-guard.audit/0.1",
  "event_id": "evt-2026-0001",
  "timestamp": "2026-11-04T12:34:56.123Z",
  "request_id": "req-2026-0001",
  "source": "agent",
  "outcome": "deny",
  "reason_codes": ["executable_not_allowlisted"],
  "policy_version": "0.1",
  "policy_sha256": "...",
  "sandbox_root": "/workspaces/project",
  "normalized": {
    "program": "/usr/bin/python3",
    "argv_sha256": "...",
    "cwd": "/workspaces/project"
  },
  "simulation": {"would_execute": false, "network": []}
}
```

Argument values MUST be omitted by default. If `include_arguments = true`,
the policy author explicitly accepts the data exposure and the implementation
MUST still redact values matching secret-looking environment names or configured
redaction patterns. `hash_arguments = true` records a stable SHA-256 digest of
the length-delimited argv instead of raw arguments. Request IDs, source labels,
paths, and reason fields are length-limited to prevent log injection and
unbounded records. Newlines in string fields are escaped as JSON.

The file MUST be opened with append semantics and a process-level lock (or an
equivalent atomic append mechanism). Each event is one line. Rotation,
retention, encryption, and remote shipping are deployment responsibilities;
the engine MUST NOT silently truncate or replace an existing audit file.

## 10. Threat model

### In scope

The caller may be a malicious or confused agent that attempts to:

* inject shell metacharacters, substitutions, pipelines, or redirections;
* execute an unapproved binary or exploit `PATH` lookup;
* traverse out of the workspace with absolute paths or `..`;
* escape through symlinks, junctions, or a crafted missing parent;
* cause writes/deletes through path-like arguments;
* reach an unapproved host, port, URL scheme, proxy, or private network;
* alter behavior using inherited environment variables;
* flood parsing or audit with oversized values or newline content;
* exploit ambiguity in Unicode, case, URL, or path normalization.

The design responds by using structured argv, deny-by-default rules, bounded
input, component-aware normalization, no network/DNS, explicit environment,
and fail-closed audit handling.

### Out of scope / residual risk

* A process with permission to modify the policy or audit file can bypass or
  rewrite decisions; those files need OS ownership and permissions.
* A privileged caller can bypass this library entirely.
* v0.1 does not execute a command, so it cannot validate a target program's
  actual behavior, child process creation, dynamic loading, or hidden network
  behavior.
* The decision can race with filesystem changes. Execution, if added later,
  requires a separate OS-level sandbox and a second check.
* The host kernel, filesystem implementation, and Rust runtime are trusted.
* Audit logs can reveal metadata or hashes; operators must protect the sink.

## 11. Fixtures

The repository SHOULD maintain fixtures under `fixtures/` when implementation
begins. Each fixture has `policy.toml`, `request.json`, expected `outcome`,
expected reason codes, and `expected_simulation.json`. The initial fixture set
is:

| Fixture | Request | Expected |
| --- | --- | --- |
| `allow-read-under-root` | allowlisted `/usr/bin/grep`, `src/main.rs` | `allow`, read only |
| `deny-empty-argv` | `argv: []` | `invalid`, `empty_argv` |
| `deny-shell-operator` | `command: "cat a \\| cat b"` | `deny`, `shell_syntax_not_allowed` |
| `deny-relative-executable` | `argv: ["grep", "x"]` | `deny`, no PATH lookup |
| `deny-absolute-outside` | `cat /etc/passwd` | `deny`, `path_outside_sandbox` |
| `deny-dotdot-escape` | `cat ../../secret` | `deny`, `path_outside_sandbox` |
| `deny-symlink-escape` | `src/link` points outside root | `deny`, `symlink_forbidden` |
| `deny-unapproved-write` | `rustfmt --emit files src/main.rs` | `deny`, write rule missing |
| `allow-approved-create` | write under `target/test-output` | `allow`, create/write |
| `deny-network-default` | `curl https://docs.example.test` | `deny`, network default |
| `allow-exact-network` | approved host and port 443 | `allow`, one network destination |
| `deny-subdomain` | `sub.docs.example.test` | `deny`, exact host mismatch |
| `deny-inherited-env` | non-empty request env | `deny`, environment not allowed |
| `deny-audit-failure` | allowed request with unwritable audit sink | `deny`, `audit_unavailable` |
| `deny-oversize` | request above input limit | `invalid`, bounded input error |

Fixtures MUST assert that evaluation leaves a temporary sandbox unchanged and
opens no network sockets. Tests SHOULD use a fake metadata provider and audit
sink so these properties are observable without relying on host state.

## 12. Acceptance criteria

The v0.1 implementation is complete when all of the following are true:

1. A request cannot cause a process spawn, shell invocation, socket operation,
   or filesystem mutation; this is verified with test doubles and a syscall
   smoke test where available.
2. Empty, malformed, over-limit, NUL-containing, and shell-operator requests
   fail closed with stable reason codes.
3. Executable matching never searches ambient `PATH`, and an unlisted or
   non-regular executable is denied.
4. Absolute paths, `..`, symlinks, and prospective create paths are checked
   against a component-aware sandbox root.
5. Filesystem decisions distinguish read, write, create, and delete, and an
   unknown path-like access is denied.
6. Network is denied by default; exact host, protocol, and port matching works
   without DNS or socket activity.
7. Inherited environment is absent and request-provided environment is denied
   by the v0.1 policy schema.
8. `check` and `simulate` return stable JSON, correct exit codes, and always
   report `would_execute: false`.
9. Every evaluation appends one valid JSONL audit event. An unavailable audit
   sink cannot produce an allow result.
10. The fixture set above passes on supported platforms, including path and
    symlink edge cases appropriate to each platform.
11. Policy parsing rejects unknown/unsupported fields and the policy digest in
    audit records changes when policy content changes.
12. Documentation and examples contain no execution command that can be
    accidentally copied as a v0.1 execution interface.

## 13. v0.1 scope and follow-up

### Included

* Rust crate with request, policy, normalization, evaluation, simulation, and
  JSONL audit modules.
* `check` and `simulate` CLI commands.
* TOML policy version `0.1`.
* Exact executable rules, sandbox-relative filesystem prefixes, exact network
  host/port/protocol rules, empty environment, and fail-closed audit.
* Deterministic JSON output and the fixture-driven acceptance tests.

### Explicitly deferred

* A privileged executor or `run` command.
* Command adapters for more than the initial documented safe set.
* Executable hashes/signatures and package provenance.
* CIDR ranges, wildcard host rules, DNS pinning, proxy policy, and redirect
  policy.
* OS-specific descriptor-based execution sandboxing and TOCTOU-resistant open.
* Resource limits, child-process policy, seccomp/Job Objects, and containers.
* Audit rotation, remote sinks, encryption, and policy hot reload.
* Interactive approvals.

Any future version that adds execution MUST be a new policy/API version with a
separate security review. It MUST preserve the v0.1 invariant that evaluation
alone never executes.
