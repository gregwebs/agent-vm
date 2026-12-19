# ADR-0016: Tool-declared guest env and precedence rules

## Status

Accepted.

## Context

Tools such as `codex` (`CODEX_HOME=/agent-vm-state/codex`) and `agy` require
tool-specific guest environment variables. Allowing `[[tools]]` entries to
declare `env` requires clear precedence and validation rules because `agentd`
applies `SandboxBuilder::env` entries in array order with last-occurrence-wins
semantics.

## Decision

- **Closure folding and weakest emission position.** Tool `env` folds across a
  launch's `tools` closure ([ADR-0017](0017-tool-declared-provisioning.md),
  [ADR-0079](0079-declaration-is-the-launch-authority.md)) and reaches bare
  `shell` through `default_tools`. `run::launch` emits folded tool `env` before
  `GUEST_ALWAYS_ENV` (`IS_SANDBOX`, `LANG`), guest identity (`HOME`, `USER`,
  `LOGNAME`), and provider-owned env vars, so launcher-owned variables override
  colliding tool declarations.
- **Image-owned `PATH`.** Tool-declared `PATH` entries are dropped at env
  assembly (`credential_resolver`), while the launcher applies the boot image's
  `PATH` per exec.
- **Unconditional rejection of identity keys and `MSB_`.** Config validation
  rejects `HOME`, `USER`, `LOGNAME` (always published by
  `user::guest_identity_env` in both root and non-root modes), and the `MSB_`
  prefix (reserved by the SDK) so errors report the offending config file and
  key instead of silently being ignored or failing late during
  `SandboxBuilder::build()`.
- **`TERM` stays overridable.** Tools may declare `TERM` (for example
  `TERM=dumb`) because it affects terminal rendering rather than guest identity
  or credential paths.
- **Deterministic, value-safe representation.** Store `env` as
  `BTreeMap<String, String>` for deterministic JSON emission and definition
  equality. Diagnostics name only the variable key, never its value, and
  `doctor` prints only the count (`env=N`).

## Alternatives

- **Validate against an exhaustive list of all launcher-owned keys.** Rejected
  because maintaining a manual deny-list across four emission sites risks drift
  and couples `config` to `run`.
- **Introduce a `GuestEnvVar { key, value }` newtype instead of `BTreeMap`.**
  Rejected because map keys and values are already distinct and `BTreeMap`
  supplies sorted ordering directly.

## Consequences

- `codex` declares `CODEX_HOME = "/agent-vm-state/codex"`, which reaches
  `codex`, `pi` (via `tools = ["codex"]`), and `shell` when `codex` is included
  in `default_tools`. Shadowing `codex` without setting `CODEX_HOME` drops it.
- `RawTool` uses `deny_unknown_fields`, so configs using `env` fail cleanly on
  older binaries.
