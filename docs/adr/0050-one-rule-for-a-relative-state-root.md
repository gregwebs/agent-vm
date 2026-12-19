# ADR-0050: One rule for a relative state root

## Status

Accepted.

## Context

Previously, `host_paths::state_root` returned `AGENT_VM_STATE_DIR` and
`XDG_STATE_HOME` verbatim while `session.rs` duplicated the same precedence.
Relative values made per-project state paths shift with the working directory
and broke pasted `doctor --reset-msb-db` undo commands run from another
directory.

## Decision

- **Single absolute-only resolver:** `host_paths::state_root` (backed by pure
  `state_root_from`) is the sole state-root precedence implementation and
  guarantees every returned `Some(PathBuf)` is absolute:
  - Relative `AGENT_VM_STATE_DIR`: fail with an error naming the variable and
    remedy (never repeating the value, which may hold a credential).
  - Relative `XDG_STATE_HOME`: ignore per the XDG Base Directory Specification,
    fall back to the default root, and emit one best-effort stderr notice naming
    the variable and resolved root (never the value).
  - Relative `$HOME`: fail via `config::host_home_dir`.
- **Consistent callers:** `msb_install`'s macOS short-root override check
  treats an ignored relative `XDG_STATE_HOME` as unset, `doctor` prints
  absolute paths directly without local `std::path::absolute` fixes, and
  `bin/agent-vm-ccusage` enforces the same precedence in shell.

## Alternatives

- **Ignore relative `AGENT_VM_STATE_DIR` too:** Rejected because silently
  ignoring an explicit override moves state without alerting the operator.
- **Reject relative `XDG_STATE_HOME`:** Rejected because the XDG spec requires
  ignoring relative `XDG_*` variables rather than failing applications.
- **Resolve relative values against `cwd` at construction:** Rejected because
  two worktrees using the same relative spelling silently create distinct roots.
- **Wrap in an `AbsPathBuf` newtype:** Rejected as unnecessary wrapper churn
  around a single producer whose `Result` already enforces handling at all call
  sites.

## Consequences

- Relative `AGENT_VM_STATE_DIR` fails launch cleanly instead of depending on
  working directory.
- Relative `XDG_STATE_HOME` falls back with a single stderr notice, leaving
  `doctor` headers and undo commands directory-independent.
