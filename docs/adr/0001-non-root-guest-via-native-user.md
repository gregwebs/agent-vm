# ADR-0001: Non-root guest via microsandbox native user support

## Status

Accepted.

## Context

The microsandbox virtiofs daemon (`passthroughfs`) runs on the host as the
unprivileged launching user and cannot `chown(2)` physical files. Instead, it
stores guest-requested uid and gid values in `user.containers.override_stat`
xattrs while keeping physical files owned by the launching user. Host-side
ownership of guest-created files is therefore already correct regardless of the
in-guest uid.

Pre-existing bind-mounted files (the project directory and state directory)
carry no override xattr, so the guest observes their real host uid. Because
`passthroughfs` grants owner permission bits to a non-root uid only when the
guest uid equals the file's host uid, running as a non-root guest requires
matching the host uid. Running non-root by default provides defense-in-depth on
top of the microVM boundary.

## Decision

Run the in-guest agent as the invoking host user (`uid:gid`) by default using
microsandbox's native `.user("uid:gid")` support. `agentd` (PID 1) stays root
and calls `initgroups`, `setgid`, and `setuid` before each exec, so no `gosu` or
root-then-drop entrypoint is needed.

`.user(...)` is set in two places, both required:

- On per-exec attach and exec builders: governs the `setuid` of the exec'd
  process while PID 1 remains root.
- On the sandbox builder (`MSB_USER`): drives `InitResolved.default_user`, which
  installs `BindIdentityMap { guest_uid, guest_gid, .. }` in `passthroughfs`.
  Without this, bind-mounted files stat as uid 0 and fail owner write checks
  under a non-root process.

Because runtime bind mounts (`/agent-vm-state` and guest `$HOME`) shadow the
rootfs upper layer where `.patch()` writes, non-root `$HOME` and dotfile
symlinks are provisioned host-side in the project state directory. Root mode
(`--root` or `AGENT_VM_ROOT`) uses `.patch()` for `/root/...` symlinks, and
`/etc/passwd` and `/etc/group` are patched in both modes so the uid resolves
cleanly.

## Alternatives

- **`gosu`-style root-then-drop entrypoint.** Rejected because `agentd` already
  drops privileges per exec natively.
- **Keep root as the default guest user.** Rejected because non-root execution
  adds defense-in-depth inside the microVM without breaking host bind access.

## Consequences

- Matching the invoking host uid is mandatory for non-root write access to
  project and state bind mounts.
- Workloads that require UID 0 inside the guest (such as Docker-in-VM) must
  pass `--root`.
- When Chrome DevTools MCP is installed, its wrapper runs Chromium directly as
  the agent user in non-root mode instead of `sudo -u chrome`, because sudoers
  only permits `root -> chrome` and non-root already satisfies Chromium's
  user-namespace preconditions.
- Agent binaries live in a shared world-readable prefix (`/opt/agent`,
  `chmod -R a+rX`) so both modes resolve the same `PATH` entries while `/root`
  stays `0700` and tools such as Codex can read their install-relative
  `packages/` tree.
