# ADR-0002: Mirror host HOME path and username into the non-root guest

## Status

Accepted.

## Context

Running the non-root guest as the invoking host `uid:gid`
([ADR-0001](0001-non-root-guest-via-native-user.md)) aligns filesystem access
control, but cosmetic guest identity (`$USER`, `whoami`, `$HOME`) would
otherwise diverge from the host. Just as `agent-vm` mirrors the host project
path literally inside the guest so paths and `file:line` output match host
tools, mirroring host `$HOME` and username keeps guest paths aligned with the
host.

## Decision

In non-root mode, mirror the host's username and literal `$HOME` path into the
guest. Root mode uses `/root` and `root`.

- **Real bind mount at literal `$HOME`.** Mount `<state_dir>/home` at the exact
  host `$HOME` path as a real virtiofs bind rather than a symlink. A symlink
  would let the kernel canonicalize a project directory nested under `$HOME`
  into `<state_dir>/home`, breaking exact host-path mirroring for the project.
- **Nested-mount ordering.** `agentd`'s `apply_dir_mounts` mounts
  `MSB_DIR_MOUNTS` in insertion order with no depth sort, creating missing
  mountpoints as root via `create_dir_all`. `core_dir_volumes` emits `$HOME`
  before the project directory and `/agent-vm-state`, so a project nested inside
  `$HOME` creates its mountpoint inside the writable `$HOME` bind and mounts over
  it cleanly. Tool-declared `persist` paths
  ([ADR-0015](0015-config-driven-tools.md)) are checked against resolved guest
  mountpoints before provisioning (`guest_home::mount_conflicts`) so mounts do
  not silently shadow dotfiles.
- **Env-first username resolution.** Resolve the guest username in order:
  `$USER`, `$LOGNAME`, `getpwuid_r` for the host uid, and finally the numeric uid
  string. Each non-numeric candidate must match `^[A-Za-z_][A-Za-z0-9_-]*$` and
  is skipped on failure so colons, spaces, newlines, or non-ASCII bytes never
  corrupt `/etc/passwd`. Env-first avoids falling back to bare numeric uids on
  hosts where `getpwuid` has no entry for the user.

## Alternatives

- **Use an internal path such as `/agent-vm-state/home` for `$HOME` or symlink
  `$HOME` to it.** Rejected because it breaks parity with host `$HOME`-relative
  paths or canonicalizes nested project working directories away from the
  literal host cwd.
- **Resolve username passwd-first.** Rejected because hosts without local
  passwd entries for the real user would degrade to numeric uids even when
  `$USER` is set.

## Consequences

- An unset, relative, or framing-unsafe (colon or control character) host
  `$HOME` fails `launch()` before boot in non-root mode (`user::GuestHome`).
  `--root` mode is unaffected because it never calls `resolve_host_home`.
- A host uid that happens to match a base-image passwd entry (such as
  `chrome:9999`) is an accepted risk where `getpwuid` returns the image name if
  `$USER` and `$LOGNAME` are unset.
- Group names and Git author identity are not mirrored because `agentd` only
  needs numeric `gid` for bind access.
- The guest can write to `<state_dir>`, so host-side provisioning of HOME and
  `persist` paths goes through `GuestStateDir` and refuses a symlinked
  component instead of following it out of the state directory. A guest that
  turns one of those directories into a symlink makes the next launch fail until
  the user removes it.
