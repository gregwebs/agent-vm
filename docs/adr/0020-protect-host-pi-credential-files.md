# ADR-0020: Keep host Pi credential files out of every mount mode

## Status

Accepted. Amended by [ADR-0091](0091-protect-all-host-credential-mounts.md).

## Context

Pi stores host provider credentials and endpoint configuration in
`~/.pi/agent/auth.json` and `~/.pi/agent/models.json`. Exposing either file into
the sandbox via an explicit `--mount` or the project cwd bind (such as
launching from `$HOME`) breaks host credential isolation
([ADR-0011](0011-pi-mixed-credential-ownership.md)). Because live binds reflect
ongoing host writes (for example `pi auth login` during a session) and opaque
runtime masks no longer exist
([ADR-0014](0014-narrow-fork-mounts-to-directories.md)), live exposure must be
refused while `:fork` copies omit protected files.

## Decision

- **Protected files and home resolution.** Protect `~/.pi/agent/auth.json` and
  `~/.pi/agent/models.json` via `protected_host_files::measure`. Resolve the
  host home from `$HOME` when non-empty, falling back to
  `getpwuid_r(geteuid())` so daemons or `env -i` launches keep core-bind
  protection. Refuse launches declaring `--mount` only when both fail.
- **Dual detection: `(dev, ino)` identity and canonical containment.** `measure`
  records the ancestor route chain deepest-first (stopping at `ENOENT` with the
  literal remainder, and failing closed on `EACCES`, `ELOOP`, or `ENOTDIR`). A
  mount root is exposing if its `(dev, ino)` matches any route (catching
  symlinks, hardlinks, macOS firmlinks, and Linux bind mounts) or its canonical
  path component-wise contains a route (`config::byte_path_contains`,
  [ADR-0018](0018-machine-checked-boundary-contracts.md)).
- **Refuse live binds and omit from `:fork`.** `mount::prepare` refuses
  exposing core binds (project, state, guest home), `ro`, `rw`, `follow-links`,
  and `follow-links`-discovered binds before `prepare_forks` mutates state.
  Refusal remedies match the root: none for regular files, `:fork` when at or
  inside `~/.pi` (or its symlink target), and a narrower path when above
  `~/.pi` (`$HOME` or `/`). Allowed binds under `~/.pi` that expose no protected
  file (such as `~/.pi/extensions`) emit a warning.
- **Fork omission and copy-point measurement.** `:fork` and
  `:fork:follow-links` omit protected nodes before destination creation using
  `fstat` identity (unioning launch-time identities with a copy-point
  measurement taken under the per-fork lock) and fork-root-relative paths under
  the canonicalized `ResolvedRoot` (with identity-hit empty-prefix fallback for
  firmlink/bind aliases). Historical pathnames are not carried forward, so an
  unrelated new inode at a former credential path copies normally.
- **Existence-based severity and `v3` fork identity.** Exposure fails closed
  when `$HOME/.pi` exists and prints an advisory warning when absent.
  `IDENTITY_VERSION` (`agent-vm-fork-identity-v3`) ensures reusable `READY`
  forks were seeded under protection and reports any orphaned pre-protection
  `v2` directory at launch without deleting it.

## Alternatives

- **Reintroduce opaque runtime masks for the two files.** Rejected because
  masks cannot cover files created mid-session and restore fragile
  alias-piercing checks rejected in
  [ADR-0014](0014-narrow-fork-mounts-to-directories.md).
- **Refuse `:fork` on `~/.pi` instead of omitting protected files.** Rejected
  because `:fork` is the intended safe remedy for importing non-sensitive Pi
  configuration.

## Consequences

- Launching from `$HOME` or live-mounting `$HOME` or `/` fails closed when
  `~/.pi` exists (writable exposure of `~/.config/agent-vm` is also blocked for
  all users by [ADR-0038](0038-config-dir-exposure-guard.md)).
- Accepted gaps: filesystems with conflicting `(dev, ino)` across uncontained
  mount paths, hardlinks inside unrelated live binds, aliases created after the
  copy-point measurement, concurrent host edits during copying, user-copied
  credentials inside the project tree, and unresolvable home launches without
  `--mount`.
