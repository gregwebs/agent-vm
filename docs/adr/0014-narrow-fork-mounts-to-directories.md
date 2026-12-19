# ADR-0014: Narrow fork mounts to directories and read-only files

## Status

Accepted.

## Context

Supporting single-file forks and live-bind exclusions (`:exclude=REL`)
introduced fragile writable-file staging hazards and opaque mask overlays
(readonly tmpfs and shared mask files) that required complex alias-piercing
checks to prevent nested or symlinked mounts from bypassing masks.

In practice, fork lifecycles belong to copying directories, while single-file
mounts are read-only imports.

## Decision

- **`:fork` is directory-only.** Reject file or symlink-to-file fork roots at
  validation time and on the opened copy descriptor (`O_DIRECTORY`). Nested
  files and followed targets inside a directory fork still copy normally, while
  sockets, FIFOs, and device nodes are omitted
  ([ADR-0054](0054-omit-nodes-a-fork-seed-cannot-carry.md)).
- **Single-file mounts are read-only.** Reject bare or `:rw` regular-file
  mounts with an error naming `:ro` and containing-directory alternatives.
- **`:exclude=REL` is fork-only.** Exclusions normalize and collapse ancestors
  to omit entries physically during fork seeding and fail as parse errors on
  live binds. Omissions do not restrict the guest or child mounts from creating
  paths later.
- **No opaque runtime masks.** `PreparedVolumeSource` consists strictly of
  `WritableBind` and `ReadOnlyBind`. Explicit mounts bind with
  `follow_root_symlinks(true)` so a symlinked source root resolves once, while
  core binds (`HOME`, project, state) keep `follow_root_symlinks(false)`.
- **Ordered validation.** `mount::prepare` validates all declarations, `READY`
  manifests (failing closed on any legacy `file` manifest), topology, and core
  collisions before `prepare_forks` takes per-identity locks and mutates state.

## Alternatives

- **Retain live opaque masks and writable single-file forks.** Rejected because
  alias-piercing validation and cross-device writable-file staging added
  disproportionate complexity and fragility.

## Consequences

- Host files that must stay outside the guest
  ([ADR-0020](0020-protect-host-pi-credential-files.md)) are refused on live
  binds and omitted during fork seeding rather than masked at runtime.
- Writable explicit binds re-resolve root symlinks after
  [ADR-0038](0038-config-dir-exposure-guard.md)'s config-directory check,
  leaving a narrow TOCTOU window under the pinned runtime.
- Fork seeds pay full eager copy disk cost and are not point-in-time snapshots
  of concurrently changing sources.
