# ADR-0078: Project-config writer

## Status

Accepted.

## Context

`agent-vm image set-default --image REF`, `agent-vm config edit`, and `agent-vm config rm` mutate the host-managed project config (`~/.config/agent-vm/projects/<project-id>/config.toml`, [ADR-0073](0073-host-managed-project-config.md)). Narrow writes such as `image set-default` must preserve user formatting, comments, and unrelated declarations without granting OCI approvals, and concurrent readers, writers, and removals must never leave usable pins behind an unlinked config or publish over a symlinked store.

## Decision

### 1. Single owner of `config.lock` and descriptor-bound routes

`ProjectConfigStore` is the sole owner of `config.lock` reads, saves, removals, and review fences:
- **Observe without mutation**: `snapshot()` creates no directory, lock, or file. Only `save()` may create an absent store, its first `config.lock`, or missing locks.
- **Descriptor-anchored route**: walks `$HOME`, `.config`, `agent-vm`, `projects/`, and `<project-id>` by descriptor. `.config` and `agent-vm` may follow user-owned aliases outside the captured project `(dev, ino)`. `projects/` and `<project-id>` never follow symlinks or dangling links. Newly created directories are `chmod`ed through their verified parent before opening.
- **Pre-commit fence**: under `config.lock` and immediately before `renameat` or `unlinkat`, the fence re-stats every admitted name from its parent descriptor and re-checks regular-file metadata and directory authority.

### 2. Exact byte-preserving root `image` splicer

`image set-default` splices only the root `image` string in place or inserts one before the first table or array-of-tables header (seeding `[[sources]]` `home` when creating a new file). It preserves BOMs, comments, tabs, CRLF/LF line endings, and trailing newline state. Invalid UTF-8/TOML, duplicate keys, non-string or mis-scoped `image`, unsafe files/routes, and size-changing reads fail without modifying or repairing existing bytes. Unrelated schema or pin errors do not block saving root `image`.

### 3. Separate acquisition, approval, and config publication

`image set-default` runs four stages in order: read-only preflight (checking config, removal marker, and approval authority) -> target acquisition -> approval comparison -> publication under the cache barrier then `config.lock` (re-checking the removal marker). No cache, OCI, pin, or source lock is ever acquired inside `config.lock`. `ALIAS:image` inputs are rejected at CLI parsing (status 2).

### 4. Lock order and announce-then-destroy removal

Any commit needing both locks **must acquire `config.lock` first, then `pins.lock`**, and never hold `pins.lock` across an editor or prompt. `save()` takes `config.lock` alone, preventing lock-order cycles.

`ProjectConfigStore::remove_config_and_pins` (`config rm`) runs under `config.lock` then `pins.lock`:
1. Stages a `rotating` marker in `pins.lock` before unlinking `config.toml`. Any reader opening the pin store sees `InterruptedRotation` and fails closed, and `save()` refuses with `RemovalPending` (naming `config rm`).
2. Compare-and-unlinks `config.toml`, unlinks `pins.json`, attempts to finalize the lock header, and runs one bounded cleanup pass over up to 2,048 directory entries / 2,048 unlink attempts (preserving `pins.lock` and `config.lock`).
3. Reruns (`sweep_leftovers`) when `config.toml`, marker, and `pins.json` are absent run another bounded pass without creating inodes.

## Alternatives

- **Path classifier followed by a separate write**: rejected because route swaps between check and write create TOCTOU exposure.
- **Re-serializing with `toml_edit`**: rejected because serialization normalizes line endings, trailing newlines, and comment placement.
- **Unlinking `config.toml` before marking `pins.lock`**: rejected because a crash leaves orphaned approvals active without a config.
- **Approving pins outside `config.lock`**: rejected because a concurrent config replacement could inherit approvals ([ADR-0085](0085-config-diff-and-approve-consent.md)).

## Consequences

- `image set-default` updates root `image` safely without touching `default-image.json` or approving OCI content.
- `config rm` revokes all project pins atomically at the marker/unlink boundary even if snapshot reclamation is bounded.

### Accepted limits

- The final fence and `renameat`/`unlinkat` are separate syscalls, leaving a measured 0.3-2.4 ms same-user race window for lockless out-of-band writers.
- Bounded cleanup restarts from directory entry 0, so directories padded with unowned entries may retain unreferenced snapshot bytes even though revocation is complete.
- Writes use `File::flush` rather than `fsync` (no power-loss durability guarantee), and POSIX mode checks do not inspect ACLs or read-only mounts.
- Tag-based references (`image set-default --image repo:tag`) can move between acquisition and launch.
