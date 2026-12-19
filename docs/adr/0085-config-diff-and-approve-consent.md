# ADR-0085: `config diff` and `config approve` bind consent to reviewed bytes

## Status

Accepted.

## Context

Launch-time pin prompts ([ADR-0077](0077-pinned-config-sources.md)) only ran on interactive launches. Operators and scripts needed standalone review (`diff`), approval (`approve`), and editing (`edit`) commands under `agent-vm config` while closing three consent gaps: committing pending items filtered out after inspection, approving sources against a project config replaced mid-review, and approving subsets of pending sources non-interactively.

## Decision

### 1. `config diff` for read-only review

`agent-vm config diff [SOURCE]...` inspects via the verified project read and `pins.lock` shared lock, writes the unredacted diff transcript to stdout, and never prompts or creates directories or locks. Exit status follows `diff(1)`: `0` when all `trust = false` sources match approved digests, `1` when a diff prints (with a stderr summary of changed aliases), and `2` on read, size, output, or render-cap errors (refusing truncated diffs).

### 2. Exact reviewed batch and witness verification

`prompt::run` returns `Reviewed`, containing only the `(key, digest)` pairs shown and answered (`approved`) plus already-approved `witnesses`. `commit_reviewed` inserts only `approved` and passes `witnesses` to `CommitBatch::activate` under the write lock, failing with `BatchStale` if a peer evicted any witness since inspection.

### 3. Project-config revision fence and lock order

Verified project reads record `ProjectRevision` (`(dev, ino)` and byte digest). Every approval commit (`commit_reviewed` / `ProjectConfigStore::commit_fenced_pins`) enforces **lock order `config.lock` then `pins.lock`** from initial verification through `pins.json` rename (never holding locks across prompts or editors):
- Verifies `ProjectRevision` once before staging snapshots and again through the held store descriptor immediately before renaming `pins.json`, returning `ConfigReplaced`, `Displaced`, or `IncarnationChanged` without writing `pins.json` on mismatch.
- `ProjectConfigStore::save` takes `config.lock` alone, preventing cycles.

### 4. All-sources `--expect` consent model

Non-interactive `agent-vm config approve --expect SOURCE=sha256:HEX...` passes one row per declared `trust = false` source (`inspected`, `digest_equal`) to a Verus kernel ([ADR-0018](0018-machine-checked-boundary-contracts.md)). Every declared `trust = false` source must be covered (no partial subsets). Undeclared or `trust = true` aliases fail before source reads, duplicate `--expect` flags exit `2`, and already-approved digests act as witnesses.

### 5. Live removal marker checks

`config diff`, `config approve`, and `config edit` check `ProjectConfigStore::refuse_live_removal` (`NoLiveRemoval` witness) before inspecting so a paused `config rm` ([ADR-0078](0078-project-config-writer.md)) surfaces as an unfinished removal instead of an empty store.

### 6. `config edit` reuses publication and consent paths

`config edit` tokenizes `$VISUAL`/`$EDITOR` directly into argv (never via `sh -c`), appends the buffer path once, validates TOML syntax and static schema before calling `ProjectConfigStore::save` (skipping `save` for unchanged existing files, calling `save` for new files matching the seed), and then runs semantic, trust, pin, and single-reload checks against the returned published revision receipt (`(dev, ino)` and digest).

## Alternatives

- **Commit the full pre-prompt pending list**: rejected because peers approving or evicting items mid-review could grant unreviewed content.
- **Fence on pathname or under `pins.lock` alone**: rejected because renames replace paths and holding only `pins.lock` leaves a window for `save` or `rm` to swap `config.toml`.
- **Validate semantic references before `save`**: rejected because resolving aliases and pins requires the store, and holding locks across an editor is unsafe.
- **Support `--all` or partial `--expect` subsets**: rejected to bind unattended consent strictly to reviewed digests.

## Consequences

- Launch prompts, `config approve`, and `config edit` all share `commit_reviewed` and the `config.lock` -> `pins.lock` lock order.
- Out-of-band swaps of `config.toml` after editing cannot silently blame or approve wrong bytes.

### Accepted limits

- Lockless out-of-band same-user writes can still land in the 0.3-2.4 ms window between the final revision check and `pins.json` rename, and edits to `config.toml` itself remain unpinned.
- `NoLiveRemoval` is a point-in-time witness carrying no lock and checking tier association only in debug builds, so it does not exclude a concurrent `config rm`.
- Failures at the final revision check occur after taking `config.lock` and staging snapshot files, though `pins.json` is never written.
