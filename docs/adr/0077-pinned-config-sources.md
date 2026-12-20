# ADR-0077: Pinned configuration sources

## Status

Accepted. Amended by [ADR-0092](0092-project-runtime-hook-opt-in-and-pin.md):
the pin store schema is now v3, runtime-hook records are purpose-qualified,
and `:runtime-hook` joins the pinned-file aliases.

## Context

A `trust = false` source is repository-controlled input whose bytes can change across branches, checkouts, or symlink targets while keeping the same path. Decoding unapproved bytes would let untrusted content alter tools, catalogs, or error paths, regardless of `allow`. Because host-managed project stores already exist ([ADR-0073](0073-host-managed-project-config.md)), approvals can live outside the repository while remaining reviewable on interactive launches and scriptable CLI workflows.

## Decision

### 1. Pre-decode SHA-256 pinning

Every `trust = false` source is content-pinned before UTF-8 or TOML decoding, whether `allow` is `true` or `false`:
- `config::read_source_tier` reads the bounded buffer once (charged to `MAX_SOURCE_BYTES_TOTAL = 4 MiB`), rejects self-sources by `(dev, ino)`, hashes the exact bytes, and checks approval before parsing.
- `PinsContentPolicy::check_untrusted_source` mints `ApprovedSourceContent` only from a private `ApprovedHashMatch` witness matching the project, normalized source path, and exact byte digest.
- Relative source paths are checkout-scoped and cannot escape the checkout or enclosing worktrees. Outside files require absolute or `~/` spellings. A replaced captured project root is refused regardless of spelling.

### 2. Host-managed pin store

Approvals live beside `config.toml` in `~/.config/agent-vm/projects/<project-id>/`:
- `pins.json` (schema v3; v1/v2 remain readable) records a generated store ID, reset epoch, normalized `(purpose, path)` keys (covering config sources and `:dockerfile` entries per [ADR-0087](0087-project-config-dockerfile-pin.md)), sets of approved SHA-256 digests, and an `active` baseline digest per key.
- Snapshots store exact approved UTF-8 bytes as `pin-<32hex>-<64hex>.toml`, scoped to the store ID so snapshots from reset stores are unreachable.
- `PinStore` opens `projects/` and `<project-id>/` through directory descriptors via `authority_manifest`, enforcing [ADR-0040](0040-persisted-user-network-authority.md) owner/mode/`nlink == 1` rules. A 64-byte loose `"v"` window probe protects oversized newer manifests from accidental deletion by `config rm`.
- `pins.lock` is a permanent coordination inode that is never unlinked. Shared locks protect diff baselines (re-hashing snapshots before release). Exclusive commits take `config.lock` before `pins.lock` ([ADR-0085](0085-config-diff-and-approve-consent.md)). `record_active` updates `active` best-effort (1 s lock wait, non-fatal).

### 3. Bounded foreground review and CLI approval

- On launch, `pins_cmd::gate_with_load` prompts `[y/N]` only when load fails with `UnapprovedSources`, the route is an eligible direct or tool launch, and `StdTerminal::detect()` finds stdin and stderr on a foreground terminal. Redirected stdin/stderr, administrative verbs, and non-interactive launches fail closed without writing.
- Reviews render exact pending bytes against the `active` baseline's snapshot, failing closed without prompting if render limits are exceeded. Accepting commits the reviewed batch under `config.lock` then `pins.lock` (re-checking live config revision and store generation) and reloads once.
- Unattended and explicit workflows use `agent-vm config diff` and `agent-vm config approve --expect SOURCE=sha256:HEX` ([ADR-0085](0085-config-diff-and-approve-consent.md)).
- Review transcripts never pass through logging/debug paths and never redact configuration text. Users must not place secrets in sourced configs.

### 4. Exposure guard bounds

`protected_config_dir::project_store_file_links` refuses hard links on `pins.json` and enforces regular, user-owned, non-group/world-writable, singly linked snapshot files. The active project store reserves 2,048 entries (`MAX_PROJECT_STORE_ENTRIES`), while sibling stores share an 8,192-unit `MAX_SIBLING_SNAPSHOT_WORK` scan budget (`MAX_DECLARED_SOURCES = 32`, `MAX_PINNED_KEYS = 64`).

## Alternatives

- **Pin only `allow = true` sources**: rejected because `allow = false` files still declare active launch verbs and sets.
- **Retain only one active digest per key**: rejected because returning to an already reviewed branch or digest would force repeated prompts.
- **Redact review diffs**: rejected because partial or altered diffs undermine exact byte consent.

## Consequences

- Branch switches cannot silently alter parsed or adopted `trust = false` sources.
- `doctor` displays `pin=approved sha256:<hex>` on approved source rows without claiming snapshot availability.

### Accepted limits

- `trust = true` sources remain outside the pin store ([ADR-0076](0076-sources-tables-trust-and-allow.md)).
- Pinning approves source bytes only, not other repository files, mounts, or VM boots.
- Unavailable snapshots yield an explicitly unavailable empty baseline rather than new authority.
- `pins.lock` is never removed. Interrupted rotations or over-cap stores require quiescing the project and removing only orphan snapshots/temporaries.
- The root checkpoint pairs `(dev, ino)` with parent `mtime`/`ctime` (assuming sub-step timestamp granularity as on APFS/ext4, and failing closed on concurrent parent directory renames). Symlink steps read link text via `readlinkat` between two stats, leaving only target changes among paths a repository writer already controls.
