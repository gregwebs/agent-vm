# ADR-0068: Active image set

## Status

Accepted.

## Context

Project-scoped pins and defaults ([ADR-0063](0063-project-scoped-oci-image-approval.md), [ADR-0067](0067-project-default-boot-image.md)) did not record which references a project actively used, leaving displaced boot images and superseded build outputs pinned indefinitely. However, an unclaimed legacy pin is not proof of disuse: a project that has only built images has never claimed a Boot image, so retiring unclaimed pins on the first Output claim would drop live Boot approvals.

## Decision

### 1. Per-pin `roles` and per-scope `scopes`

Each `PinRecord` carries an optional `roles` mask (`boot`, `output`, `boot-and-output`, omitted when empty). `PinFile` carries optional `scopes` (`{project, platform, resolved}` with non-empty mask) and optional positive `sequence`. A role is *unknown* until claimed in its `(project, linux_platform)` scope. On every decode, each resolved role must have exactly one holder in its scope, every holder's role must be resolved, and scopes must be unique.

### 2. Claim and retire kernel

Claiming role `r` on target `T` (machine-checked via [ADR-0018](0018-machine-checked-boundary-contracts.md)):
1. Resolves `r` for the scope.
2. Makes `T` the sole holder of `r` in that scope, stripping `r` from other records.
3. Deletes records in that scope whose *both* roles are known-absent (`scope.resolved` includes both `Boot` and `Output` and `record.roles` holds neither).

Unresolved roles protect legacy or unheld records until each role is claimed at least once in that scope.

### 3. Claim points and `image set-default`

- Ordinary OCI preparations (`launch`, `setup`, `--image`, provisional setup) acquire and validate first, then claim `Boot` before returning to the SDK (warm claims verify `(key, digest, revision)`).
- `image build` and `image import` claim `Output` for their named or inferred result reference atomically with its approval.
- `image set-default` writes the host-managed project `config.toml` ([ADR-0078](0078-project-config-writer.md)) and touches neither pins nor roles. Local paths and `--dockerfile` launch builds bypass the store.

### 4. Global sequence, bounds, and committed outcomes

Every real save reserves `sequence + 1` under `image-pins.lock` (`max(live revisions)` when `sequence` is absent), preventing retire/reinsert ABA on stale tuples. Sequence exhaustion fails closed.

Limits are 4096 pins, 4096 defaults, 4096 scopes, 4096-byte references, and 4 MiB encoded size. Saves over budget fail closed without evicting unresolved pins. Once the atomic rename commits, post-commit reporting or notice errors emit warnings and exit `0`. Retirement deletes approval only, leaving cached OCI bytes untouched.

### 5. In-use `image pull` worklist

`image pull` takes one read-only scope snapshot before registry access and freezes a worklist containing the ambient next-launch reference (`AGENT_VM_IMAGE_TAG` > project > first `allow = true` source fallback per [ADR-0076](0076-sources-tables-trust-and-allow.md) > default, or adoption target `H`) plus every active `Boot`/`Output` holder in that scope (`refresh_member` is Verus-verified). `--image REF` filters that union and refuses nonmembers before any registry call. Each target commits independently via CAS with `RoleClaim::Keep` (never claiming or retiring roles).

### 6. Inspection surfaces

`image pins` prints a read-only TSV (`REFERENCE`, `PLATFORM`, `DIGEST`, `REVISION`, `ROLES`, `UNRESOLVED`) for the invoking project across all platforms without opening or creating `image-pins.lock`. `doctor` prints a count-only `active images:` row for the host platform.

## Alternatives

- **Retire all unclaimed records on any single-role claim.** Rejected because it drops approvals for the other, never-yet-claimed role.
- **Per-key revision counters or automatic store migration.** Rejected because retired keys reopen retire/reinsert ABA and migration fabricates role evidence.

## Consequences

- Once both `Boot` and `Output` have been claimed in a scope, displaced approvals retire automatically on the next claim while unresolved scopes stay protected.
- Revisions are opaque global tokens (with gaps from metadata-only saves), and warm Boot claims require writable store access.
