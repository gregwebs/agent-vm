# ADR-0067: Project default boot image

## Status

Accepted.

## Context

Image selection follows command line, `AGENT_VM_IMAGE_TAG`, user config, project config, and then the default tier, while OCI approvals live per project in `image-pins.json` ([ADR-0063](0063-project-scoped-oci-image-approval.md)). Without a per-project default record, every project's default tier would share a single mutable host choice (`default-image.json`), causing host-wide updates to move unrelated projects silently.

## Decision

1. **Per-project `defaults` in `image-pins.json`.** The version-2 store carries an optional `defaults` array of `{project, image}` entries (at most one immutable `repo@digest` per project, omitted when empty).
2. **Lazy, read-only selection.** The default tier reads in order: the project's `defaults[P]` entry, `default-image.json`, and the built-in recommendation. A damaged `default-image.json` never breaks an established project's launch, `setup`, or `image show`.
3. **Write-once establishment.** The first successful default-tier preparation (`launch`, `setup`, or unfiltered ambient `image pull`) with readable tool configuration writes `defaults[P]` atomically in the same save as its first pin. `launch` and `setup` never move an established default, and acquisitions with unreadable tool configuration establish nothing.
4. **Host starting choice initialization.** Only a recommendation-sourced first default-tier use writes `default-image.json` (written before the pin save, so a failed first run may leave `default-image.json` initialized with validated content). Existing `default-image.json` or `defaults[P]` entries never rewrite it. `pending_default` remains decoded (never written) for version-2 store compatibility.
5. **`image set-default` writes project config only.** Per [ADR-0078](0078-project-config-writer.md), `image set-default` sets root `image` in the invoking project's host-managed `config.toml` without touching `image-pins.json` or `default-image.json`.
6. **Adoption on explicit `image pull`.** In an established project with default `D`, an unfiltered `image pull` checks `default-image.json`:
   - If `default-image.json` names a different reference `H`, `image pull` resolves `H`, approves it for `P`, and updates `defaults[P]` from `D` to `H` in one CAS save (refreshing `D` independently only if `D` holds an active role per [ADR-0068](0068-active-image-set.md)).
   - If `default-image.json` is absent or matches `D`, `defaults[P]` stays `D` (so launcher upgrades never move established projects).
   - If `default-image.json` is damaged, unfiltered `image pull` fails before freezing its worklist.
   - A bare `image pull` with unreadable configuration fails unless recovered via `AGENT_VM_IMAGE_TAG` or a held `--image REF`.

## Alternatives

- **Separate project-default file.** Rejected because it adds a second strict schema, lock, and lock order instead of one atomic save with the first pin.
- **Offer the built-in recommendation for adoption or auto-move on launch.** Rejected because launcher upgrades would silently move established projects.
- **Fall back to default tier on unreadable config during `image pull`.** Rejected because it would permanently establish a project default from a broken state.

## Consequences

- Each project establishes and keeps its own default boot image independently of other projects and launcher upgrades.
- Unfiltered `image pull` updates the in-use default (adopting a changed `default-image.json` when present) without prompts. Re-verifying `D` directly uses `AGENT_VM_IMAGE_TAG` or `--image`.
- Multi-target `image pull` failures preserve only the failed target's transaction, leaving committed sibling updates or adoption in place.
