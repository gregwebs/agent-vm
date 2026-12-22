# ADR-0027: Adopt the v0.7.4 fork baseline

## Status

Accepted. The release-adoption clause is superseded by
[ADR-0093](0093-prefer-upstream-mechanisms-over-fork-patches.md).

## Context

`agent-vm` relies on microsandbox fork features for credential injection
([ADR-0010](0010-wire-file-backed-credential-injection.md)), forked mounts
([ADR-0013](0013-add-forked-mounts.md),
[ADR-0014](0014-narrow-fork-mounts-to-directories.md)), and network enforcement.
Upstream Microsandbox v0.7.4 changed SDK feature flags, moved guest `agentd`
embedding behind `embed-binaries` in `msb`, and updated the runtime database
schema and socket layout.

## Decision

- **Vendored fork baseline:** `vendor/microsandbox` pins `gregwebs/microsandbox`
  with fork features re-applied onto upstream v0.7.4, along with its nested
  `vendor/libkrunfw` submodule and the official crates.io `msb_krun*` (0.1.39)
  crates instead of a `libkrun` fork. Future upstream releases are adopted by
  re-applying fork features onto the new release.
- **SDK feature set and external `agentd`:** `agent-vm` links the `microsandbox`
  SDK with `local,net,keyring` and `download-binaries` disabled
  (`microsandbox-runtime` keeps `default-features = false, features = ["client"]`).
  Keeping `download-binaries` off prevents compile-time fetches of upstream
  binary bundles, so only the source-built `msb` is used. `local` remains
  enabled because `net` alone fails to compile in `Sandbox::port_events`. `msb`
  builds with `embed-binaries` and carries the guest `agentd` binary rather than
  embedding `agentd` in `agent-vm`.
- **Official `msb` identity check:** `msb_install::verify_official_identity`
  checks `msb --version` against the expected `0.7.4` workspace version before
  launching or passing through commands.
- **Shortened macOS `MSB_HOME` and socket preflight:** On macOS, `MSB_HOME`
  defaults to `~/.agent-vm-msb` ([ADR-0004](0004-single-shared-msb-home.md)) to
  stay under the 104-byte Unix `sun_path` limit.
  `msb_install::ensure_socket_paths_fit` checks `paths.control`
  (`run/sandboxes/<24-hex>/control.sock`) and fails closed on overflow. This
  single check bounds every boot-fatal socket path because the runtime's legacy
  `<32-hex>.sock` symlink is shorter, while the longer `<32-hex>.control.sock`
  symlink only warns on overflow and `agent-vm` never dials it. A unit test
  re-derives `sandbox_socket_paths` from the vendored runtime to catch layout
  changes.
- **SDK forward migration:** `agent-vm` relies on the SDK's built-in
  `Migrator::up` (28 migrations through
  `m20260922_000001_migrate_secret_config`, which also normalizes legacy catalog
  keys such as `image.bind` to `image.Bind`) with no custom migration engine.
  Existing fail-closed guards for ahead, partial, unsafe-path, or locked
  databases and `doctor --reset-msb-db` recovery
  ([ADR-0004](0004-single-shared-msb-home.md)) remain unchanged.

## Alternatives

- **Enable `download-binaries`:** Rejected. `agent-vm` must run only the runtime
  built from the pinned submodule.
- **Require an explicit `MSB_AGENTD_PATH`:** Rejected. `msb` already carries
  the matching guest agent for its architecture.
- **Build a custom SQLite migration engine:** Rejected. The SDK's forward
  migrations cover upgrades from the supported 0.5.7 schema prefix.

## Consequences

- Release builds compile `agentd` per target architecture because v0.7.4 rejects
  an `agentd` ELF machine mismatch.
- The canonical-control socket preflight depends on the vendored runtime keeping
  legacy `<32-hex>.sock` shorter than `control.sock`. The re-derivation test
  catches layout drift on future submodule updates.
- `crates/agent-vm/tests/msb_migration_0_5_7.rs` verifies the 28-migration
  chain over a seeded 0.5.7 database and checks normalized `image.Bind` output.
  Backfill values from `sandbox_network_slot`, `split_snapshot_identity`, and
  `snapshot_groups` execute end-to-end without individual column assertions.
- CI provenance checks verify runtime crate versions and firmware linkage
  against `Cargo.lock` and `vendor/microsandbox`.
