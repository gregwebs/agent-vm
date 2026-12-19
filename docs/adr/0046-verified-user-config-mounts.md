# ADR-0046: Verified user config mounts

## Status

Accepted.

## Context

Users want persistent default and per-tool mount declarations in configuration
without repeating `--mount` on every launch. Unlike `[network]`, a planted
`mounts` entry exposes host files directly inside later launches (`:rw` writes to
the host and `:ro` discloses host files across projects). Every
authority-bearing config declaring mounts must therefore pass verified read
checks ([ADR-0040](0040-persisted-user-network-authority.md)) and guest
write-exposure checks ([ADR-0038](0038-config-dir-exposure-guard.md)).

## Decision

- **Tier support and triggers:** Top-level `mounts` and per-tool
  `[[tools]].mounts` are accepted in `~/.config/agent-vm/config.toml`, the
  host-managed project config (`projects/<project-id>/config.toml`,
  [ADR-0073](0073-host-managed-project-config.md)), and sources (top-level
  `mounts` is adopted when `allow = true`, while `[[tools]].mounts` activates on
  launch of that declared tool per
  [ADR-0076](0076-sources-tables-trust-and-allow.md) and
  [ADR-0079](0079-declaration-is-the-launch-authority.md)). Only the compiled-in
  catalog refuses mount fields by presence.
- **Verified read gate:** In `~/.config/agent-vm/config.toml`, presence of
  top-level `mounts`, `[mount_sets]`, or any `[[tools]].mounts` triggers
  [ADR-0040](0040-persisted-user-network-authority.md)'s verified read
  (`config_authority::verify`), requiring a regular file, `O_NOFOLLOW`,
  `nlink == 1`, user ownership, and non-`go-w` mode on both file and parent
  directory. One check gates the entire file, and a refusal triggered only by a
  tool list names its site (`tools[N].mounts`). Project configs and
  `trust = true` sources verify unconditionally, while `trust = false` sources
  are content-pinned by SHA-256
  ([ADR-0077](0077-pinned-config-sources.md)).
- **Host and guest path grammar:** Entries use `--mount` syntax
  (`HOST[:GUEST][:MODE]...`) or `set:[ALIAS:]NAME`
  ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)). Bare words
  are refused with a migration hint. In config files, `HOST` and `GUEST` expand
  `~/` to `$HOME` bytes literally, and `HOST` expands `.` or `/`-containing
  relative paths lexically against the captured project directory. Source
  spellings are never canonicalized at load so a config mount and an equivalent
  `--mount` keep the same `source_spelling` and `fork_id`. Environment variable
  expansion (`$HOME/x`) is refused.
- **One selection and claim seam:** `mount_selection::select` collects adopted
  top-level `mounts`, the launched tool's `mounts` closure (or `default_tools`
  for built-in `shell`), and CLI `--mount` flags under `claim_decision`.
  Identical declarations at the same normalized guest path deduplicate cleanly.
  Conflicting declarations at the same guest path fail before boot and name both
  origins (no silent override).
- **`--no-config-mounts`:** Placed before the verb
  ([ADR-0042](0042-launch-options-before-the-tool-verb.md)), suppresses all
  automatic config and tool mount selections while keeping `--mount`,
  credentials, `persist` paths, core binds, and load-time validation active,
  and reports the skipped count when automatic mounts existed.
- **Preflight boundary and notice:** Mount validation, core-collision checks,
  protected-path guards, and persisted guest-`HOME` collision checks run in
  `mount::prepare` before `prepare_forks` and launch state creation. Launch
  prints one consolidated `==> Mounts:` section.
- **Verus contracts:** `config_authority::authority_required`,
  `mount::path_spelling`, `mount::segment_is_guest_path`,
  `mount::declarations_equivalent`, `claim_decision`, and
  `mount_selection::config_mounts_selected` verify authority gating, spelling
  classification, equivalence, and selection
  ([ADR-0018](0018-machine-checked-boundary-contracts.md)).

## Alternatives

- **Last-wins or CLI-overrides-config merging:** Rejected. Silent overrides hide
  conflicting mount definitions instead of failing loudly with both origins.
- **Verify every user config unconditionally:** Rejected because symlinked
  tools-only/image-only dotfile setups must continue working.
- **Canonicalize host paths or expand `$HOME` variables at load:** Rejected
  because altering `source_spelling` breaks fork-identity parity with
  shell-expanded `--mount` entries.
- **Ban `mounts` keys inside `[tools.env]`:** Rejected because `mounts` is a
  valid environment variable name and cannot reach the mount planner.

## Consequences

- Adopted config mounts apply across launches unless suppressed with
  `--no-config-mounts`, and mounted git repositories participate in GitHub
  remote discovery ([ADR-0086](0086-host-managed-github-repo-allowlist.md)).
- Missing mount sources fail only launches that select them (`setup`
  verification guests and `image pull` ignore config mounts).
- **Accepted gaps:** Parent, ancestor, ACL, and race-condition assumptions from
  [ADR-0040](0040-persisted-user-network-authority.md) and
  [ADR-0038](0038-config-dir-exposure-guard.md) apply unchanged.
