# ADR-0021: Project-scoped Pi home and wrapper parity policy

## Status

Accepted.

## Context

Pi reads checkout-local resources from `<cwd>/.pi/` and user state
(`auth.json`, `models.json`, `settings.json`, `trust.json`, `sessions/`) from
`~/.pi/agent/`. Without a dedicated mapping, `--root` loses `~/.pi` on every
boot (forgetting logins and project trust) and non-root writes a real
`<state>/home/.pi` directory outside the shared tool-state layout. `agent-vm`
intervenes in Pi's behavior only where `agent-vm` itself introduces a condition.

## Decision

- **Unconditional compiled guest home link.** Include `.pi -> pi` in
  `GENERIC_HOME_LINKS` and create `pi` eagerly in `GENERIC_EAGER_STATE_DIRS` so
  `mkdir -p ~/.pi/agent` never hits a dangling symlink. Putting `.pi` in the
  compiled table (rather than `persist`) keeps its path at `/agent-vm-state/pi`,
  avoids manual directory creation, works inside bare `shell` sessions, and
  reserves `.pi` against conflicting `persist` declarations.
- **Descriptor-anchored legacy migration.**
  `ProjectSession::migrate_legacy_pi_home` atomically renames any real
  `<state>/home/.pi` into `<state>/pi` before `ensure_dirs` in both root and
  non-root modes, treating an empty `<state>/pi` as absent and refusing to
  merge two populated homes. Because `<state>/home` is guest-writable, all
  checks and `renameat` run through `GuestStateDir`'s `O_NOFOLLOW` primitives
  under a host-only `flock` in `<hash>.secrets/` so a guest-planted symlink
  cannot redirect host `~/.pi`.
- **Wrapper parity for trust and telemetry.** `/usr/local/bin/pi`
  ([ADR-0012](0012-stable-pi-image-customization-seam.md)) forwards `--approve`,
  `--no-approve`, `-a`, `-na`, and `PI_TELEMETRY` untouched without injecting
  defaults. Persistent `~/.pi/agent/trust.json` lets Pi's own interactive trust
  workflow persist across launches.
- **Only two wrapper interventions.** The wrapper exports
  `PI_SKIP_VERSION_CHECK=1` (because the image owner manages the root-owned Pi
  install) and prepends `--extension
  /opt/agent-vm/pi-extensions/guest-credential-warning.js` on non-subcommand
  invocations (because project state persists guest credentials).

## Alternatives

- **Use `persist = [".pi"]` or `PI_CODING_AGENT_DIR`.** Rejected because
  `persist` targets `/agent-vm-state/persist/`, is closure-scoped, and does not
  pre-create directories, while `PI_CODING_AGENT_DIR` covers only `agent/` and
  misses bare `pi` inside `shell`.
- **Inject `--approve` or `PI_TELEMETRY=0` by default.** Rejected under the
  parity principle once `trust.json` persists across sessions.

## Consequences

- Both root and non-root modes persist `~/.pi` at `/agent-vm-state/pi`.
- Untrusted projects load no `.pi/` extensions in non-interactive modes unless
  approved via Pi's persistent prompt or `--approve`.
- Launching from `$HOME` or inside `$HOME` can alias checkout `.pi/` with
  project state (mitigated when host `~/.pi` is protected under
  [ADR-0020](0020-protect-host-pi-credential-files.md)).
