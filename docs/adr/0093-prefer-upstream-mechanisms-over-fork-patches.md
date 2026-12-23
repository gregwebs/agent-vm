# ADR-0093: Prefer upstream mechanisms over fork patches

## Status

Accepted. Supersedes the "Future upstream releases are adopted by re-applying
fork features" clause of [ADR-0027](0027-adopt-v0.7.4-fork-baseline.md);
the rest of ADR-0027 still records the v0.7.4 baseline.

## Context

`vendor/microsandbox` carries fork patches on top of upstream releases. Upstream
sometimes solves the same problem a different way. Upstream closed our
location-scoped placeholder refusal
([superradcompany/microsandbox#2218](https://github.com/superradcompany/microsandbox/pull/2218))
and shipped sandbox-wide placeholder passthrough by host instead (#2395,
v0.8.7). Every carried patch in a busy upstream file makes each re-apply harder.

## Decision

- **Re-apply on every upstream release** onto its tag, not only when a need
  forces it. `verify_official_identity` keeps checking a released version.
- **When upstream solves a need differently, adopt upstream's mechanism and
  adapt `agent-vm`.** Accept small behaviour differences.
- **Carry a fork patch only for a property upstream does not provide**, and
  offer it upstream when it is generally useful.
- [`docs/operations/microsandbox-fork.md`](../operations/microsandbox-fork.md)
  sorts every fork feature into drop, adapt, upstream, or carry. Update it on
  each re-apply.

### Worked example: placeholder passthrough

The fork refused a placeholder only where its secret could be substituted.
Upstream refuses everywhere unless the host accepts placeholder passthrough.
`agent-vm` credentials are header-only and egress is default-deny
([ADR-0036](0036-default-deny-launch-egress.md)). So `agent-vm` sets
sandbox-wide placeholder passthrough to the egress allowlist (`*` once any
address or group grant exists), at launch and on each live approval, and the
fork patch is dropped in the v0.8.7 re-apply.

Passthrough covers every location, so an allowed host that does not own a
credential no longer has its placeholder refused in a header, URL, or non-HTTP
stream. The placeholder, typically `Authorization: Bearer`, is forwarded, the
destination answers with its own auth error, and `agent-vm access` shows
nothing. No secret value is exposed, because a placeholder is a marker.

## Considered Options

- **Keep our semantics as a carried patch.** Rejected: ongoing conflicts in
  `engine/secrets/handler.rs`, for no confidentiality gain.
- **Merge or rebase onto upstream `main` continuously.** Rejected: runs
  unreleased upstream code and breaks the released-version identity check.

## Consequences

- Upstream behaviour changes reach `agent-vm` through configuration, not
  patches, so `agent-vm` code changes during submodule bumps.
- The fork keeps file-backed rotating secrets
  ([ADR-0010](0010-wire-file-backed-credential-injection.md)): per-request file
  reads leave no stale-token window, and upstream rotation is push-only. Set
  `MSB_SECRET_STORE=file` so upstream's host secret store never prompts the
  macOS Keychain.
