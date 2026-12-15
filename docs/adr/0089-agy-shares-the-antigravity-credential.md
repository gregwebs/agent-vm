# ADR-0089: agy shares the Antigravity credential

## Status

Accepted. Implementation decision for [agent-vm
#852](https://github.com/gregwebs/agent-vm/issues/852). Amends
[ADR-0058](0058-antigravity-credential-provider.md) (a second guest placeholder
document; the host source and rotation stay Pi's) and
[ADR-0017](0017-tool-declared-provisioning.md) (placement ownership and a
launch-scoped proxy host addition).

## Context

[#474](https://github.com/gregwebs/agent-vm/issues/474) ships the Antigravity
CLI (`agy`) as a named-only template with no `credentials`. A user signs in
inside each project's guest. The host's Pi login (`~/.pi/agent/auth.json`,
`antigravity`) is already captured and rotated by the `Antigravity` provider.

Measured on agy 1.5.25 (`agent-vm-standard:local`, evidence in
[`docs/default-tool-network-requests.md`](../default-tool-network-requests.md)):
with no keyring agy reads file-storage JSON at
`<gemini_dir>/antigravity-cli/antigravity-oauth-token`;
`--gemini_dir=<dir>` moves both its config tree and token file;
`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` forces file storage over a keyring;
`www.googleapis.com` may be called for userinfo.

## Decision

### One provider, two guest documents

`agy` declares `credentials = ["antigravity"]`. The existing `Antigravity`
provider owns both guest placeholders:

- Pi's merged `<pi_home>/agent/auth.json` `antigravity` row (unchanged);
- agy's `<state>/home/.gemini/antigravity-cli/antigravity-oauth-token`, written
  0600 with `access_token`, `refresh_token`, `token_type: "Bearer"`,
  `auth_method: "oauth-personal"` and a checked RFC3339 `expiry` when the host
  `expires` integer represents a four-digit year. Absent, non-integer or
  out-of-range expiry omits `expiry`; an in-range past instant is emitted so
  agy refreshes through the hook.

The real access token stays only in `<state>.secrets/antigravity`. Both
placements are independent: one client's failed write never removes the other's
placement; the new host token is staged and published only when at least one
placement succeeds, so both failing discards only the staged copy and preserves
any prior session's token while unwiring the provider. Antigravity's
content-scoped clearers likewise run independently and report each failure.
Removing the host login clears only our placeholders; guest-authored
credentials survive, as a best-effort host-side guarantee. agy cleanup re-checks
the classified file identity (device and inode) and content before unlinking, so
replacement by a different inode or a same-inode rewrite with different content
is refused. A same-inode rewrite with identical content, and a writer racing
after the check and before `unlinkat`, remain outside the guarantee.

### Supported layout is part of the template

The `agy` template passes `--gemini_dir=/agent-vm-state/home/.gemini` and
`env = { AGY_CLI_FORCE_FILE_TOKEN_STORAGE = "1" }`. In non-root mode that path
is the same host directory as `$HOME/.gemini`; in `--root` mode `/agent-vm-state`
is mounted, so the same placeholder and guest sign-in state are reachable.
`home` joins the generic eager state dirs so root mode has `<state>/home` before
boot. Pi's root `/root/.pi` behavior is unchanged.

An unsupported layout (legacy template without those fields, custom
`--gemini_dir`, or a keyring-only build) opts out launch-wide only when the
whole effective launch closure omits Antigravity: remove `credentials` from the
agy block **and** ensure no other tool it inherits or names provisions
`antigravity`, or replace `antigravity` with a same-named `credentials.yaml`
authorization. Either suppresses capture, placeholders, the proxy secret and
the `/token` route, so interactive sign-in's code exchange is not intercepted.
Edit an existing #474 block in place; appending a duplicate name is a load
error.

### Proxy scope

Static Antigravity hosts remain the four Pi uses. `www.googleapis.com` is
appended per launch only when the launch's declared tool requests include
`www.googleapis.com:443` (`grant.authorized_tool_egress()`), never merely
because user `[network]` grants allow it. `POST oauth2.googleapis.com/token`
stays the route; its success response now includes
`refresh_token: ANTIGRAVITY_REFRESH_PLACEHOLDER` so agy keeps its refresh
placeholder. No host login is not an error: the launch succeeds with no secret,
route or placeholder, and guest sign-in works.

A Pi-only launch with a host login also writes agy's placeholder, overwriting a
guest-authored agy login, following the host Codex overwrite precedent. Users
who need guest agy state preserved opt out of Antigravity provisioning.

## Consequences

- A host Pi Google login writes placeholders for both Pi and agy. Whether agy
  accepts the Pi-issued bearer and refreshes through the real hook remains the
  AC1/AC2 live acceptance gate until receipted; a blocked run is unverified.
- Guest agy state lives under `<state>/home/.gemini` in both modes; root mode no
  longer rebakes it each boot.
- Unsupported guest storage layouts need the documented opt-out.
- Acceptance requires a live authenticated agy operation and a forced-expiry
  refresh through the real proxy/hook; a blocked run is unverified.

## Alternatives considered

- **Capture host agy's own token file.** Rejected: duplicates a second source
  and rotation path and does not serve Pi-only users.
- **Add a sixth provider variant.** Rejected: same host source, token file,
  secret, route and rotation.
- **Make `www.googleapis.com` a static provider host.** Rejected: it widens the
  existing Pi credential's authority on a shared Google API hostname. Per-launch
  narrowing follows the launch's declared requests.
- **Symlink `.gemini` into guest HOME.** Rejected: collides with a real
  directory; `--gemini_dir` expresses the mapping without a link.
