# ADR-0089: `agy` shares the Antigravity credential provider

## Status

Accepted.

## Context

The host Pi login (`~/.pi/agent/auth.json`, `antigravity`) is already captured and rotated by the `Antigravity` credential provider ([ADR-0058](0058-antigravity-credential-provider.md)). Without sharing that provider, `agy` requires separate per-project in-guest sign-ins. Measured on `agy` 1.5.25 ([`docs/default-tool-network-requests.md`](../default-tool-network-requests.md)), forcing file storage (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` and `--gemini_dir=<dir>`) makes `agy` read JSON credentials at `<gemini_dir>/antigravity-cli/antigravity-oauth-token`.

## Decision

### 1. One provider, two guest placeholder documents

`agy` declares `credentials = ["antigravity"]`, sharing the `Antigravity` provider with Pi:
- Real host tokens stay in `<state>.secrets/antigravity`.
- The provider writes both Pi's `auth.json` row and `agy`'s `0600` `<state>/home/.gemini/antigravity-cli/antigravity-oauth-token` (`access_token`, `refresh_token`, `token_type: "Bearer"`, `auth_method: "oauth-personal"`, and checked 4-digit-year RFC3339 `expiry` when valid).
- Placements are independent: one client's failed write does not remove the other's placement, and staged host token updates publish whenever at least one placement succeeds.
- Removing the host login clears only placeholders (`agy` cleanup verifies `(dev, ino)` and content before unlinking), leaving guest-authored logins intact best-effort.

### 2. Template layout and opt-out

The `agy` template sets `--gemini_dir=/agent-vm-state/home/.gemini` and `env = { AGY_CLI_FORCE_FILE_TOKEN_STORAGE = "1" }`, with `<state>/home` eagerly created so non-root and `--root` launches share the same directory. Users running custom `--gemini_dir` or keyring storage opt out by removing `antigravity` from the entire effective launch closure (or overriding it with `credentials.yaml`).

### 3. Per-launch proxy host narrowing

Static Antigravity hosts remain unchanged. `www.googleapis.com` is added per launch only when declared tool requests include `www.googleapis.com:443` (`grant.authorized_tool_egress()`), never merely from user `[network]` grants. `POST oauth2.googleapis.com/token` returns `refresh_token: ANTIGRAVITY_REFRESH_PLACEHOLDER` so `agy` retains its placeholder. Missing host logins succeed without secrets, placeholders, or token interception so interactive guest sign-in works.

## Alternatives

- **Capture host `agy`'s own token file**: rejected because it duplicates capture/rotation logic and cannot share Pi's login.
- **Add a sixth provider variant**: rejected because host source, token format, secret, and rotation route are identical.
- **Make `www.googleapis.com` a static provider host**: rejected because it unnecessarily widens Pi's credential authority.
- **Symlink `.gemini` into guest `HOME`**: rejected because it collides with real directories, whereas `--gemini_dir` maps cleanly.

## Consequences

- Host Pi Google logins provision both Pi and `agy` automatically, and Pi-only launches also populate `agy`'s placeholder.
- Same-inode identical-content writes or check-to-unlink races during host-logout cleanup remain outside the best-effort preservation guarantee.
