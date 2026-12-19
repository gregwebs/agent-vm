# ADR-0058: Antigravity credential provider for Pi and agy

## Status

Accepted.

## Context

Companion to [ADR-0010](0010-wire-file-backed-credential-injection.md), [ADR-0017](0017-tool-declared-provisioning.md), [ADR-0020](0020-protect-host-pi-credential-files.md), and [ADR-0089](0089-agy-shares-the-antigravity-credential.md). Both Pi's `pi-antigravity` extension (reading `<agent dir>/auth.json`) and `agy` (reading `<gemini_dir>/antigravity-cli/antigravity-oauth-token`) use Google Cloud Code endpoints and refresh via `oauth2.googleapis.com/token`. Host `~/.pi/agent/auth.json` and `antigravity-accounts.json` are protected host files omitted from `:fork` mounts, leaving guests without Antigravity models.

## Decision

- **Provider and capture.** `Antigravity` joins `CredentialProvider`. Capture reads `antigravity.access` from `~/.pi/agent/auth.json` into `<state>.secrets/antigravity` (`0600`, never mounted). Absence of a host login is not an error, so guests degrade to no Antigravity models unless signed in separately.
- **Two guest placeholders.** Write `ANTIGRAVITY_*_PLACEHOLDER` tokens with the host's expiry to both the guest's Pi home (`auth.json` `antigravity` entry, preserving non-secret `projectId` and `email`) and `<state>/home/.gemini/antigravity-cli/antigravity-oauth-token` ([ADR-0089](0089-agy-shares-the-antigravity-credential.md)). Clearers are content-scoped so guest-authored entries survive.
- **Pi home resolution.** `FinalizedMounts::pi_home_host_root` resolves the host directory backing the guest's `~/.pi`: the fork data directory when `~/.pi` is fork-mounted, or `<state>/pi` otherwise.
- **Proxy routes and rotation.** The proxy injects the real token on `daily-cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.sandbox.googleapis.com`, and `cloudcode-pa.googleapis.com` (plus `www.googleapis.com` per launch when declared tool requests include it), and handles `POST oauth2.googleapis.com/token` by running `pi -p hi --model antigravity/gemini-3.8-flash` on the host under the standard refresh lock.
- **Protect account store.** Protect `antigravity-accounts.json` alongside `auth.json` ([ADR-0020](0020-protect-host-pi-credential-files.md)) because it holds live access and refresh tokens unneeded by the guest.

## Alternatives

- **Relocate guest Pi home with `PI_CODING_AGENT_DIR` or bind-mount a single file.** Rejected: relocates user Pi configuration/sessions or breaks closed mount-plan ordering.
- **Re-implement OAuth in Rust.** Rejected: duplicates client logic instead of letting the host CLI refresh its own store.

## Consequences

- `agent-vm pi`, `agent-vm agy`, and `default_tools` closures declaring `antigravity` provision live credentials and refresh mid-session without relaunching.
- Guests require egress grants to `oauth2.googleapis.com` and the target Cloud Code endpoints.
