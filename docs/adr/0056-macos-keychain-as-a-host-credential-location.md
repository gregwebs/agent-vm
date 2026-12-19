# ADR-0056: macOS keychain item as a second Anthropic host credential location

## Status

Accepted.

## Context

On macOS, Claude Code often stores its live OAuth credential in the `Claude Code-credentials` keychain item while leaving `~/.claude/.credentials.json` stale. Reading only the file broke launches with `401` errors and broke proxy rotation with `503`, because `_intercept-hook` refreshed the keychain item and then re-read the stale file.

## Decision

### Two host locations, freshest wins

On macOS, capture, `_intercept-hook`, and `doctor` read both `~/.claude/.credentials.json` and the `Claude Code-credentials` generic-password keychain item through one shared parser (`host_credential.rs`). Missing or unparsable `expiresAt` values sort as `i64::MIN`.

- If both parse with a non-empty `claudeAiOauth.accessToken`, select the later `expiresAt` (ties keep the file).
- If neither is eligible, return the file's error.
- Expired-but-parseable credentials remain eligible so mid-session refresh can heal them.
- Agent-vm never writes either location.

### Pinned `/usr/bin/security`

Production invokes `/usr/bin/security` directly (no `PATH` lookup) to prevent `PATH` hijacking. Unit and debug builds support `AGENT_VM_TEST_SECURITY` for test stubs. Queries run account-qualified (`-a <acct>`, matching Claude Code's account derivation) and fall back once to a bare `-s` query on exit `44` (`errSecItemNotFound`).

### One-shot hex decode and bounds

`security -w` appends one `\n` and hex-encodes items containing newlines or non-printable bytes. Strip at most one trailing `\n`. If JSON parsing fails on a non-empty, even-length all-hex string, hex-decode once and parse again without recursion.

Enforce `MAX_HOST_CREDENTIAL_FILE_BYTES` (1 MiB), drain `stderr` without logging, clear the child environment to `host_cli`'s allow-list, and bound polling wait to 5 s at launch/`doctor` and 2 s in the hook across both queries. Timeouts, non-zero exits, oversize blobs, or malformed payloads make the keychain candidate ineligible without failing launch.

## Alternatives

- **Read via `keyring` or Security.framework.** Rejected: non-Apple binaries trigger interactive consent dialogs (measured at >= 25 s), blocking proxy hooks.
- **Resolve `security` via `PATH`.** Rejected: exposes host keychain reads to `PATH` hijacking.
- **Sync `~/.claude/.credentials.json` or use `credentials.yaml`.** Rejected: agent-vm must not write vendor stores, and a `credentials.yaml` entry drops placeholder and OAuth rotation routing.

## Consequences

- macOS users with keychain-stored Claude logins launch and rotate tokens mid-session without file workarounds, while file-only hosts see no behavioral change (beyond `doctor` sharing the hook's strict parser).
- Accepted limits: `expiresAt` ordering is a freshness heuristic rather than validity proof, a locked login keychain may still display an OS unlock dialog beyond agent-vm's wait budget, custom `CLAUDE_CONFIG_DIR` service suffixes are unsupported, and `snapshot_host_creds` remains file-only.
