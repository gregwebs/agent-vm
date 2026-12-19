# ADR-0055: SecretSpec as a secretspec serve --read-only credential source

## Status

Accepted.

## Context

Extends [ADR-0025](0025-yaml-credential-shielding.md) with a third host-side `CredentialSource` alongside `keychain` and `env`, while keeping [ADR-0024](0024-host-secret-inventory.md)'s rule against rendering secret values. SecretSpec resolves secrets across many backends and delivers plaintext to callers, so it cannot act as agent-vm's proxy or authorization boundary. Instead, `secretspec serve --read-only` serves as a pipe-isolated host source speaking `secretspec.resolver/1` JSON-RPC.

## Decision

### Configuration

`source` in `credentials.yaml` accepts `keychain` (default), `env`, or `secretspec`. The `secretspec:` table is required for `source: secretspec` and refused otherwise. It belongs only to user `credentials.yaml` configuration.

- Supported fields: `executable` (absolute normalized path, at most 1024 bytes), `manifest` (same path rules, passed verbatim), `profile`, optional `scope`, optional `name` (defaults to `apiKey.name`), and optional `reason` (printable ASCII, 1..=256 bytes). Unsupported keys (`provider`, `as_path`, `representation`, `generate`, `default`, `value`, `prompt`) are refused by name.
- Initialize sends `provider: null` so SecretSpec's manifest controls provider selection.

### Session protocol and lifecycle

For each distinct `(executable, manifest, profile, scope, reason)` key, agent-vm starts `<executable> serve --read-only` lazily on first read and reuses that session across phase 1 and phase 2 without caching secret values between reads. An exited leader restarts once, a mid-request failure kills the session, and a failed startup is sticky for the launch.

- **Handshake.** `rpc.initialize` requires `protocol == "secretspec.resolver"`, `version == 1`, both `resolver.get` and `resolver.release` advertised (`release` is never called), neither `resolver.set` nor `resolver.delete` advertised, `max_frame_bytes` in `4096..=16384`, and `max_in_flight >= 1`. Frames exceeding `min(16384, negotiated max_frame_bytes)` are rejected before JSON parsing.
- **Timeouts and values.** Startup uses a 5 s poll deadline. Sequential `resolver.get` calls (`representation: "value"`, `purpose: {consumer: "agent-vm", operation: "launch"}`) enforce local deadlines (60 s with stdin TTY, 5 s otherwise) with `rpc.cancel` and group kill on expiry. Values decode into pre-sized `Zeroizing<String>` buffers with no derived `Debug` output.
- **Outcomes.** `generated` or `path` responses are protocol violations. Oversized frames or rejected values fail the launch regardless of `required` or `--allow-missing-credentials`. `undeclared` maps to `missing`. Release builds compile out `AGENT_VM_TEST_SECRETSPEC_FAKE`.

### Process isolation and teardown

Execute `executable` directly without a shell, with `current_dir("/")`, its own process group, `stderr` sent to `/dev/null`, and the host environment minus `SECRETSPEC_*` (ambient provider env vars remain trusted input). Before spawning, verify the resolved target is a regular executable file that is neither group- nor other-writable (no ownership or parent-directory check, matching Homebrew cellars).

Every stop path (timeout, violation, restart, close, drop) observes the leader via `waitid(..., WNOHANG | WNOWAIT)`, sends one-shot `kill(-pgid, SIGKILL)`, and reaps within 1 s.

## Alternatives

- **Link SecretSpec's Rust SDK.** Rejected: pulls roughly 272 crates, blocks async paths, and exposes secrets via third-party types outside agent-vm's `Zeroizing` boundary.
- **Run `secretspec get` per read.** Rejected: lacks frame, version, and capability gates, prints secrets to stdout, and can trigger `generate` write-backs.

## Consequences

- SecretSpec backends integrate into the existing proxy without exposing plaintext to guests, and `doctor` stays read-only without spawning `secretspec`.
- Accepted gaps: `Command::spawn` and stderr notices sit outside `poll` deadlines, provider helpers that call `setsid(2)` or daemonize outlive `-pgid` teardown, non-`CLOEXEC` descriptors inherited by agent-vm pass to the child, a check-to-exec window exists on the binary, and base64-declared non-UTF-8 secrets resolve as their base64 text.
- Host-memory copies include the child process, kernel pipe buffers, `serde_json` decode scratch, the zeroized frame buffer, and the idle child between phase 1 and phase 2.
