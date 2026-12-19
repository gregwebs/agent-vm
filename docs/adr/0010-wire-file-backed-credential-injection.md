# ADR-0010: Wire file-backed credential injection

## Status

Accepted.

## Context

Host OAuth and vendor CLI credentials must stay outside the guest while
long-running agent sessions survive access-token rotation. Microsandbox provides
host-only `SecretSource::File` substitution and fail-closed HTTP/1.1 request
interception.

## Decision

`launch_credentials::injection::Plan` owns credential-to-network mapping and
overlays the base network plan, preserving user egress policy, ports, and
auto-publish settings:

- **Placeholders and exact-host substitution.** Each provisioned provider writes
  only a fixed placeholder into guest config. On eligible connections, the proxy
  re-reads the host-only `<project-hash>.secrets/` token file and substitutes
  only on exact allowed hosts. Built-in placeholders in request bodies are
  forwarded unchanged even when the secret file is missing or unintercepted,
  while missing, unsafe, or unreadable secret files refuse substitution in
  headers, query strings, or URL paths.
- **OAuth and GitHub interception.** OpenCode static API keys use a seven-row
  provider table with exact-host substitution and no hook route. OAuth refresh
  routes (Anthropic, OpenAI, Antigravity) and GitHub routes intercept HTTP/1.1
  via `_intercept-hook`, failing closed on unmatched requests to policed hosts.
- **OAuth hook isolation.** Validation checks exact SNI, method, path,
  authority, encoding, and refresh-placeholder equality before taking any lock
  or touching host files. Under a per-provider, per-project host lock, the hook
  re-reads credentials against a fresh clock, enforces a 30-second attempt
  stamp, runs the host CLI in an empty `0700` directory with a cleared
  allow-listed environment and bounded process-group reap, writes the rotated
  token atomically (`0600`), and returns only typed placeholder metadata on
  stdout so no secret bytes cross the protocol channel.
- **GitHub repository scoping.** Allow-listed REST routes from
  `github-repos.json` receive the bearer token, off-list or unknown REST routes
  receive a synthesized `403`, off-list smart-HTTP strips `Authorization` for
  anonymous access, and GraphQL mutations are denied.
- **Copilot and fail-closed capture.** Copilot uses file-backed substitution
  only (no in-session OAuth refresh hook).
  `launch_credentials::provisioning::capture` fails closed before boot when a
  required provider (`anthropic` or `copilot`) yields no token, clears stale
  guest placeholders for unwired providers, prints captured providers per
  launch, and leaves `agent-vm doctor` to report credential presence and
  Claude expiry without printing token bytes.

```text
guest placeholder request
        |
        v
TLS proxy -- exact host --> SecretSource::File --> upstream bearer
        |
        +-- OAuth route --> host CLI rotates token file --> placeholder response
```

## Consequences

- Credential files never enter guest mounts or serialized sandbox config, and
  guest-state reads and replacements use descriptor-relative `O_NOFOLLOW`
  operations and exclusive temp files under the opened state root.
- Buffered OAuth and GitHub API requests are capped at 2 MiB, while smart-HTTP
  streams after header approval.
- Cross-project concurrent refreshes may duplicate host CLI work and rely on
  provider CLI locking.
