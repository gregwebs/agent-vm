# ADR-0025: YAML credential shielding via credentials.yaml

## Status

Accepted.

## Context

User-managed API keys stored in the host keychain
([ADR-0024](0024-host-secret-inventory.md)), host environment variables, or
SecretSpec ([ADR-0055](0055-secretspec-serve-credential-source.md)) must stay
out of guest storage and inject host-side into exact HTTPS origins and
headers, complementing built-in providers
([ADR-0010](0010-wire-file-backed-credential-injection.md)).

## Decision

- **Asymmetric authorization vs. request.**
  `~/.config/agent-vm/credentials.yaml` authorizes each `service` with exact
  origins (`domain`, defaulting to port `443`), `header`, and `format`
  (`scheme: bearer` desugars to `authorization` + `Bearer %s`). Tool
  `credentials = [...]` lists request services without granting or widening
  authority: unrequested authorizations stay inert, while unauthorized requests
  fail pre-boot (unless `--allow-missing-credentials` is passed).
- **Reject-biased, descriptor-verified YAML load.** `credential_yaml` opens the
  file with `O_NOFOLLOW`, `fstat`-checks regular-file type, ownership, and
  permissions (refusing foreign owners or group/other write, warning on
  group/other read), then parses via a `granit-parser` event guard (rejecting
  anchors, aliases, tags, directives, and extra documents) followed by pure-Rust
  `serde-saphyr` with strict `Budget`, duplicate-key, and merge-key rejection.
  Diagnostics print schema labels and indices only, never rejected names or
  values.
- **Origin, header, and port-interception policy.** Destinations must be
  canonical ASCII LDH hostnames (no IP literals, wildcards, schemes, paths,
  userinfo, queries, or fragments), `header` must be a lowercase non-framing RFC
  9110 token, `format` must be printable ASCII (at most 256 bytes) with one
  `%s`, and totals must fit microsandbox's `MAX_HEADER_CREDENTIALS` (32). Each
  origin port is unioned into `intercepted_ports` so the proxy fails closed
  instead of silently skipping non-443 origins. Authorizing an origin grants no
  network egress.
- **Two-phase descriptor value channel.** Phase 1
  (`launch_credentials::provisioning`) resolves requested authorizations before
  sandbox creation and drops secret values. Phase 2 supplies values to
  microsandbox's per-launch `CredentialResolver` over a private launch-config
  descriptor right before `fork`, keeping plaintext out of durable
  `SandboxConfig`, state dirs, argv, and databases.
- **Credential sources (`keychain`, `env`, `secretspec`).** Omitted `source`
  reads `dev.agent-vm.credentials`. `source: env` captures and unsets
  `apiKey.name` in `main()` before Tokio starts, refusing `AGENT_VM_*`,
  `XDG_STATE_HOME`, and `XDG_CACHE_HOME` (`doctor` withholds paths supplied by
  those vars whenever `credentials.yaml` is unusable). `source: secretspec`
  reads via `secretspec serve --read-only`
  ([ADR-0055](0055-secretspec-serve-credential-source.md)).
- **Guest env ownership and `sentinelEnv`.** Owned `apiKey.name` variables
  publish `proxy-managed` last when `sentinelEnv: true` and resolvable.
  Otherwise they suppress provider env and tool `env` (refusing launcher-owned
  keys at load time and `sentinelEnv: false` names defined in boot image
  metadata, failing closed if metadata is unreadable).
- **Same-named built-in replacement.** An entry matching a built-in provider
  (`anthropic`, `openai`, `opencode-static`, `copilot`, `antigravity`)
  completely replaces that provider's credential handling for launches
  requesting it with no fallback (`capture_decision`: `provisioned &&
  !replaced`). Built-in placeholders, proxy `FileSecret`s, and OAuth hooks are
  suppressed while guest-HOME links, bypass configs, and Copilot
  `trusted_folders` stay intact. Replacing `openai` or `opencode-static` drops
  OpenCode's derived BYO rows, and replacing `opencode-static` retires
  OpenCode's default `model` pin.
- **`--allow-missing-credentials` and `doctor`.** The launch flag downgrades
  missing YAML authorizations and unavailable required YAML sources to warnings
  without bypassing malformed YAML, invalid `SecretValue`s, image `ENV`
  conflicts, or built-in required-provider bails. `agent-vm doctor` reads
  `credentials.yaml` lock-free to report replaced providers without probing
  keychain values.

## Alternatives

- **Write resolved YAML values into host `.secrets/` files like built-in
  providers.** Rejected to avoid plaintext files on disk for user-managed
  secrets.
- **Fall back to built-in providers if a replacing YAML source fails.**
  Rejected because silent fallback would re-expose built-in placeholders the
  user opted out of.

## Consequences

- `agent-vm` writes no plaintext values to durable artifacts, while process
  memory, launch descriptor pages, TLS buffers, OS swap, core dumps, same-uid
  inspection, and `/proc/<pid>/environ` for `source: env` remain outside
  application guarantees.
- Phase 2 resolves per rule occurrence, so rotating a secret mid-launch can
  leave rules with different snapshots, and rotation never reaches running
  sandboxes.
- Declaring a non-443 credential port intercepts TLS for every host on that
  port, and concurrent launches of the same project where one replaces a
  built-in provider and one does not can race on shared guest state.
- `session.rs` creates PID-unique sandboxes without calling
  `Sandbox::start`/`start_detached`, and a failed Phase-2 resolve can leave a
  `Stopped` DB row carrying references only.
