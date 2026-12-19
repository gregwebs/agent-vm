# ADR-0083: No compiled-in runtime tools; shipped definitions are templates

## Status

Accepted.

## Context

Shipping a compiled-in tool catalog alongside `agent-vm tools print` put runtime authority inside the binary rather than in files the user reads, diffs, or approves. It also coupled template printing to launch loading, risking launch or `doctor` failures from print-only templates. Removing the compiled-in catalog makes `[[tools]]` declarations the sole source of agent launch verbs ([ADR-0079](0079-declaration-is-the-launch-authority.md)).

## Decision

1. **Declarations are the only agent launch verbs.** With no readable `[[tools]]` declaration in the user config, project config, or sourced files, only the synthesized `shell` fallback and `run`/`--` remain.
2. **`default-tools.toml` holds print-only templates plus the runtime `shell` block.** `agent-vm tools print` decodes the full file as templates, and untyped TOML inspection reads template names and `tools` closure edges to build refusal messages for unconfigured verbs. Named-only templates (such as `agy`) are omitted from the no-argument starter and printed when requested by name. Only the `shell` block is extracted and decoded for the runtime fallback so errors in print-only agent templates cannot break `shell` or `doctor`.
3. **Unconfigured template names exit 2 with copy-paste fixes.** Launching an unconfigured template verb prints both the new-file command and the block-only append command (including its `tools` closure, trimmed to missing names).
4. **`default_tools` resolves only against declared tools.** Referencing an undeclared shipped name is a config error.
5. **`setup` verifies only declared tools.** If no tools are declared, `setup` still boots and verifies the image. If configuration loading fails, `setup` fails without verifying.
6. **Closure inheritance without duplicate `CODEX_HOME`.** `shell` declares no `CODEX_HOME`, and `pi` declares `tools = ["claude", "codex"]`, inheriting `codex`'s environment and hosts through closure folding while bare `shell` inherits them through `default_tools`.
7. **Bare `agent-vm` prints help.** Running `agent-vm` with no subcommand prints help rather than booting `shell`.
8. **Starter egress scope.** Under the starter emitted by `agent-vm tools print`, bare `shell` inherits 12 exact TCP/443 destinations via `default_tools`: `cloudcode-pa.googleapis.com`, `oauth2.googleapis.com`, `api.anthropic.com`, `pi.dev`, `mcp-proxy.anthropic.com`, `platform.claude.com`, `api.openai.com`, `auth.openai.com`, `chatgpt.com`, `models.opencode.ai`, `daily-cloudcode-pa.googleapis.com`, and `daily-cloudcode-pa.sandbox.googleapis.com`. `home:shell` does not inherit them.

## Alternatives

- **Keep the compiled-in catalog as a first-run fallback**: rejected because runtime authority would remain hidden inside the binary.
- **Auto-write the starter config on first launch**: rejected to avoid unconsented writes into the protected config directory ([ADR-0038](0038-config-dir-exposure-guard.md)).
- **Decode the whole `default-tools.toml` at launch**: rejected so a broken print-only template cannot break fallback `shell` or `doctor`.

## Consequences

- First-time users generate or append tool definitions via `agent-vm tools print`.
- `doctor` and `--help` list only `shell` until at least one tool is declared.
- Any generated starter config using `default_tools` triggers verified user-config reading ([ADR-0040](0040-persisted-user-network-authority.md)) and grants its declared egress ([ADR-0059](0059-user-tool-requests-as-egress-authority.md)).
