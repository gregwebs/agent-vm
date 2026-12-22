# Shipped default-tool network requests

Contributor reference and audit evidence for the `network_requests` declared in [`crates/agent-vm/src/default-tools.toml`](../crates/agent-vm/src/default-tools.toml) (emitted by `agent-vm tools print`).

## Scope and behavior

All entries are exact lowercase TLS hostnames on TCP port 443.

- In `default-tools.toml`, these are templates only: nothing grants egress until declared in a loaded config file.
- When a tool is declared, its `network_requests` (plus any inherited through its `tools` closure) become exact `tcp://HOST:PORT` hostname allowances on launch.
- Included: provider inference, OAuth token refresh, shipped Claude MCP relay, and provider model-catalog refresh.
- Excluded: browser sign-in pages, updaters, arbitrary plugins/telemetry, and custom user proxies.

## The starter's twelve destinations

Under the starter config written by `agent-vm tools print`, bare `agent-vm shell` inherits all 12 destinations via `default_tools` (all TCP/443):

```text
api.anthropic.com                     models.opencode.ai
api.openai.com                        oauth2.googleapis.com
auth.openai.com                       pi.dev
chatgpt.com                           platform.claude.com
cloudcode-pa.googleapis.com           daily-cloudcode-pa.googleapis.com
mcp-proxy.anthropic.com               daily-cloudcode-pa.sandbox.googleapis.com
```

`agy` is not part of the default starter (it prints only when requested by name) and adds `www.googleapis.com` alongside three Google hosts already in the list above.

## Evidence matrix

| Tool / version | Hosts (TCP/443) | Role | Primary source |
|---|---|---|---|
| Claude Code 2.1.286 | `api.anthropic.com`, `mcp-proxy.anthropic.com`, `platform.claude.com` | Inference/profile/roles, claude.ai MCP connectors, OAuth token refresh | [Anthropic network docs](https://code.claude.com/docs/en/network-config#network-access-requirements); audited npm tarball `claude-code-linux-x64-2.1.286.tgz` |
| Codex 0.159.3 | `api.openai.com`, `auth.openai.com`, `chatgpt.com` | API-key inference, OAuth refresh, ChatGPT subscription inference | `openai/codex` tag `rust-v0.159.3` (`model-provider-info/src/lib.rs`, `login/src/auth/manager.rs`) |
| OpenCode 1.18.34 | `api.openai.com`, `auth.openai.com`, `chatgpt.com`, `models.opencode.ai` | OpenAI inference/OAuth and credential-free model catalog refresh | `anomalyco/opencode` tag `v1.18.34` (`plugin/openai/codex.ts`, `core/src/models-dev.ts`) |
| Pi 1.3.0 / 1.4.0 (+ `pi-antigravity` 0.11.0) | `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.sandbox.googleapis.com`, `oauth2.googleapis.com`, `pi.dev` (plus `claude` and `codex` via `tools`) | Antigravity inference/quota/refresh and 4-hour `/api/models/` catalog refresh; inherits Claude and Codex hosts via `tools = ["claude", "codex"]` | `pi-coding-agent` `remote-catalog-provider.js`; `pi-antigravity` `client.ts` & `oauth.ts`; `agent-vm-images` `images/tools/pi/` |
| Antigravity CLI (`agy`) 1.5.25 | `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `oauth2.googleapis.com`, `www.googleapis.com` | Agent backend, Google token endpoint, OAuth userinfo (excludes `accounts.google.com` host browser login) | `org.agent-vm.network-requests.agent.agy` image label; audited `agent-vm-standard:local` |
| Copilot 1.0.90 | *(omitted)* | Incomplete endpoint evidence; tracked in [#340](https://github.com/gregwebs/agent-vm/issues/340) | [GitHub Copilot allowlist reference](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference) |
| `dsh`, `shell` | *(omitted)* | Multi-provider / general shell with no universal provider endpoint | `default-tools.toml` |

### `agy` ignored destinations

The following names are **not** network requests. `agy` dials them but does not
need them, so `ignore_egress` records their refusals without granting egress.

| Name | Witness |
|---|---|
| `aicode.googleapis.com` | Live run, `agent-vm-standard:local` (1.5.25), #895 flow |
| `lh3.googleusercontent.com` | Live run, `agent-vm-standard:local` (1.5.25), #895 flow |
| `play.googleapis.com` | Live run, `agent-vm-standard:local` (1.5.25), #895 flow; unauthenticated minute logged DNS denial COUNT 34 |
| `www.gstatic.com` | Live run, `agent-vm-standard:local` (1.5.25), #895 flow |

## Maintenance and acceptance

When upgrading a provider integration or standard image:

1. Re-audit exact hostnames, ports, roles, and exclusions against the pinned upstream versions and update this file, `default-tools.toml`, and expectation tests together.
2. Classify the change for native egress verification (`script/test/egress-default-deny.sh`):
   - **Enforcement-touching** (changes egress resolution, policy assembly, DNS, refusal feed, runtime assets, or test oracles): requires full `--smoke` pass on the candidate.
   - **Declaration-only** (print-only template metadata with authorization and enforcement unchanged): requires `AGENT_VM_EGRESS_CASES=NR1,NR2,NR3,P0`.
3. For a launcher release, run the unfiltered native egress matrix on the exact release candidate and assets. Record blocked runs as `BLOCKED: <command> -> <error>`, never as a pass; waiving an owed row requires explicit written approval from a reviewer other than the PR author.
