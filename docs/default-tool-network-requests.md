# Shipped default-tool network requests

Reviewed 2026-10-12 for [#328](https://github.com/gregwebs/agent-vm/issues/328);
source key F and the second Pi row added for
[#360](https://github.com/gregwebs/agent-vm/issues/360); source key G and Pi's
`pi.dev` catalog row added for
[#498](https://github.com/gregwebs/agent-vm/issues/498).
The executable source is [default-tools.toml](../crates/agent-vm/src/default-tools.toml).
This completes five provider rows (the four from #328 plus Pi's
`agent-vm-codex` extension), **not all shipped tools**: Copilot's inventory is
deferred to [#340](https://github.com/gregwebs/agent-vm/issues/340).

## Contract and scope

These are potential **TLS over TCP 443** needs: exact lowercase names, not URLs,
wildcards, CDN aliases or an allowlist. As written here they are an **inventory**,
not authority: the file is `agent-vm tools print`'s source, and nothing in it
launches or grants anything until a config file declares it (#750, ADR-0083).
Once a tool is declared, its `network_requests` **are** authority for that
launch: each name becomes an exact `tcp://HOST:PORT` allowance (ADR-0059,
ADR-0079). They provision no credentials, and they open nothing beyond that
connection: the allowance authorizes a DNS lookup of the named host only — not
arbitrary DNS — and puts the launched port on the TLS interception list, which
is host-wide once any name is allowed ([USAGE](../USAGE.md#dns-and-launch-behavior),
[ports](../USAGE.md#ports--egress)). Coverage is syntactic, not proof of
connectivity or login; see [USAGE](../USAGE.md#tool-network-requests) and
[TLS client requirements](../USAGE.md#tls-client-requirements).

```text
config declaration ──► exact hostname allowances (authority)
        │
        └─► these names, folded, are what `agent-vm shell`
            receives through the starter's `default_tools`
```

The baseline includes provider inference, post-login account validation/refresh,
the shipped Claude relay and provider-catalog refresh. Claude/Pi here use a
launcher-provisioned API key or already-acquired first-party OAuth credential.
Interactive guest enrollment/login, remote sessions and artifact live subscriptions
are outside this baseline. The list is not a set of startup prerequisites or a
claim that each session contacts every name.

Excluded: host-browser sign-in, installers/updaters, arbitrary WebFetch/Git/MCP
servers, optional plugins/telemetry and user-configured providers/proxies.
No env/argv disables those features here. Empty metadata does not mean offline.
A `tools` closure **does** fold requests: `pi` declares `tools = ["claude",
"codex"]`, so a `pi` launch grants 11 destinations while `pi`'s own list names
five. The starter's `default_tools` folds the same way, which is what makes a
bare `shell` launch grant all 12. Doctor shows at most eight entries; consult
the source for the full set if future declarations overflow.

## The starter's twelve destinations

Under the printed starter, `agent-vm shell` (and a project `shell` that carries
the same `default_tools`) takes exactly these, each TCP/443:

```text
cloudcode-pa.googleapis.com           oauth2.googleapis.com
api.anthropic.com                     pi.dev
mcp-proxy.anthropic.com               platform.claude.com
api.openai.com                        auth.openai.com
chatgpt.com                           models.opencode.ai
daily-cloudcode-pa.googleapis.com     daily-cloudcode-pa.sandbox.googleapis.com
```

`home:shell` does not inherit them: the grant belongs to the bare shell route.
`dsh` and `copilot` declare no requests, so they add nothing to the union.

## Reports a launch no longer prints

No launch prints a **tool** network-request report. A declared tool's
requests are granted, so there is nothing unmet to report; and with no
declaration there is no tool whose requests could be reported (ADR-0083). The
report renderer and its `built-in defaults` tier string were deleted in
[#783](https://github.com/gregwebs/agent-vm/issues/783). To see a declared tool's
list, run `agent-vm doctor`.

The report that **does** print is about an **image's** declared hosts
([USAGE](../USAGE.md#image-network-requests)): it is read from OCI labels before
boot, it grants nothing, and it never fails a launch. The image report's coverage
rule is the same lookup-free check the tool report used, so a covered host is
suppressed in a first report and a covered addition in a change report. None of
that proves authentication, resolution or TLS compatibility.

## Evidence matrix

All rows below are HTTPS/WSS origins on TLS/TCP 443. Source keys link to pinned
implementations or maintained primary documentation below.

| Tool / inspected version | Name | Role / condition | Source |
|---|---|---|---|
| Claude Code 2.1.286 | `api.anthropic.com` | Inference/feature flags; provisioned OAuth profile, validation and roles | A, A1 |
| Claude Code 2.1.286 | `mcp-proxy.anthropic.com` | claude.ai MCP connectors, default-enabled with that auth | A, A1 |
| Claude Code 2.1.286 | `platform.claude.com` | OAuth token exchange/refresh/revoke; already-provisioned baseline uses refresh | A, A1 |
| Codex 0.159.3 | `api.openai.com` | API-key inference default | B |
| Codex 0.159.3 | `auth.openai.com` | First-party OAuth refresh | B |
| Codex 0.159.3 | `chatgpt.com` | ChatGPT subscription inference | B |
| OpenCode 1.18.34 | `api.openai.com` | OpenAI API-key inference default | D |
| OpenCode 1.18.34 | `auth.openai.com` | OpenAI OAuth issuer/refresh | D |
| OpenCode 1.18.34 | `chatgpt.com` | OpenAI subscription inference | D |
| OpenCode 1.18.34 | `models.opencode.ai` | Credential-free provider-catalog refresh | D |
| Pi 0.87.1 + bridge 0.8.0 | `api.anthropic.com`, `mcp-proxy.anthropic.com`, `platform.claude.com` | Explicit shipped Claude bridge baseline under the same provisioned auth conditions, not all Pi adapters or a provisioning union. `claude` declares these three; a `pi` launch folds them in through its `tools` closure, so Pi's own list omits them | A, A1, E |
| Pi 1.4.0 (host) / 1.3.0 (image) | `pi.dev` | Provider-catalog refresh for `/model`: one JSON GET per provider per 4 h, cached catalog kept on failure; credential-free and not inference | G |
| Pi 0.87.1 + `agent-vm-codex` (PR A contract; pending) | `chatgpt.com` | ChatGPT subscription inference (`/backend-api/codex/responses`) carrying the provisioned placeholder. `codex` declares it; a `pi` launch folds it in through `tools` | F |
| Pi 0.87.1 + `agent-vm-codex` (PR A contract; pending) | `auth.openai.com` | Placeholder OAuth refresh on a 401, answered host-side by `_intercept_hook`; already-provisioned baseline. Declared by `codex`, folded into `pi` the same way | F |
| Pi 1.4.0 + `pi-antigravity` 0.11.0 (image-owned, ADR-0016 there) | `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.sandbox.googleapis.com` | Antigravity inference and quota; the default endpoint plus its two fallbacks, carrying the provisioned placeholder bearer | H |
| Pi 1.4.0 + `pi-antigravity` 0.11.0 (image-owned, ADR-0016 there) | `oauth2.googleapis.com` | Google token refresh when the provisioned credential's `expires` is within five minutes; answered host-side by `_intercept_hook` with placeholders after rotating the host login | H |
| Copilot 1.0.90 | omitted | **Incomplete evidence**, not absence of provider traffic; #340 | C |
| dsh | omitted | Dormant multi-provider adapter, no configured/required provider, no universal inference name; browser UI ingress is not egress | Embedded catalog |
| shell | omitted | General command shell, no universal provider destination. A bare shell still grants the requests of whatever `default_tools` names, because that grant folds their closures | Embedded catalog |

API-key and subscription modes need different subsets. OpenCode may retire its
OpenAI default when only other static providers are wired. Self-update defaults
off locally (`or_insert(false)`), but a stored true value survives: updater
traffic is excluded, not guaranteed absent. `$schema` alone proves no fetch;
`opencode.ai` is not declared. `models.dev` is a module/log name, not this host.

### A — maintained Anthropic guidance

[Network access requirements](https://code.claude.com/docs/en/network-config#network-access-requirements),
rechecked 2026-10-12, lists the three names and their roles. Its wider enterprise
firewall table also lists browser sign-in, plugin/telemetry/artifact destinations
and **`claude.ai` account authentication**. That unversioned guidance must not be
misdescribed as categorically browser-only. A1 establishes the narrower supported
post-login guest path; it does not certify every feature in the firewall table.

### A1 — pinned guest account-auth audit and excluded candidate

Official [Linux/x64 Claude Code 2.1.286 artifact](https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-2.1.286.tgz),
registry SHA-512 integrity checked during evidence collection; implementation
rechecked tar/executable SHA-256:

- tar: `4887d7125e6c5ae5bf4dd5b0c5ae04469a9e387acb9e1281636d83d8d9a683e0`
- executable: `fe503f65c6289d59c23e5b21ae44f03583f997dd33a2cbfc75ab4f96fb8fc73f`

Embedded vendor JavaScript, not merely strings, separates production origins:

| Executable byte offset / function | Relevant excerpt |
|---|---|
| 196626753, production `cn()` config | `BASE_API_URL:"https://api.anthropic.com"`, `CLAUDE_AI_ORIGIN:"https://claude.ai"`, `TOKEN_URL:"https://platform.claude.com/v1/oauth/token"`, `ROLES_URL:"https://api.anthropic.com/api/oauth/claude_cli/roles"`, `MCP_PROXY_URL:"https://mcp-proxy.anthropic.com"` |
| 199633467, `FUe` | `let n=\`${cn().BASE_API_URL}/api/oauth/profile\`; ... await ht.get(n,...)` |
| 199634447, `Jc` | `let n=\`${cn().BASE_API_URL}/api/oauth/validate\`; ... await ht.post(n,null,...)` |
| 199749467, `QUt` | `await ht.get(cn().ROLES_URL,...)` |
| 199745954, `Ojr` | Authorization-code exchange: `await ht.post(cn().TOKEN_URL,S,...)` |
| 199746694, `Ede` | Refresh: `grant_type:"refresh_token"`; `await ht.post(cn().TOKEN_URL,T,...)`; optional account fetch calls `cYn(H)` |
| 199749051, `pk` | `await ht.post(\`${cn().TOKEN_URL}/revoke\`,...)` |
| 199751180 context, `cYn` | `let n=await FUe(e)`; maps subscription/account fields |

Thus the inspected already-provisioned profile/validation/roles/refresh path uses
API/platform, not `claude.ai`. Browser authorization uses
`https://claude.com/cai/oauth/authorize`; browser/account links and OAuth client
metadata at `claude.ai` do not establish a guest fetch on that path.

There **are genuine guest `claude.ai` uses outside scope**:
`uzo()` at 197982035 returns `oe()??cn().CLAUDE_AI_ORIGIN`, and `Rr` at
211297678 builds `EOn(new URL(\`/edge-api/frame-live/${e}/ws\`,uzo()))` for optional
artifact live subscriptions. This is why `claude.ai` is excluded only from this
baseline, not from all guest traffic. Never generalize to interactive guest login,
artifact/cloud features, older/custom images or future versions; re-audit changes.
This static audit executed no binary and collected no credentialed transport trace.

### B — Codex

Tag `rust-v0.159.3`, commit `01fc69f4026735edfdf6789820549727a4867b11`:
[provider bases, lines 77 and 420–438](https://github.com/openai/codex/blob/01fc69f4026735edfdf6789820549727a4867b11/codex-rs/model-provider-info/src/lib.rs#L420-L438)
choose `https://chatgpt.com/backend-api/codex` for ChatGPT and
`https://api.openai.com/v1` otherwise;
[refresh URL, line 212](https://github.com/openai/codex/blob/01fc69f4026735edfdf6789820549727a4867b11/codex-rs/login/src/auth/manager.rs#L212)
is `https://auth.openai.com/oauth/token`.
[defaults](https://github.com/openai/codex/blob/01fc69f4026735edfdf6789820549727a4867b11/codex-rs/config/defaults.toml#L13)
independently specifies the ChatGPT base. The attempted enterprise network doc
returned “Page not found” and is not evidence.

### C — deliberately deferred Copilot

The [official allowlist reference](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference)
gives wildcard families, not a complete CLI-specific exact-name inventory.
Historical proxy hosts in `secrets.rs` constrain credential substitution and
cannot certify routing. Public `github/copilot-cli` does not expose transport.
Bounded static research of the official
[1.0.90 Linux/x64 artifact](https://registry.npmjs.org/@github/copilot-linux-x64/-/copilot-linux-x64-1.0.90.tgz)
matched registry SHA-512 integrity (tar SHA-256
`ffb3399216bccc7295cf2e7c579e6f161648fe355f6ec5eeea96ae736c1f30b1`).
Its Node SEA loader embeds `copilot.tgz`, `package/app.js`, `index.js` and
`prebuilds/linux-x64/runtime.node` (SHA-256
`d60c778cd03ef97cb261abf5f4cb9703f01fc60edfd95ba1f55693a95ae48160`).
Native strings include `https://api.githubcopilot.com`, `/mcp` and
`GITHUB_MCP_URL_OVERRIDE`; string presence/absence proves no complete inventory.
No executable, account or VM was run. **Copilot 1.0.90 is not certified.**

[#340](https://github.com/gregwebs/agent-vm/issues/340) owns the follow-up:
the Copilot image/integration upgrade maintainer, with release-review signoff,
needs version-specific readable transport evidence or a separate consented,
test-owned sanitized routing study covering individual/business/enterprise seats,
refresh/expiration, discovery and relay conditions. Accept evidenced names/ports,
roles/conditions/exclusions and docs+declarations+independent report tests together.
Never use operator credentials in this default-deny harness or widen proxy hosts
for probes. Do not guess aliases from historical credential destinations.

### D — OpenCode

Tag `v1.18.34`, commit `aec0b9a6d8898f68f923aaf08b7306d931fd9d76`:
[OpenAI plugin issuer/inference](https://github.com/anomalyco/opencode/blob/aec0b9a6d8898f68f923aaf08b7306d931fd9d76/packages/opencode/src/plugin/openai/codex.ts#L11-L12),
[responses API default](https://github.com/anomalyco/opencode/blob/aec0b9a6d8898f68f923aaf08b7306d931fd9d76/packages/llm/src/protocols/openai-responses.ts#L29),
[chat API default](https://github.com/anomalyco/opencode/blob/aec0b9a6d8898f68f923aaf08b7306d931fd9d76/packages/llm/src/protocols/openai-chat.ts#L28),
and [catalog](https://github.com/anomalyco/opencode/blob/aec0b9a6d8898f68f923aaf08b7306d931fd9d76/packages/core/src/models-dev.ts#L160-L185)
use these HTTPS origins. The catalog fetches `${source}/api.json` and
[refreshes in the background unless disabled](https://github.com/anomalyco/opencode/blob/aec0b9a6d8898f68f923aaf08b7306d931fd9d76/packages/core/src/models-dev.ts#L255-L257).

### E — shipped Pi bridge and version applicability

Image-source pin `087f8bad3de624a5dad38f1669e7dea96996371a`:[wrapper](https://github.com/gregwebs/agent-vm-images/blob/087f8bad3de624a5dad38f1669e7dea96996371a/images/tools/pi/pi.sh)
forces `PI_SKIP_VERSION_CHECK=1` and loads the bridge unless opted out;
[seed](https://github.com/gregwebs/agent-vm-images/blob/087f8bad3de624a5dad38f1669e7dea96996371a/images/tools/pi/seed-claude-bridge-config.sh)
selects the image Claude executable;
[bridge pin](https://github.com/gregwebs/agent-vm-images/blob/087f8bad3de624a5dad38f1669e7dea96996371a/images/tools/pi/bridge/package.json)
is 0.8.0 and
[standard image labels](https://github.com/gregwebs/agent-vm-images/blob/087f8bad3de624a5dad38f1669e7dea96996371a/images/standard/Dockerfile#L41-L45)
record Pi 0.87.1. A1 therefore applies to its Claude child. Pi `--version` does
not certify auth routing. This source contract is not certification of every
retained standard archive or custom/older image; static artifact inspection is
Linux/x64, not a cross-architecture routing trace. Launcher declarations do not
automatically follow image-source upgrades or regional/custom providers.

### F — `agent-vm-codex` Pi extension (pending implementation provenance)

This is ADR-0044's PR A contract, not completed shipped routing evidence.
The pinned v0.1.3 image lacks the extension, wrapper activation and registry-gated
warning clause. Reviewed PR A source is still required to establish provenance.

[`@earendil-works/pi-ai@0.87.1`](https://registry.npmjs.org/@earendil-works/pi-ai/-/pi-ai-0.87.1.tgz)
(the package Pi's bundled entry supplies), registry SHA-512 integrity checked
during evidence collection:
`sha512-X/3PfQBnnoeVdO9Cv8zHghUMglzlgNZYGNzoPnbRoGnHl3Rw3TlA2UKSUB7BRHUOxMryHXYa8dnjWZlbRheDZA==`.
In `dist/api/openai-codex-responses.js`: the codex base URL is
`https://chatgpt.com/backend-api` (line 20), `resolveCodexUrl` appends
`/codex/responses` (line 458), and the request is issued through
`options?.fetch ?? globalThis.fetch` (line 267). Under PR A's contract, `agent-vm-codex`
forces SSE for exactly that reason
([ADR-0044](adr/0044-pi-reaches-host-codex-through-an-image-owned-provider.md)),
so an image carrying A must dial these two names — and only these two:

- **`chatgpt.com`** — the inference POST.
- **`auth.openai.com`** — the extension's placeholder refresh on a 401. The
  route is host-side: the guest POSTs to the same exact name the `codex` and
  `opencode` rows already declare.

**`api.openai.com` is deliberately not declared for `pi`.** Only Pi's built-in
`openai` provider reaches it, and only with a user-configured API key, which
this baseline excludes. A `baseUrl` override in a guest `models.json` is not
part of the baseline either; PR A must refuse any inference host other than
`chatgpt.com`.

**Source pin: pending.** The extension, the wrapper's `--extension` for it and
the gated warning clause are agent-vm-images deliverables
(`images/tools/pi/extensions/agent-vm-codex.js`, `images/tools/pi/pi.sh`). That
change had not merged when this row was written, so `E`'s `087f8ba` pin —
v0.1.3 — is the pin for the **bridge** row only and predates this one. Fill in
the merge commit and the image version that ships it before the release
reviewer signs off.

### H — `pi-antigravity` Pi provider extension

Pinned at `pi-antigravity` **0.11.0** in the image's reviewed workspace
(agent-vm-images `images/tools/pi/antigravity/`); the sources below are the
published package as installed in `agent-vm-standard:local`:

```text
src/client/client.ts:18  export const DEFAULT_ENDPOINT = "https://daily-cloudcode-pa.googleapis.com";
src/client/client.ts:20  export const ENDPOINT_FALLBACKS = [
src/client/client.ts:21    DEFAULT_ENDPOINT,
src/client/client.ts:22    "https://daily-cloudcode-pa.sandbox.googleapis.com",
src/client/client.ts:23    "https://cloudcode-pa.googleapis.com",
src/client/client.ts:76      Authorization: `Bearer ${token}`,
src/auth/oauth.ts:12     export const TOKEN_URL = "https://oauth2.googleapis.com/token";
```

`ANTIGRAVITY_BASE_URL` replaces the candidate list, so a launch that grants only
`cloudcode-pa.googleapis.com` can still reach the provider by naming that
endpoint; the declaration keeps all three because the default is the `daily-`
host. `accounts.google.com` is the interactive login only — a guest never
performs it, since the host owns the login and the guest holds a placeholder.
The quota rails in `pi-quota-dispatcher` reach
`https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary` with
the same placeholder, so they are covered by the first row.

### G — Pi provider-catalog refresh

Two pins, because this row must hold for the image and for a newer host Pi: the
host `@earendil-works/pi-coding-agent` **1.4.0**, and the image's **1.3.0**
(`/opt/agent-vm/pi/node_modules/@earendil-works/pi-coding-agent` in
`agent-vm-standard:local`). Both carry the same constant in
`dist/core/remote-catalog-provider.js`:

```text
5:  const DEFAULT_CATALOG_BASE_URL = "https://pi.dev";
6:  const REMOTE_CATALOG_ATTEMPT_TIMEOUT_MS = 4_000;
7:  export const REMOTE_CATALOG_REFRESH_INTERVAL_MS = 4 * 60 * 60 * 1000;
57:  const url = new URL(`/api/models/providers/${encodeURIComponent(providerId)}`, catalogBaseUrl);
```

`withRemoteCatalog` wraps every built-in provider except OpenRouter — which is
personalized — at `dist/core/model-runtime.js:95`, and the check in that same
`remote-catalog-provider.js` at lines 87–93 skips the request when a provider was
checked less than four hours ago. So a refresh touches only the providers that
aged out, and a failure leaves the shipped or cached catalog in use: without the
declaration the guest reports `Could not refresh <provider>; showing cached
models` for whichever providers went stale, intermittently and one at a time.

Measured in the guest on 2026-11-01 with `curl`: `pi.dev/api/models/providers/deepseek`
returned `000` (`Could not resolve host: pi.dev`) while an allowlisted name in
the same run answered (`api.deepseek.com/models` → `401`, i.e. reachable and
unauthenticated).

Scope: a read-only JSON catalog under `/api/models/`, not inference, and
credential-free — it authorizes no provider API, and the `openai`/`anthropic`
baselines are unaffected. `PI_OFFLINE` is Pi's own switch to suppress these
requests and agent-vm does not set it, so `/model` reports the truth instead of
staying silent.

## Maintenance and acceptance

The author of a provider/integration or image-source upgrade owns the endpoint
audit; the release PR reviewer signs off before release approval. The named
**default-tool endpoint evidence** step in [CONTRIBUTING](../CONTRIBUTING.md#release--version-bump)
requires rechecking versions, included roles and excluded candidates. Recheck
endpoint bug reports too. Update evidence, catalog declarations and independent
expectation tests together. No online CI equality/probe is added.

Requests stay independent of `ProxySecret::hosts`: those hosts authorize credential
substitution, not a traffic inventory. Claude's current overlap is independently
evidenced, not an equality invariant. Every name above is an explicit
declaration in some `[[tools]]` block, never a derivation: Pi's own five are its
block's, and the six more it reaches arrive only through its declared `tools`
closure. OpenCode's credential-free catalog is a counterexample to deriving
requests from credentials at all.

Since 0.8.8 the native rows assert the post-#750 contract, because no launch can
print the report they used to compare: a declaration is authority (ADR-0079) and
nothing shipped is declared. NR1 requires exit 2 plus both printed commands; NR2
writes the candidate's own `tools print` to a private `$HOME` and requires a
`pi --version` launch; NR3 keeps the no-config shell marker under default deny;
P0 boots the fixture guest and requires its preflight. None of them is endpoint,
inference, sign-in or packet-enforcement evidence. `--smoke` runs those four with
the LC1/HC1/I1 positives, the D1/L1 denials and both RF1 variants, and a denial
counts only against its passing paired control.

### Which rows a change owes

Classify the whole diff by what it can move, not by where the code lives:

- **Enforcement-touching** — the diff can change which guest traffic is
  authorized, refused, resolved, intercepted or proxied, at launch or during a
  session, or can change what the rows above certify. Grant resolution, policy
  assembly and delivery, DNS, the refusal feed, runtime selection and its assets,
  and the oracles and fixtures that decide a row are all inside it;
  `crates/agent-vm/src/egress*` and `crates/harness` are examples of where that
  code lives, not the boundary. Owes the unfiltered `--smoke`.
- **Declaration-only** — print-only template data and its presentation: a
  `[[tools]]` block or the printing rules, with the no-config fallback, the
  starter's effective `default_tools` and the grants it inherits, other tools'
  resolved grants, and every authorization rule unchanged. Documentation and
  independent expectations may accompany it only while they preserve the checks
  that tell a correct grant or denial from a regression; changing row selection,
  fixtures, expected policy, verdicts, or what CI executes is enforcement-touching
  wherever it lives. Owes NR1/NR2/NR3/P0 against the same candidate and assets.

A diff that is both is enforcement-touching. The author proposes the
classification in the PR and the reviewer confirms it, and a doubt is a yes.
Unrelated changes and version bookkeeping do not raise this gate on their own. A
change to this rule needs independent review, and cannot retroactively downgrade
evidence that a rule in force at the time required.

### Recording the rows

`PASS` on every owed row is acceptance. A row the classification does not owe is
**NOT REQUIRED**. A row that was attempted but could not be reached is **NOT RUN**,
with `BLOCKED: <exact command> -> <exact error>` and the affected row ids; a row
that ran and failed stays **FAIL**. A `BLOCKED:` receipt is not a status, a pass,
or a waiver.

Only explicit written approval from an operator who is not the PR author waives
an owed row. It names the candidate, runtime and assets, the rows and variants,
the merge or release scope, the receipts, and what did pass. A merge waiver does
not carry to release, and nothing carries across a candidate or asset change.

Both classes pass ordinary CI: the boot-free shell contract, `cargo test -p
agent-vm-harness`, and the CI `egress-mutations` anchor and sample compile checks.
The guest sweep is always a manual native macOS procedure; it is not a CI run, and
it does not certify Linux (see #302).

A launcher release runs the unfiltered matrix on the exact release candidate and
assets regardless of merge classification, records every row's disposition, and
treats a conditional prerequisite that keeps a row from running as NOT RUN rather
than as a pass. See [the native harness
procedure](../CONTRIBUTING.md#default-deny-egress-harness).

### Historical #328 evidence

The 0.8.7-and-earlier NR1/NR2 rows compared Pi's `--version` stderr: all five
compiled-in requests reported unmet, or all covered under
`--allow-internet-egress`. That was [#328](https://github.com/gregwebs/agent-vm/issues/328)
evidence for requests no launch could grant, and it cannot be reproduced now —
there is no compiled-in request left to report ([ADR-0039](adr/0039-non-authoritative-tool-network-requests.md)).
Those recorded outputs stay as dated #328 evidence;
[#783](https://github.com/gregwebs/agent-vm/issues/783) deleted the renderer
that produced them. Do not cite them as a live gate.
