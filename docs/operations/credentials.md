# Credentials and secrets

What a launch provisions, your own stored values, and the credential sources.

## What each verb gets

A launch only captures, injects and proxies the credentials its verb
**provisions**: its own `credentials`, plus those of every tool it names in
`tools`, transitively — and, for the bare shell route, the effective
`default_tools` closure. `agent-vm codex` never captures your Anthropic token;
`agent-vm claude` never captures your OpenAI one. `agent-vm shell` provisions
all five when the starter's `default_tools` names the six agents; a config that
writes no `default_tools` provisions nothing on a shell launch. `agent-vm
doctor` prints each verb's resolved set as `provisions=…` next to its
`credentials=…` requirement set.

The guest's `~/.claude`, `~/.copilot` and `~/.config/opencode` symlinks are
created on every launch regardless — they are furniture, not capability. What a
guest can *use* is the placeholder plus its proxy substitution entry, and
neither exists for a provider the verb did not provision.

Reads from the host:

- `~/.claude/.credentials.json`, or on macOS the keychain item
  `Claude Code-credentials`, whichever expires later (Claude;
  [ADR-0056](../adr/0056-macos-keychain-as-a-host-credential-location.md))
- `~/.codex/auth.json` (Codex, OpenCode OAuth)
- `~/.local/share/opencode/auth.json` (OpenCode static API providers)
- `~/.pi/agent/auth.json` `antigravity` (Pi and, when provisioned, agy)
- `gh auth token` (git/gh)

The guest gets placeholder strings; the proxy substitutes on the wire.
Each built-in secret substitutes in headers only, on its exact hosts. A
placeholder in a request body — typically a transcript quoting `env` output or
a guest `auth.json` — reaches any destination unchanged: it is a marker, not a
token. The same placeholder in a header, query string or request line is refused
when its secret cannot serve the request: the destination is not covered, the
destination could not be verified, or the sandbox could not read the real value.
The refusal is a `403` whose `code` is `secret_policy_denied`. Its `message`
names the refused credential, where the placeholder was sent, the destination and
the reason (with the destinations the secret does cover, when the destination is
not one), then agent-vm's remedy: signing in again inside the sandbox will not
fix it; run `agent-vm access` outside the sandbox. The facts sentence for the
Anthropic placeholder, in a header sent to `api.deepseek.com`:

> Blocked: MSB_AGENT_VM_ANTHROPIC_UNUSED was sent in a request header to
> api.deepseek.com; it is substituted only for api.anthropic.com,
> platform.claude.com and mcp-proxy.anthropic.com.

See [Troubleshooting](../../USAGE.md#troubleshooting) for an agent that shows only
`Failed to authenticate. API Error: 403`.
Real tokens live in `${XDG_STATE_HOME}/agent-vm/<hash>.secrets/` (0700)
on the host, **outside** the bind mount the guest sees. A SHA-256
snapshot of the three credential files is taken at launch and
re-checked on exit; unexpected mutations print a warning.

OpenCode and `shell` launches also capture the supported static OpenCode IDs:
`zai`, `zai-coding-plan`, `zhipuai`, `zhipuai-coding-plan`, `kimi-for-coding`,
`moonshotai`, and `moonshotai-cn`. Each is stored in its own 0600 sibling file
and substitutes only on its exact provider host; static keys refresh on
relaunch, not during a running session.

The proxy re-reads each configured host-only token file on every eligible
connection. For Claude/Codex/Antigravity, an expired bearer triggers an OAuth
hook that validates the exact request, runs `claude -p`/`codex exec`/a host Pi
one-shot on the host, and returns placeholders only (Antigravity answers with
both placeholders so a client that replaces its token keeps its refresh grant);
an unavailable or failed refresh returns a
credential-free temporary-unavailable response rather than exposing a token. GitHub
credentials are sent only to the per-launch repository allow-list, so off-list
API calls receive a proxy denial or anonymous smart-HTTP request without the
host bearer. GraphQL mutations are denied until they have a sound
repository-scoped authorization design; use an allow-listed REST route where
available. Copilot has no in-session refresh path: relaunch to recapture an
expired Copilot token.

## Credential-free agents (`pi`, `dsh`) and optional injection (`agy`)

`pi` and `dsh` declare no `credentials` on purpose: both are multi-provider
agents that enroll or configure providers **inside** the guest, so neither
inherits a provider's pre-boot hard bail. Sign in (or paste an API key) in the
guest instead, and it persists per project:

- `pi` keeps user state under `~/.pi/agent`.
- `dsh` keeps its whole home under `~/.dsh` (profiles, sessions, and the
  `~/.dsh/.credentials.yaml` document the Models UI writes). Its shipped
  default command is `dsh web`, so reach the UI with `--publish` or
  `--auto-publish`:

  ```sh
  agent-vm --auto-publish dsh --yes
  ```

  Anthropic and OpenAI support needs no extra plugin: the harness mounts its
  built-in `llm-pi-ai` multi-provider adapter dormant, so pick the provider in
  the Models UI and store its key (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or
  `DEEPSEEK_API_KEY` for the default DeepSeek provider). Community plugins are
  not baked into the image; add one in the guest with
  `dsh plugin --profile web add <package>` (pnpm is installed).

`agy` (Google's Antigravity CLI) declares `credentials = ["antigravity"]` in
its shipped template. The requirement is optional: no host Google login still
boots the guest signed out so you can sign in interactively.

- **Host source:** the host Pi login in `~/.pi/agent/auth.json` `antigravity`
  (never a host agy file). Capture writes the real access token only to the
  host-only `<state>.secrets/antigravity` and puts placeholders in both guest
  documents: Pi's `auth.json` row and agy's
  `<state>/home/.gemini/antigravity-cli/antigravity-oauth-token`.
- **Supported layout:** the template passes
  `--gemini_dir=/agent-vm-state/home/.gemini` and
  `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`, so agy 1.5.25 reads that placeholder
  file instead of a keyring in both non-root and `--root` modes. The `.gemini`
  state lives under the project's `<state>/home` and persists.
- **Proxy hosts:** the provider's four static substitution hosts are the four
  Pi hosts. agy's four declared requests already include `www.googleapis.com`
  (its userinfo call), and the proxy appends that host to the Antigravity
  substitution list per launch only when the launch's declared tool requests
  include it. The proxy substitutes the placeholder bearer; the host-side Pi
  one-shot rotates an expiring login, and guest refresh grants receive both
  placeholders.
- **No host login:** no secret, route or placeholder is created; guest sign-in
  works as before. Sign-in prints a URL in the guest; open it in the **host**
  browser, sign in, and paste the code into the guest terminal.
- **Guest login is overwritten when the host login exists.** A Pi-only launch
  with a host login also writes agy's placeholder, following the Codex
  overwrite precedent.
- **Unsupported guest layout opt-out:** if you copied a pre-#852 `agy` block,
  use a custom `--gemini_dir`, or run a keyring-only build, opt out launch-wide
  by replacing `antigravity` with a same-named `credentials.yaml`
  authorization, or by removing `credentials` from the agy block **and** making
  sure no other provisioned tool in the launch closure still names Antigravity
  (a `tools` edge or shell default that reaches `pi` keeps it provisioned). The
  opt-out suppresses capture, the proxy secret and the `/token` route, so
  interactive sign-in is not intercepted. Edit an existing `[[tools]]` block
  in place; appending a second `agy` block is a load error. If you replace the
  block from `agent-vm tools print agy`, remove the old block first.
- `GEMINI_API_KEY` with `"modelProvider": "gemini"`, or ADC through
  `GOOGLE_APPLICATION_CREDENTIALS`/`AGY_ADC_AUTH`, are guest-side configuration.
  Neither mode was verified in this release. The evidence document lists the
  hosts each would likely need (`generativelanguage.googleapis.com` for the key
  mode; `iamcredentials.googleapis.com` and `sts.googleapis.com` for ADC) as
  unverified candidates **outside** the four declared names, so under the
  default-deny policy they may be refused until you authorize that egress
  yourself.

"Declares no `credentials`" is not the whole story for `pi`, though: it also
declares `tools = ["claude", "codex"]`, so a `pi` launch **provisions** the
Anthropic and OpenAI credentials **without requiring** either
([ADR-0017](../adr/0017-tool-declared-provisioning.md) alternative 2). The
first edge is what makes the shipped `claude-bridge` provider work with no
in-guest login: `agent-vm pi` writes the Anthropic placeholder into the
project's `~/.claude/.credentials.json` and registers the proxy substitution, so
the Claude Code child the bridge spawns reaches Anthropic with your **host**
credential. The second writes `/agent-vm-state/codex/auth.json`, which the
`agent-vm-codex` provider carries to `chatgpt.com` on an image carrying PR A
([ADR-0044](../adr/0044-pi-reaches-host-codex-through-an-image-owned-provider.md)).
Six consequences are worth knowing:

- **Host API keys are not forwarded.** agent-vm does not publish host
  `ANTHROPIC_API_KEY`/`OPENAI_API_KEY` into the guest (#163). To use an exported
  key, authorize it with `source: env` (see
  [Authorizing a stored value for injection](#authorizing-a-stored-value-for-injection)).
- **An in-guest `claude login` cannot complete once the host has a credential.**
  The launch registers the `POST platform.claude.com/v1/oauth/token` intercept
  route, and the hook answers token *refresh* grants only: an authorization-code
  exchange is rejected and Claude Code reports a bare `OAuth error … status code
  400`. With **no** host credential nothing is registered, so `claude login`
  works — that is exactly the case where you would want it.
- **An in-guest `pi` `/login openai-codex` cannot complete, and an existing
  guest `openai-codex` login cannot refresh, once the host has a Codex login.**
  The same rule, one provider over: the `POST auth.openai.com/oauth/token`
  intercept route answers placeholder refresh grants only, so an
  authorization-code exchange (403) and a real refresh token both fail. The
  mirror of the `claude login` bullet above, with the same shape: with **no**
  host Codex login, nothing is registered and `openai-codex` works normally.
  Workarounds: use the host-backed `agent-vm-codex/*` provider (which needs an
  image carrying that extension), or launch from a host with no Codex login.
- **A host Codex login overwrites a credential at `/agent-vm-state/codex/auth.json`.**
  Successful capture replaces tokens stored there, for example by a prior
  `agent-vm codex`/`shell` launch or an explicit `CODEX_HOME`, with agent-vm's
  placeholder. `pi` itself declares no `CODEX_HOME`, but it declares
  `tools = ["claude", "codex"]`, so its closure inherits the pair; it still has
  no guest-HOME `.codex` link, and this does not overwrite an arbitrary
  HOME-relative in-Pi `codex login`.
  With no host Codex login the file is left byte-for-byte alone.
- **An image that ships the `pi-claude-bridge` provider must also carry a
  working `claude` executable.** The default boot image ships Pi with the
  image-owned `pi-claude-bridge` extension, whose Claude Code child is the same
  image's `claude` binary. An image that ships that provider but omits the
  `claude` **executable** ships a bridge that cannot spawn anything: the seed
  hook no-ops and every turn fails with `Native CLI binary … not found`. That is
  an image problem — installing software is the image's job, so rebuild the image
  with `claude` (or select an image that already has it). A custom Pi image that
  deliberately uses another provider does not need the bridge, so this does not
  apply to it.
- **The catalog declaration is separate from the image.** The shipped `pi` tool
  declares `tools = ["claude", "codex"]`, which provisions Anthropic through
  Claude Code's credential and OpenAI through Codex's. A custom catalog that
  copies that declaration must also resolve `claude` and `codex` tools (or their
  `credentials` requirements); otherwise the declaration fails on a
  **dangling-tool error**, which is a *config* problem, not an image one. Merely
  having either installed in the image does **not** synthesize the catalog entry
  or its provisioning edges — drop the reference or declare the credential
  requirement directly if the catalog deliberately omits one.

**A launcher release newer than your image.** The `pi` provisioning edge above
is applied by the **launcher**, so it takes effect on any image, while the
`agent-vm-codex` provider only exists on an image that carries the extension.
Until you adopt such an image — retained images stay put until you choose a new
one ([ADR-0035](../adr/0035-consume-user-owned-boot-images.md)) — a `pi` launch
from a host with a Codex login still installs the `auth.openai.com` intercept
route and still writes the guest `codex/auth.json` placeholder. No token byte
reaches the guest, but the two consequences above (blocked in-guest
`openai-codex`, overwritten guest Codex state) apply **without** offering the
`agent-vm-codex/*` workaround. The workaround arrives with the image, not with
the launcher.

## Storing your own secret values

`agent-vm secret` manages values **you** give agent-vm directly, for a
credential no agent CLI keeps a file for. They live in the host OS credential
store (macOS Keychain, Linux Secret Service) under agent-vm's own namespace,
`dev.agent-vm.credentials` — separate from Docker's `com.docker.sandboxes` and
from microsandbox's own registry entry. agent-vm never reads or writes those.

```sh
agent-vm secret set anthropic                       # hidden prompt
printf '%s' "$ANTHROPIC_API_KEY" | agent-vm secret set anthropic
agent-vm secret ls
agent-vm secret rm anthropic
```

- **The value is never an argument.** `agent-vm secret set SERVICE VALUE` and
  `--token VALUE` are **refused**, not warned about: the shell history and the
  process argument list would both expose the value. Pipe it on stdin, or run
  the command with no value for a hidden interactive prompt. Note that refusing
  the value stops agent-vm from storing or printing it; it cannot un-type it —
  if you typed it on the command line, the shell has already recorded it in its
  history, so treat it as exposed and rotate it.
- **A name is metadata, not a secret.** Names are shown by design (`secret ls`
  lists them, `set`/`rm` echo the name on success), and the accepted alphabet is
  a superset of the characters real API keys use. If you accidentally type a key
  in the `SERVICE` position, agent-vm will *accept* it as a name and print it —
  argv, shell history and listings are all on the record. A key typed on the
  command line should be treated as exposed.
- **A credential-shaped name warns, and is still accepted.** `set` and `rm`
  print one warning line on stderr when `SERVICE` has a known key prefix
  (`sk-`, `sk_`, `ghp_`, `gho_`, `ghs_`, `xoxa-`/`xoxb-`/`xoxp-`/`xoxr-`/
  `xoxs-`, `gloas-`, `AIza`, `AKIA`) or is a single long token (32+ characters
  mixing digits, letters and
  at least twelve distinct characters). It is a **warning, never a refusal**:
  the naming rule is unchanged, and a false positive costs one line. The warning
  describes the shape and does not repeat the name — the name may *be* the
  value, so repeating it would re-expose it in terminal capture and support
  logs. `secret ls` does not warn: it lists names by design and would repeat the
  line per row. A name is public-to-output metadata in every other respect too:
  it lands in this listing, in the names-only inventory, in your shell history
  and in the process argument list.
- **Names are case-folded to ASCII lowercase.** A name is 1-64 characters from
  `[a-zA-Z0-9._-]`, starting with a letter or digit; letters are folded, so
  `Anthropic`, `ANTHROPIC` and `anthropic` are the **same** credential (keychain
  accounts are case-sensitive, so folding is what stops three spellings becoming
  three invisible entries). The folded name is what `secret ls` prints and what
  the keychain stores, so type a name here and not a key.
- **The accepted value shape is narrow, on purpose.** Printable ASCII
  (`0x20`-`0x7E`), 1-4096 bytes, no leading or trailing space. A multi-line,
  non-ASCII or NUL-containing credential is rejected at storage time rather than
  stored and rejected later.
- `ls` prints **names and storage status only** — never a value, not even part
  of one. `stored` means the keychain answered; `missing` means it answered and
  found nothing; `unavailable: …` means it could not be asked (locked, denied,
  or no Secret Service running), including a read agent-vm abandoned because the
  platform call never returned — see the macOS keychain prompt note below.
  Lock contention is a command-level error: `secret ls` exits non-zero with no
  rows, not an `unavailable:` row, even when the inventory is empty (agent-vm #291).
- **An empty listing proves nothing about the keychain.** It exits zero and
  means only "no names are tracked"; no probe ran. A listing with any
  `unavailable:` row exits non-zero, so a script is never told everything is
  fine when agent-vm could not see the store.
- **Storing a value does not authorize its use.** The only thing that reads a
  stored value back is an *authorized launch* (see below); `secret` never prints
  one, and `ls`/`doctor` remain structurally unable to. Authorization, and any
  injection into a request, is separate host configuration. See the
  [credential shielding specification](../specs/credential-shielding.md) and
  [ADR-0025](../adr/0025-yaml-credential-shielding.md).
- **No secret-store fallback, ever.** If the platform credential store is
  unavailable, the operation fails with a classified message. agent-vm never writes a value to a
  plaintext file, and never degrades to an environment variable. An environment
  source exists only when an authorization explicitly selects it.

agent-vm keeps a **names-only** record of what it has stored at
`~/.config/agent-vm/secret-inventory.json` (mode 0600), beside a
`.secret-inventory.lock` (0600). The file lists service names and nothing else;
its own `note` field says so. It is not an authorization list. Deleting it
loses only the *listing*: the stored values are untouched and
`agent-vm secret rm NAME` still works by name. If you hand-edit it, a
malformed file or an invalid name is a hard error on every verb, naming the
file and telling you to delete it to reset the listing — agent-vm never
silently resets a file you wrote.

## Authorizing a stored value for injection

A stored value does nothing until you *authorize* it: name the exact HTTPS
origin and the exact request header it may occupy, in
`~/.config/agent-vm/credentials.yaml`. There is no approval registry and no
generation CLI — editing the file **is** the authorization, and re-editing it is
reauthorization.

```yaml
credentials:
  - service: my-service          # the name you used with `agent-vm secret set`
    required: true               # fail before boot if it is missing/unreadable
    apiKey:
      name: MY_SERVICE_KEY       # the guest environment variable this owns
      sentinelEnv: true          # put `proxy-managed` there (default: false)
      inject:
        - domain: api.my-service.example   # bare host means HTTPS 443
          header: x-api-key
          format: "%s"                     # exactly one %s
        - domain: api-2.my-service.example:8443
          scheme: bearer                   # shorthand for authorization + "Bearer %s"
```

### Reading the value from a host environment variable (`source: env`)

Prefer keychain storage. For workflows that need an exported key, authorize the
host variable explicitly in `~/.config/agent-vm/credentials.yaml`:

```yaml
credentials:
  - service: openai
    source: env
    apiKey:
      name: OPENAI_API_KEY
      sentinelEnv: true
      inject: [{domain: api.openai.com, scheme: bearer}]
```

The host and guest variable names match. For a launch, a requested, authorized
env source's value is captured once before any child of that launch is spawned
and removed from agent-vm's environment, so the launch's `msb`, `git` and `gh`
children do not inherit it. Verbs that select no credentials — `agent-vm msb
<verb>` and `agent-vm setup` — do not remove it, so this is a per-launch
guarantee, not a scrub of every process. The parent shell
keeps its variable. Set-but-empty means unset; rotation takes effect on the next
launch. There is no keychain fallback. Names agent-vm reads as its own
configuration (`AGENT_VM_*`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`) are refused
because removing them would change launcher configuration. Same-uid inspection
of the launcher, including Linux `/proc/<pid>/environ`'s initial environment
block, is out of scope ([ADR-0025](../adr/0025-yaml-credential-shielding.md)).

**Exported keys stay on the host.** An exported
`ANTHROPIC_API_KEY`/`OPENAI_API_KEY` is not copied into the guest. To use one
through shielding:

```yaml
credentials:
  - service: anthropic
    source: env
    apiKey:
      name: ANTHROPIC_API_KEY
      sentinelEnv: true
      inject: [{domain: api.anthropic.com, header: x-api-key, format: "%s"}]
  - service: openai
    source: env
    apiKey:
      name: OPENAI_API_KEY
      sentinelEnv: true
      inject: [{domain: api.openai.com, scheme: bearer}]
```

A same-named entry replaces the built-in's credential handling; see the
replacement table below. Egress must still allow the origin.

### Reading the value from SecretSpec (`source: secretspec`)

[SecretSpec](https://secretspec.dev) is a declaration and resolution layer over
many provider backends. If you already keep the key there, authorize it as a
source instead of copying it into agent-vm's keychain:

```yaml
credentials:
  - service: deepseek
    source: secretspec
    secretspec:
      executable: /opt/homebrew/bin/secretspec       # required, absolute
      manifest: /Users/me/.config/agent-vm/secretspec.toml  # required, absolute
      profile: default                               # required
      scope: agent-vm                                # optional
      name: DEEPSEEK_API_KEY                         # optional, default apiKey.name
      reason: agent-vm launch                        # optional SecretSpec audit reason
    required: true
    apiKey:
      name: DEEPSEEK_API_KEY
      sentinelEnv: true
      inject: [{domain: api.deepseek.com, scheme: bearer}]
```

`service` still names the authorization and `secretspec.name` names the secret
in your SecretSpec manifest (default: `apiKey.name`). Everything else about the
entry — `required`, `apiKey`, `inject`, the origin/header/format rules, the
ownership rules for `apiKey.name` and replacement of a same-named built-in —
works exactly as for the other two sources. `source: keychain` may be written
literally; it is the default.

The `secretspec:` table is allowed only with `source: secretspec`, and only in
user configuration: no project file can select this source. `executable` and
`manifest` must be absolute and normal paths (no `.`, `..`, `//` or trailing
`/`). There is deliberately **no** `provider` key — the provider comes from your
SecretSpec manifest, with `providers = [...]` on a secret or profile. Unsupported
declarations are refused by name rather than approximated: `provider`, `as_path`,
`representation`, `generate`, `default`, `value`, `prompt`, and any unknown key.

agent-vm requires **SecretSpec 0.21 or newer** and runs exactly
`<executable> serve --read-only` with the working directory `/` — never a shell,
never a `PATH` lookup, never your project directory. Install it through
Nix/devenv, or take a version-pinned release and verify it against the published
checksum before you run it; then set `executable` to the absolute path. Do not
pipe an install script into a shell: it decides for itself which bytes to run, and
`executable` then names whatever it left behind — the same reason `agent-vm`
pins this path rather than searching `PATH`. `agent-vm doctor` prints the path it
will run.

**agent-vm only reads.** It never sets, generates or prompts for a value: no
`resolver.set`, no `resolver.delete`, no `resolver.release`, no `client.prompt`
(the server's prompt request is answered "method not found" and the read
continues). A secret that would have to be generated or prompted for is a
failure, not a write. Keep one writer per SecretSpec entry, and do not also
`agent-vm secret set` the same service. Rotation is launch-scoped: a value
changed in SecretSpec applies to the next launch, not to a running sandbox.

What to expect when it fails (each message names the service and what to fix,
never a value):

- `secretspec.executable` missing or not executable → install SecretSpec 0.21+
  and point `executable` at it.
- `serve --read-only` exits before the handshake, or speaks another protocol
  version, or does not offer `resolver.get` **and** `resolver.release` → install
  a 0.21-or-newer SecretSpec; agent-vm tells you which of these it saw.
- The session offers `resolver.set`/`resolver.delete`, or answers unusable
  `limits` → agent-vm refuses the session and sends no read.
- SecretSpec refuses the manifest, profile or scope → check with
  `secretspec check --no-prompt --file <manifest> --profile <profile>`.
- The provider denies access, needs an unlock or sign-in, or returns something
  that is not a plain value (binary, or an `as_path` declaration) → unlock it, or
  fix the declaration. An `as_path` declaration is refused, never resolved to a
  path.
- The secret is `missing` or `undeclared` → set it in SecretSpec, or check that
  the service's scope covers it; `agent-vm doctor` shows the configured
  manifest, profile and scope.
- The read outlived its bound (a provider waiting on an unlock) → unlock and
  retry. A still-unanswered read prints one `warning:` line first.

The exact mapping from every SecretSpec outcome to one of these is
[ADR-0055](../adr/0055-secretspec-serve-credential-source.md), the single
contract for this source.

`SECRETSPEC_*` variables are **not** passed to the child, so a host
`SECRETSPEC_FILE`/`SECRETSPEC_PROVIDER` cannot redirect the manifest or the
provider. Everything else in agent-vm's environment is inherited, because
provider CLIs need their own variables (`OP_*`, `VAULT_*`, `AWS_*`) and an `env`
provider's input *is* a variable. That is **trusted input**, stated rather than
hidden: a provider that reads `OP_*`/`VAULT_*`/`AWS_*` — or its own `env`
variable — uses them exactly as a hand-run `secretspec` would, and agent-vm
neither scrubs nor emits a value there. One credential cannot reach another: a
host variable captured by a `source: env` entry is removed from agent-vm's
environment before any child of that launch is spawned, so SecretSpec's own
`env` provider cannot read it.

For the keychain example above, request `my-service` in a user or project
`config.toml` (any source is requested the same way, by service name):

```toml
[[tools]]
name = "my-agent"
command = "my-agent"
credentials = ["my-service"]
```

What to expect:

- **The value never enters the guest.** The request to the authorized origin
  carries it; the guest sees only the placeholder
  (`sentinelEnv: true`) or nothing at all (`sentinelEnv: false`, the default).
  Injection does not depend on `sentinelEnv`.
- **Only the exact origin.** A bare `domain` means port 443; an explicit port is
  exact. A request to another port, another host, or over cleartext is
  *forwarded uninjected* — not blocked, and not an error.
- **Each credential's port is declared as TLS-intercepted.** The runtime decides
  TLS interception per **port**, so agent-vm adds the credential origin's port
  to the launch's intercepted ports (unioning it with the default 443 and
  anything already configured). Declaring a port intercepts TLS for **every**
  host on that port, not only the credential's origin — that is the cost of a
  per-port interception decision, so prefer the default 443 unless the service
  really lives on another port.
- **Authorization does not grant egress.** Egress is denied by default; an
  authorized origin also needs `--allow-internet-egress` (or a numeric allowance).
  A denied destination never reaches injection.
- **Rotation is launch-scoped.** A value rotated with `agent-vm secret set` —
  or changed in SecretSpec for a `source: secretspec` entry — while a sandbox
  runs is *not* picked up; the next launch uses the new value.
- **Malformed authorization fails closed.** An unreadable, foreign-owned,
  group/other-writable, symlinked or malformed `credentials.yaml` refuses a
  launch that requests a credential, with a message naming the file but never
  its contents. A launch that requests nothing is unaffected.
- **Names owned by an authorization win.** If `apiKey.name` is
  `OPENAI_API_KEY`, agent-vm suppresses any provider-forwarded variable of the
  same name and refuses a tool-declared `env` key of the same name. Names agent-vm itself must
  publish (`IS_SANDBOX`, `LANG`, `PATH`, `HOME`/`USER`/`LOGNAME`, the `MSB_`
  namespace) cannot be authorized as `apiKey.name` at all. A `sentinelEnv: false`
  variable the boot image defines is refused, and unreadable image metadata
  fails the launch closed rather than risking a value that should have been
  unset.
- **A same-named built-in is replaced, completely.** An entry named `anthropic`,
  `openai`, `opencode-static`, `copilot` or `antigravity` is a precedence-setting
  authorization: for a launch that *requests* that name, it takes over the
  built-in provider's **credential handling**, and there is **no fallback** to
  the built-in if the authorized value is unavailable — falling back would
  downgrade a shielded credential to a guest-visible placeholder you never asked
  for. The built-in's **configuration and persistence** are untouched. An entry
  nothing requests changes nothing at all.

| provider | credential handling the entry replaces | configuration/persistence kept |
|---|---|---|
| `anthropic` | host `~/.claude/.credentials.json` (or the macOS keychain item) capture, the guest `claude/.credentials.json` placeholder, the proxy secret and its OAuth refresh route, the built-in's required-credential bail | `claude/settings.json` and `claude.json` onboarding bypasses, the `.claude` guest-HOME link, the state dir |
| `openai` | host `~/.codex/auth.json` capture, the guest `codex/auth.json` placeholder, the proxy secret and its OAuth refresh route, OpenCode's synthetic `openai` row | `codex/config.toml`, the `.codex`/`CODEX_HOME` wiring |
| `opencode-static` | every BYO API-provider row read from the host `~/.local/share/opencode/auth.json` and its host token file, OpenCode's synthetic guest rows, agent-vm's `model` pin | `opencode-config/opencode.json` (`$schema`, `autoupdate`), user-authored guest `auth.json` rows |
| `copilot` | host device-flow capture, the `copilot/config.json` `github_token` placeholder, `COPILOT_GITHUB_TOKEN`, the proxy secret | `copilot/config.json` `trusted_folders` (so a fresh state dir does not prompt "do you trust this folder?") |
| `antigravity` | host Pi `auth.json` `antigravity` capture, Pi's guest placeholder row and agy's `antigravity-oauth-token` file, the proxy secret (with per-launch `www.googleapis.com`) and its OAuth refresh route | no provider-owned config or persistence (no home links, eager dirs or bypass) |

  Two consequences deserve spelling out:
  - replacing `openai` also drops OpenCode's synthetic `openai` row, because
    that row is derived from the same captured host token — one credential, one
    handling;
  - replacing `opencode-static` also retires agent-vm's `model: openai/gpt-5.5`
    default: agent-vm's capture gate sees no OpenAI credential for a replaced
    provider, so it does not re-assert the default — even for a sentinel entry
    (`apiKey.name: OPENAI_API_KEY`, `inject: api.openai.com`) that *does* give
    the guest a working OpenAI key through the proxy. If your entry is an
    OpenAI-compatible key, set `model` in your own
    `opencode-config/opencode.json`.
- **Switching to a shield leaves the old on-disk host copy.** A replacement
  stops agent-vm *capturing* the built-in's host credential, but a host-only
  token file an earlier un-replaced launch wrote under
  `<state>.secrets/<provider>` (0600, in the never-bind-mounted host-only
  directory) is left in place — deleting it would be new destructive behaviour
  on data a concurrent launch may hold. The **guest-visible** placeholder *is*
  cleared; the real host copy is not. Remove the state directory to clear it.
- **`--allow-missing-credentials` (host-only).** A per-launch flag that warns
  and continues instead of refusing when a requested `credentials = [...]` name
  has no authorization, and when an authorized `required: true` credential's
  value cannot be read — its `source: env` variable is unset or empty, or its
  SecretSpec read is unavailable or missing. The
  guest gets neither the credential nor a fallback, so the in-guest tool may still fail its own sign-in. It cannot bypass a malformed,
  unsupported or rejected `credentials.yaml`, an integrity refusal (foreign owner
  or group/other write), a stored value the store rejects, a SecretSpec value
  agent-vm rejects (empty, edge space, non-printable or over 4096 bytes —
  *present but invalid* is a configuration error, not an unavailable source), a
  `sentinelEnv: false`
  name the boot image defines (or unreadable image metadata), a tool-`env` name
  conflict, or **a built-in provider's own missing host credential** — that last
  one still refuses the launch. There is deliberately no environment variable: it
  is a per-launch decision you make at the command line, and a project config has
  no way to set it.
- **`agent-vm doctor` resolves the launch context from the configured verbs.**
  It annotates each host credential row — a provider a configured launch
  replaces reads `replaced by credentials.yaml for <verbs> (host file not
  read)`, and a provider no configured launch requests reads `not requested by
  any configured launch` — and names each requested authorization as
  `authorized for this launch`, or for a SecretSpec source as
  `authorized for this launch from SecretSpec (<name>, profile <profile>[, scope
  <scope>], manifest <path>, executable <path>)` with the note that the launch
  resolves the value, not `doctor`. It reads the authorization file, never the
  credential store, so it neither prompts nor writes; `agent-vm secret ls`
  reports whether a keychain value is stored. Env rows name the host variable;
  doctor never reads its value or presence. Doctor also never runs the
  configured SecretSpec executable, so its output is identical whether or not a
  value could be served. See
  [Checking what agent-vm can see](troubleshooting.md#checking-what-agent-vm-can-see).
- **Unsupported, by name, never silently ignored.** `source` values other than
  `keychain`, `env` and `secretspec` — and declaration families other than
  `apiKey.env`, `permissions`/`permissions.network`, `oauth`, `basic`,
  `username`, request signing, query/body injection, kit/hooks/images/mounts/
  ports/composition, and wildcard, path, cleartext, userinfo, IP-literal or
  non-ASCII destinations are all refused with the reason.
- **macOS and Linux only.** Windows and the cloud backend refuse
  credential-bearing launches upstream.
- **A stale `msb` fails the capability probe.** The runtime is asked to report
  `header-credential-launch-v1`; an `msb` built before this feature refuses the
  launch before any sandbox record is written, and agent-vm tells you to rebuild
  it from `vendor/microsandbox` (check `MSB_PATH`).

On macOS the keychain ACL is bound to the calling binary's code-signing
identity, so a locally rebuilt unsigned `agent-vm` may be asked
*"agent-vm wants to use your confidential information…"*, and `secret ls`
probes once per listed name. That is possible and identity-dependent, not
guaranteed — and if you deny the prompt, the row reads `unavailable: …` rather
than crashing. This is also why overriding `$HOME` (and so the login keychain's
path) makes every verb report the store as unavailable.

If the prompt is never answered — a locked keychain with nobody at the GUI, a
launch from a script — agent-vm **abandons the read** instead of waiting
indefinitely, and reports the same "could not be read" class (a tight bound when
stdin is not a TTY, a generous one when it is; the values live with the store in
`crates/agent-vm/src/secret_store.rs`). A read that is still unanswered after a
couple of seconds says so first: one `warning:` line on stderr, naming the
service, so a launch waiting on a prompt you can answer does not look hung.
An unattended `secret ls` reports this as an `unavailable:` row rather than
hanging on that read, and the inventory lock it holds is released (agent-vm #251).

Every `secret` verb, and every launch that reads a stored value, first takes
`~/.config/agent-vm/.secret-inventory.lock`. A `secret set` or `secret rm` keeps
it while the keychain decides — including while an unlock prompt is up — because
an abandoned write could still land after agent-vm reported it failed. Any other
agent-vm process that needs the lock meanwhile waits the same bound and then
gives up: a `secret` verb fails naming the lock file and changes nothing; a
launch reports the credential as could-not-be-read (agent-vm #291). A wait that
is still contended after a couple of seconds says so **while it waits**: one
`warning:` line on stderr naming the lock file and the total wait, because a
command queued behind someone else's prompt otherwise looks hung (agent-vm
#377). That line is not a failure — the same wait continues to its limit, so the
command can still succeed if the holder finishes first. At the
pre-boot check, an optional credential is withheld; a required credential refuses
the launch unless `--allow-missing-credentials` was passed. A failure on the
later spawn-time read refuses the launch, even if the credential was originally
optional. Answer the prompt or let the other command finish, then retry. Use
lsof to inspect processes with the lock file open; that alone does not identify
its holder.
