# CONTEXT.md — domain vocabulary

Terms used consistently across code, comments, docs, and commit messages in
this repo. When a term below conflicts with something already in the code,
the code is the bug — file it, don't silently reintroduce the old name.
Mechanism and rationale live in [ARCHITECTURE.md](ARCHITECTURE.md) and
[docs/adr/](docs/adr/); this file defines the terms.


## Launcher

The **host-side** `agent-vm` process for a single launch: it resolves the
**catalog**, selects the **boot image**, acquires it, plumbs credentials and
mounts, builds the guest env and the in-guest prelude, then hands the sandbox
config to microsandbox and hands the created sandbox to the **session runner**
(`run.rs` builds and boots; `session_runner.rs` supervises). It is the host
half of the pair whose other half is the **in-guest** side (`intercept_hook`,
agentd).

_Avoid_: using it for the image builder alone (the launcher consumes finished images, building one only for a
**launch build**; `agent-vm image` builds/imports them without launching a tool); for the `agent-vm` binary in its non-tool-launching
verbs (`doctor`, `setup`, `image`), even though setup can boot a verification
guest; or for microsandbox.

## Launch plan

The assembled, pre-boot specification for a single launch: the sandbox
configuration, the resolved [direct terminal policy](#direct-terminal-policy) or
tool I/O mode, the rendered guest bootstrap, ordered launch notices, and the
pre-boot host resources (control socket, credential sessions, and image cache
barrier) ready to hand to microsandbox or release cleanly if the launch aborts
before boot.

## Session runner

The post-boot half of the **launcher**: everything that happens after a sandbox
exists and before the process exits — the exec/attach request, host stdin and
output, the notices in order, the guest status, and the single teardown. It is
`SessionRunner::start(...).run(...)` in `session_runner.rs`, with the streamed
loop in `session_runner/stream.rs` and the SDK adapter in
`session_runner/exec.rs`.

It owns no cleanup capability of its own: it reaches the sandbox only through
`LaunchTeardown` (stop/kill/reap/remove, in `session_control` — including
`stop_in_place`, the legacy end that stops the guest and keeps the sandbox) and
through an `Execution` projection that has no raw accessor and no stop of its own.
`boot` hands its create *result* to one seam, `run_created`, and never binds the
created sandbox itself, so the seam is the only place a sandbox can be matched or
touched before the runner owns it.

The one policy it obeys is the **execution mode** — `ToolAttach`, `ToolStream`,
`DirectStream`, `DirectPty` — matched once, exhaustively. Downstream seams are
handed the mode's *resolved consequences*, never the mode for a second decision: a
streamed session takes one `StreamOperation` (which alone answers the SDK request's
stdio, the input pump, the sink policy, the guest-signal status and the running
line), a terminal session takes `ExecStdio::Terminal`, and a legacy attach takes an
`AttachRequest` that has no stdio knob. Carrying the mode beside any of those would
be a second policy — a bug.

_Avoid_: calling it the launcher (the launcher is the whole process), or using
it for pre-boot work (`LaunchPlan::prepare` and `run::boot`).

## Session egress

One launch's pre-boot egress assembly, performed by one synchronous,
infallible `SessionEgress::boot` call: publish the session control socket,
read the project allowance store, adopt recorded allowances into the launch
network plan, construct the live allowance controller from the post-adoption
baseline, and fix the credential narrowing before policy application and
`Sandbox::create_*`. A degraded bind still reads and adopts; a pre-handoff
unwind unlinks the socket, and post-transfer cleanup keeps image barrier ->
credential resources -> socket order.

_Avoid_: using it for the live controller (`LiveAllowances`), for post-boot
policy swaps, or for the refusal feed alone.

## Launch option

An `agent-vm` flag that configures a launch (`--mount`, `--image`, `-p`,
`--no-config-mounts`, …).
Written before the route: `agent-vm --mount ~/ref pi`, or `agent-vm --mount
~/ref run make test`. The routes a launch option may precede are the catalog
tool verbs and the [direct command](#direct-command) runner (including its
top-level `--` spelling). Built-in verbs (`setup`, `doctor`, …) take their own
flags after the verb and accept no launch options. Nested image operations take
flags after the subcommand: `agent-vm image pull --image REF`.

## Tool argument

An argv token after the tool verb. Forwarded to the tool verbatim — including
`--help` and `--` — and never interpreted by `agent-vm`.

## Direct command

A guest executable and its argv launched without a catalog entry:
`agent-vm [launch options] run PROGRAM [ARG...]`, or the equivalent
`agent-vm [launch options] -- PROGRAM [ARG...]`. The program name is looked up
in the guest (or used as an explicit path); its arguments are literal, with no
expansion, splitting, deduplication or catalog defaults. A direct command has
**no target entry**, so no catalog-declared command, environment, credential
request, network request or persist link applies. Distinct from a *shell
launch*: the `shell` fallback is a catalog entry with its own command and argv,
which a direct command neither selects nor inherits.

Direct statuses: 127 for an absent executable, 126 for a non-executable one, 125
for the launcher's own ordinary failure, and `128 + N` when either the guest
reported that signal N terminated it or the launcher forced the shutdown after a
host signal. A *guest code* is passed through unchanged, so a command that exits
143 on its own reports 143 without claiming signal death, and a runtime too old to
report identity keeps the previous number (an unknown status leaves the process as
255). [The direct-command spec](docs/specs/direct-command-launch.md) is the
canonical policy.

## Direct terminal policy

Which I/O mode a direct command runs with, decided before boot: `Pty` (a guest
terminal — merged output, forwarded input and resizes, no detach mode, so
`Ctrl-]` is guest input) or `Stream` (separate guest stdout/stderr with
[reserved input](#reserved-input)). Auto selects a PTY only when **both** host
stdin and stdout are terminals; `--tty`/`-t` forces a PTY and requires terminal
stdin, `--no-tty`/`-T` forces streaming. Resolved once in dispatch and carried by
the launch target, because a bootstrap rendered for one mode must never be
executed by the other. Distinct from a *shell launch*, whose PTY choice, detach
escape and merged output are its own unchanged behavior.
Both direct modes carry the guest's own exit identity (`WIFSIGNALED`/`WTERMSIG`
from the guest kernel, never inferred from a host signal), so a signalled guest
reports `128 + N` under either one. A shell launch's PTY choice, detach escape,
merged output and code-only status are unchanged.
_Avoid_: calling the policy a heuristic — it reads descriptors, never the command
name, `$TERM` or `/dev/tty`.

## Reserved input

A direct command's exclusive ownership of *streamed* input: the guest
bootstrap's setup and hooks see EOF, and the program receives the stream and its
EOF. Applies only to a streamed direct launch — which includes a terminal host
stdin that a redirected stdout or `--no-tty` selected into streaming, not just a
non-terminal one. A tool, shell or direct-PTY launch keeps the legacy `/dev/null`
behaviour, where a `shell` launch's seed hooks run before the redirect and a hook
that reads stdin can block there; under a direct PTY the launcher's own session
owns input instead of the pump.
_Avoid_: "stdin passthrough", which suggests setup shares the stream.

## Program guard

The rendered in-guest check immediately before `exec`: `ImageContract` (the
legacy catalog-tool guard, which reports a missing program against the boot
image) or `Direct` (the direct-launch guard, which searches the post-hook
`PATH`, preserves the looked-up pathname bytes and exits 127/126). Both are
rendered by `AgentShellLine`.

_Avoid_: "agent args", "trailing args".

## Guest user

The numeric `uid:gid` the in-guest agent process runs as. `.user(...)` is set
in two places, both load-bearing: on the **sandbox builder** (`run.rs`), driving
agentd's `InitResolved.default_user` and passthroughfs's `BindIdentityMap`
owner bits; and on the **per-exec attach/exec builders**
(`session_runner::exec::{stream_call, attach_call}`), governing the `setuid` of
the exec'd process (agentd stays root so it *can* `setuid`).

**Default: the host user** (`libc::getuid()`/`getgid()`). Matching the host uid
is what makes passthroughfs grant owner bits on the project/state binds, and it
puts a non-root barrier inside the microVM. See
[ADR-0001](docs/adr/0001-non-root-guest-via-native-user.md) and **Root mode**.

_Avoid_: "dev user", "container user" — this isn't a fixed image account,
it's whichever uid launched `agent-vm`.

## Guest username

The **cosmetic** name attached to the guest user's numeric uid — what
`whoami`/`$USER`/the shell prompt show. Distinct from **Guest user** (the
access-control identity): a username mismatch doesn't change file access.
Resolved env-first in `run.rs`: `$USER` → `$LOGNAME` → the passwd-DB name for
the uid → the numeric uid as a string, each non-numeric candidate
charset-checked. See
[ADR-0002](docs/adr/0002-mirror-host-home-and-username.md).

## Root mode

The opt-out, enabled by `--root` or a truthy `AGENT_VM_ROOT` (the shared
`env_flag` parser, like every value-parsing boolean `AGENT_VM_*`). Runs the
guest as uid 0 with `HOME=/root`. Required for docker-in-VM; when the image
provides the Chrome DevTools capability, its MCP uses the `sudo -u chrome` path
only in this mode.

_Avoid_: "privileged mode" — the microVM boundary applies identically in
both modes; root mode only changes the *in-guest* uid.

## Guest HOME

The in-guest `$HOME` for the current mode. **Non-root (default):** the
mirrored host `$HOME` path — a real bind mount of `<state_dir>/home`,
provisioned host-side by `ProjectSession::provision_guest_home`; mirroring the
literal host path keeps `$HOME`-relative paths interpretable on the host.
**Root:** `/root`, with dotfile symlinks lowered into rootfs patches by
`PreparedMounts::finalize_for_session` in `launch_mounts.rs`.
Both modes consume the single `credential_provider::guest_home_links()` mapping
so they cannot drift. See
[ADR-0002](docs/adr/0002-mirror-host-home-and-username.md).

`~/.pi` is project-scoped persistent state at `/agent-vm-state/pi` in both
modes (see **Guest home link**). A **Guest-managed Pi credential** is one
created inside the guest and persisted there; a **Known placeholder** is an
exact agent-vm placeholder constant (whole-value match, not a prefix), which
the launch scanner stays quiet about. See
[ADR-0011](docs/adr/0011-pi-mixed-credential-ownership.md).

## Private MSB_HOME

The private Microsandbox home agent-vm points `msb` at:
`<state_root>/msb-home` — a single flat directory, shared by every agent-vm
build on the host under a given `$AGENT_VM_STATE_DIR`, never namespaced by
schema. Because sea-orm migrations are one-way, two builds with different
schemas sharing it can collide; `msb_preflight` turns that into a named,
recoverable stop (`agent-vm doctor --reset-msb-db`) rather than namespacing it
away structurally. See
[ADR-0004](docs/adr/0004-single-shared-msb-home.md).

_Avoid_: bare "MSB_HOME" when the private-vs-shared distinction matters —
`MSB_HOME` is the env var, and the shared `~/.microsandbox` a separately
installed `msb` uses is a different thing agent-vm deliberately does not point
at (except the opt-in cache share); and when schema-scoping matters — the
schema home is the concept, the env var just points at it.

## Runtime pair

**msb + libkrunfw**, the executable VMM and firmware library used together.
A **Bundle** carries them beside agent-vm in `bin/` and `lib/`. A **Single
binary** embeds the pair and unpacks it on first use (opt-in release form).

**Unpacked runtime**: `<cache_root>/runtime/<id>/{bin,lib}`, derived only from
the binary, not launch state. **Cache root**: `$XDG_CACHE_HOME/agent-vm` or
`~/.cache/agent-vm`. Avoid "install" for unpacking. See
[ADR-0041](docs/adr/0041-single-binary-embedded-runtime.md).

## Credential shielding

The explicitly authorized use of a credential on behalf of an untrusted guest
without exposing the credential's real value to that guest. This is not general
secret detection or control of account usage; usage limits and detection belong
to the remote credential issuer.

_Avoid_: "credential masking", which can be confused with output redaction or
file masking.

## Credential source

A host-side location from which a credential value is obtained, such as a named
environment variable or a system keychain item. Its identity is distinct from
the secret value, which can rotate without changing the source. Each YAML
entry selects exactly one source: omitted `source` selects the secret-store item
named by `service`; `source: env` selects the host variable named by `apiKey.name`,
captured and removed before a launch spawns any child process;
`source: secretspec` selects the secret named in the entry's `secretspec:` table,
read through `secretspec serve --read-only` with the manifest, profile and scope
the user pinned.

## Host credential location

Where a vendor CLI keeps its login **on the host**, as distinct from the value it
holds. `Anthropic` has two: its **host credential file**
`~/.claude/.credentials.json`, and — on macOS only — Claude Code's **host keychain
item**, the generic-password item under the service name
`Claude Code-credentials`. Both are read, the later `expiresAt` wins, and a tie
keeps the file, so a host whose CLI writes only the file sees no change
([ADR-0056](docs/adr/0056-macos-keychain-as-a-host-credential-location.md)). The
other three providers have one location each. agent-vm never writes either kind:
the login path belongs to the CLI that maintains it.

_Not the same as_ a **credential source**: that is a `credentials.yaml` concept —
a place a *user-authorized* value comes from. A host credential location is
built-in provider capture, needs no authorization, and never appears in that file.

_Not the same as_ the **secret store**: agent-vm's own
`dev.agent-vm.credentials` namespace ([ADR-0024](docs/adr/0024-host-secret-inventory.md)).
A vendor's item is foreign and is never addressed through it.

_Avoid_: "keychain" unqualified — it names agent-vm's own store on every platform
and Claude Code's item only on macOS.

## Credential authorization

A user's permission to use a credential source at specified HTTPS destinations
and in specified request headers. It is host-wide, not project-scoped;
a project may request its use but cannot confer or broaden that permission.

_Avoid_: "grant", when referring to this permission.

## Credential request

A tool or project's declaration that it needs an authorized credential and where
its guest-facing placeholder should appear. A request is not authorization.

## Authorized credential

A **credential authorization** in effect: a **credential source**, the
exact HTTPS origin it may be sent to, and the exact request header it may occupy,
as declared in `~/.config/agent-vm/credentials.yaml`. It is host-wide and
user-owned; a **credential request** can name one but cannot bring one into
effect. Storing a value at the same service is not an authorization.

_Avoid_: "the credential" (that is the value), or "configured credential" (a
request is also configuration).

## Replaced provider

A **built-in credential provider** whose credential handling a same-named
**authorized credential** has taken over for one launch: acquisition, guest
placeholder, proxy injection and OAuth capture/refresh all come from the
authorization instead. The provider's guest configuration and persisted state
(onboarding bypass files, Copilot's `trusted_folders`, `$HOME` symlinks, state
directories) are untouched — a credential authorization does not speak for them.
There is no fallback to the built-in when the authorization is unavailable.

Because replacement is a *name* fact, `agent-vm doctor` reports it for the whole
configured catalog without being told which verb is about to run: a provider a
verb requests is replaced for that verb, and the host-credential row names the
verbs (#178).

_Avoid_: "overridden provider" (an override suggests a fallback; there is none).

## Header credential

The runtime's durable form of an authorized credential: a non-secret
`(id, reference, origin, header, format)` record with **no value field**. The
value is resolved separately, host-side, immediately before the sandbox process
is forked, and travels only on the runtime's private launch-config descriptor. A
**header credential** is what appears in the sandbox config; a plaintext value
never does.

## Sentinel

The non-secret placeholder published to a guest environment variable when an
authorization sets `sentinelEnv: true`. It is `proxy-managed` (Docker's literal)
and carries no substitution authority: the real value is substituted host-side
into the authorized request header, so the sentinel's only job is to make the
guest's variable non-empty and obviously not a credential. It is unrelated to
the built-in providers' structurally valid JWT placeholders.

_Avoid_: "placeholder" unqualified, which in this repo also means those built-in
provider placeholders and the `!command` credential sentinels.

## Provider placeholder

The non-secret stand-in for a built-in credential provider's secret that the
guest's environment and credential files carry (e.g. the value of
`MSB_AGENT_VM_ANTHROPIC_UNUSED`). The real value replaces it outside the
sandbox, in request headers only, for that provider's own destinations. In a
request body it is a marker and passes through unchanged. Sent in a header,
query string or request line where its secret cannot serve it, it causes a
**credential refusal**.

_Avoid_: "placeholder" unqualified (see **Sentinel**); "fake token".

## Credential refusal

The sandbox's refusal of a request that carries a placeholder its secret cannot
serve: the destination is not covered, the destination could not be verified, or
the sandbox could not read the real value. Any built-in secret's placeholder can
cause one, the GitHub token's as much as a credential provider's. Its `403`
(`code: secret_policy_denied`) states the credential, where the placeholder was
sent, the destination and the reason (the engine's facts), then agent-vm's
remedy: signing in again inside the sandbox will not fix it, so run
`agent-vm access` outside the sandbox.

_Avoid_: "secret violation", which is the proxy's own error wording.

## Secret store

agent-vm's own namespace in the **host OS credential store** (macOS Keychain,
Linux Secret Service): the reverse-DNS service name `dev.agent-vm.credentials`,
under which every `agent-vm secret set` entry is an account named by the
folded service name. Distinct from Docker's `com.docker.sandboxes` namespace and
from microsandbox's own `dev.microsandbox.registry` entry, which agent-vm
neither reads nor writes. Host-wide, not project-scoped: every agent-vm process
on the machine addresses the same entries regardless of state dir.

_Avoid_: "keychain" unqualified, which is both the macOS product and the
cross-platform concept; and "vault", which implies a different storage model.

## Secret inventory

The **non-secret**, user-scoped record of which service names agent-vm has
stored — `~/.config/agent-vm/secret-inventory.json`, names only, never bytes. It
exists because the OS credential store is a key→value lookup with no portable
enumeration API, so `agent-vm secret ls` probes one name per recorded entry. It
is explicitly **not** an authorization list: storing a value does not authorize
its use, and deleting the inventory loses only the listing, never a stored
value. Its scope is user-scoped rather than state-scoped because the secret
store it describes is host-wide.

A **service name is public-to-output metadata**, not a secret: `ls` prints it,
`set`/`rm` echo it on success, this inventory records it, and the shell history
and process argument list already hold it. Under the accepted alphabet a
realistic API key is a valid name, so since
[#172](https://github.com/gregwebs/agent-vm/issues/172) `set` and `rm` warn once
— without repeating the name — when a name looks like a credential (a known key
prefix, or one long mixed token). The warning is advisory: the naming policy is
unchanged, and `ls` stays silent because a listing would repeat it per row.

_Avoid_: "credential list", "allowlist", or any wording that reads as
permission; and reading the credential-shaped-name warning as a refusal or as
clearance.

## Credential provider

A **compiled-in credential subsystem** a launched tool can depend on. The five
variants are `Anthropic`, `OpenAi`, `OpencodeStatic`, `Copilot`, and
`Antigravity` (`crates/agent-vm/src/credential_provider.rs`). A provider owns
everything needed to be signed in: its host credential location, placeholders,
eager state dir, guest-HOME links, first-run bypass config, guest env, proxy
secret/routes, and — for `Anthropic`/`OpenAi`/`Antigravity` — the OAuth-rotation
facts the interception hook reads.

`Antigravity` serves both Pi and agy from the host Pi `auth.json` `antigravity`
entry. It writes a placeholder row into Pi's `auth.json` and an agy file-storage
placeholder to `<state>/home/.gemini/antigravity-cli/antigravity-oauth-token`;
placement and clearing are independent per client. It has no hard bail, and its
static proxy hosts are the four Pi uses, with `www.googleapis.com` appended per
launch only when the launch's declared tool requests include it
([ADR-0089](docs/adr/0089-agy-shares-the-antigravity-credential.md)).

Which tool needs which provider **is configuration**: a tool names providers
(`anthropic` / `openai` / `opencode-static` / `copilot` / `antigravity`,
`CredentialProvider::config_name`), and `Tool::credential_providers` turns that
into the `ProviderSet` the launch treats as the **requirement** set. The only
guest env a provider owns is `COPILOT_GITHUB_TOKEN` (Copilot, and only when the
launch provisions Copilot *and* captured its token); `CODEX_HOME` names
codex-the-tool's config dir and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE` is agy's
tool env, both tool facts
([ADR-0016](docs/adr/0016-tool-declared-guest-env.md)).

Every provider-owned facet is gated on one predicate: the launch's
**provisioning set**. There is no per-facet scope. See
[ADR-0017](docs/adr/0017-tool-declared-provisioning.md).

**GitHub egress is not a provider.** The `gh` token is gated by `--no-git` /
detected and host-approved repos (**GitHub repository approval**), orthogonal to
the launched tool; `launch_credentials::injection` keeps its own block and does not feed
any provider's capture.

### GitHub repository approval

Host-managed authority governing which detected GitHub repositories may receive
`gh` / smart-HTTP token scope on a launch. Repository-controlled `.git/config`
and `.gitmodules` entries are **candidate discoveries** parsed in pure Rust
without spawning `git` or following symlinks; **authority** lives solely in
`~/.config/agent-vm/projects/<project-id>/github-repos.json` (plus
`github-repos.lock`). Each detected repository is either **approved** or
**declined**; an undecided candidate never auto-approves. Foreground terminal
launches prompt for a decision on every undecided candidate, non-interactive
launches fail closed before VM creation while any candidate is undecided, and
explicit `--repo OWNER/REPO` flags grant single-launch scope without writing the
store. A launch grants token scope only to approved repositories. See
[ADR-0086](docs/adr/0086-host-managed-github-repo-allowlist.md).

**Declined repository**
A detected GitHub repository the operator chose not to approve for a project.
It grants no token scope, is recorded in the GitHub repository approval store,
stops prompting, and becomes **approved** on an explicit approval. _Avoid_
"ignored" (reserved for ignored destinations), "denied", "skipped".

_Avoid_ the `doctor_label` (`claude` / `codex` / `opencode` / `copilot`) as the
provider's name: the label names the host CLI that owns the file, while the
config name for OpenCode is `opencode-static`. A user copying `opencode` out
of `agent-vm doctor` into `credentials = [...]` is rejected.

_Not the same as_ `OpencodeApiProvider`: a *dynamic*, user-populated BYO-API-key
row inside OpenCode's `auth.json`, not a compiled-in subsystem.

### Required credential providers

The providers a tool names in `credentials = [...]`. This is the
**requirement** set: a launch hard-fails before boot when one yields no usable
host credential (`credential_provider::missing_credential_error`). It is a
subset of the provisioning set, and **equal** to it whenever the tool declares
no `tools` — the common case (seven of the eight shipped templates; `pi` is the
exception — the bare `shell` route's wider set comes from the `default_tools`
grant, not its template).

### Available tools

The tool declarations a tool names in `tools = [...]`: the tools it wants
**available in its guest**. They name *tools*, never credential providers.
References stay within the declaring tool's **Tool reference scope**, including
definitions hidden from launch-verb selection. **An omitted `tools` is `[]` for
every tool**, and a wide automatic default is the top-level
**`default_tools`** grant, not a `tools` entry. Unknown names and
cross-tier references are hard config errors, reported with the declaring file,
declaration index, tool and field. Every definition's references are validated,
even one no launch verb reaches. The scope change is implemented (#395), and the mount half — named mount sets,
user-only tool-level `mounts`, and inheritance through the same closure — is
implemented too (#396/#397); see
[ADR-0048](docs/adr/0048-named-mount-sets-and-tier-local-tool-references.md) and
[USAGE.md](USAGE.md#tool-references-are-local-to-their-file) for the migration.

_Avoid_: "dependencies" — a named tool is provisioned, not required, and
nothing is installed or built for it.

### Provisioning set

Everything one launch provisions: the least fixed point of

    provisioning(t) = credentials(t) ∪ ⋃ { provisioning(u) | u ∈ tools(t) }

over the declaring tool's **Tool reference scope**. It is the **single** gate on
every provider-owned facet.
The same tool closure also selects `persist` paths and that tool's **Config
mount** declarations, own and inherited; tool `env` and `network_requests` are
the launched tool's own and are deliberately not folded. A tool-reference cycle
is a fixed point, not an error; this differs from a **Mount set** reference
cycle, which is invalid. See
[ADR-0017](docs/adr/0017-tool-declared-provisioning.md), which is amended by the
implemented tier-local reference half of
[ADR-0048](docs/adr/0048-named-mount-sets-and-tier-local-tool-references.md).

_Avoid_: "the selected tool's providers" / "when selected". Gating is
membership in the provisioning set, which is not the launched tool's own
`credentials`.

### Guest home link

A `(home_relative, state_relative)` pair mapping a guest `$HOME` dotfile to an
entry under the per-project state dir (`credential_provider::HomeLink`).
Provider-owned links come first, then the `GENERIC_HOME_LINKS` no provider
owns, then one per `persist` path in the provisioning closure. Both guest-user
modes consume the single `guest_home::links` list. `LinkSource` marks
compiled-in vs config-declared: only a **declared** link may replace real
content by migrating it; root mode force-symlinks both. The compiled `.pi`
link is a **bounded exception**: `ProjectSession::migrate_legacy_pi_home` runs
one named, deletable one-shot move of a pre-#96 real `<state>/home/.pi` into
`<state>/pi` before provisioning
([ADR-0021](docs/adr/0021-project-scoped-pi-home-and-wrapper-parity.md)).

## Catalog

The resolved, validated model of a configuration's declared **tools** — what
`config::load` computes once and retains on `ConfigReport` as
`Result<LaunchCatalog>`; `ConfigReport::catalog()` borrows it as `CatalogRef`
(`Ok` ready, `Err` the deferred fold error), and `ConfigState` carries a loaded
report or the original `LoadFailure` through dispatch (`ConfigState::catalog()`
returns the report's borrowed catalog, or that load failure when the state is
`LoadFailed`). It retains every
definition from every **tool config tier** — user, project and each source — as
a union of whole definitions. Since 0.8.8 there is no compiled-in catalog to fall
back to (#750, [ADR-0083](docs/adr/0083-no-compiled-in-runtime-tools.md)): no
readable declaration means the synthesized `shell` fallback and `run`/`--` only,
so `default-tools.toml` is **templates**: printed for a config — the no-argument
print, the **starter**, holds every template but the named-only ones (`agy`),
which print only by name — and read at runtime only for the one `shell` block
the fallback is cut from (ADR-0083). It is **not** the config files themselves.

_Avoid_: bare "catalog" when the distinction matters — say **Launch catalog**
for the resolved tools plus each one's provisioning set plus the built-in
`shell` fallback. The bare word must never stand in for a config file.

## Tool

A runtime declaration describing how to launch an already-installed program
in the **boot image**, including its command and runtime needs. Declaring a
tool neither installs software nor specifies how its image is built.

_Avoid_: using tool and **Layer** interchangeably (there is no longer a Layer
concept); a tool is not a credential provider or a command to execute on the
host.

It also carries its default `argv`, a list of **credential providers**
(`credentials`, the requirement set), a list of **available tools** (`tools`,
driving the provisioning set), extra guest-HOME-relative `persist` paths, a
guest `env` map, an `interactive_shell` flag, and the **tool config tier** it
came from. A tool may also declare `mounts`: those are **Config mounts** selected
for a launch of that tool, own plus inherited through its `tools` closure. A user
tool's list is authority and accepts a **Mount set** name; a project or sourced
tool's list is live on that tool's launch — a declaration is a launch verb
(#749) — and accepts absolute, `~/` and project-relative paths, with its set
references resolving in its own file. A built-in may not declare one.
The top-level `mounts` defaults are still selected for every launch. See
[USAGE.md](USAGE.md#tool-specific-config-mounts).

`env` is published into the guest **before** the launcher's own environment and
cannot override `PATH`, `IS_SANDBOX` or `LANG`; `HOME`/`USER`/`LOGNAME` are
**rejected** at the config seam in every mode. See
[ADR-0016](docs/adr/0016-tool-declared-guest-env.md).

### Pane agent hint

The agent kind a **tool** declares (`herdr_agent`) so a host terminal
multiplexer recognizes the guest agent behind the **launcher**. It labels the
host's view of a launch and never reaches the guest. A hint already present in
the launcher's environment, even an empty one, wins.

_Avoid_: "herdr agent" alone (herdr's own term for an agent it detected).

### Launch catalog

The verbs a launch actually offers (`config::LaunchCatalog`): every **declared**
definition in declaration order, plus the built-in `shell` appended when no
project or built-in definition claims the bare `shell` route. The catalog
resolves each entry's provisioning set once during `config::load`. Within one
invocation, CLI parsing (including `--help`) and dispatch (`doctor`,
`config show`, `run::launch`) read the same carried catalog and cannot
disagree; config-free fixed built-ins do not load configuration. Separately
invoked commands can observe a different config state. The ready (`Ok`) arm of
**Catalog**'s `CatalogRef`; a tool launch
report is post-selection while a direct launch (`run`/`--`) and a built-in keep
the intact catalog.

### Tool config tier

One of the ordered, optional config files resolved by `config::load`: the
**project** tier (`$HOME/.config/agent-vm/projects/<project-id>/config.toml`,
keyed by the **project**'s full digest), the **user** tier
(`$HOME/.config/agent-vm/config.toml`) when the project config
[sources](#config-source) it with `trust = true` — which is the implicit default
— or a **config source**. The
project tier is **host-managed**: a repository file is read as config only when
the project config names it. The default-user source is the verified-read
exception: omitting `sources` implicitly reads
`~/.config/agent-vm/config.toml` with `trust = true, allow = true`. A present
project file is verified unconditionally — a regular, singly linked, user-owned file reached
without a final symlink, in a store directory with the same ownership rules and
no symlinked route — before its bytes are decoded
([ADR-0073](docs/adr/0073-host-managed-project-config.md)); a `trust = true`
source's whole route is walked before it is opened, and its read is verified
unconditionally ([ADR-0076](docs/adr/0076-sources-tables-trust-and-allow.md),
[ADR-0040](docs/adr/0040-persisted-user-network-authority.md)). A `trust = false`
source instead reaches parsing only after its exact bounded bytes match this
project's content pin ([ADR-0077](docs/adr/0077-pinned-config-sources.md)). Each
tier is parsed and validated independently before merging. Their merge is a **union of whole
definitions**, not a field overlay, and every declaration is itself a launch
verb. The **bare** spelling is won by a project declaration, or by the one user
or sourced declaration of that name; two files declaring one name leave it in
conflict, so both stay launchable as `<alias>:<name>` and the bare launch is
refused naming both. A project declaration of a name wins the bare route, and a
differing definition yields one `doctor` warning. A tier that declares no tool
contributes no verb: the compiled-in defaults that used to fill that gap are gone
since 0.8.8 (#750, [ADR-0083](docs/adr/0083-no-compiled-in-runtime-tools.md)).
The
authority-bearing fields are verified-tier only: `[network]`
([persisted grant](#egress-authority)), the top-level `mounts` ([config
mount](#config-mount)) and `default_tools`. A set table ([mount set](#mount-set))
is not that kind of field: it is a declaration in every tier and grants nothing
by itself, though its presence still puts the writing file under its own read
gate. The project config and an `allow = true`
source **adopt** their
own `mounts`, `[network]` and `default_tools` through their verified read; an
`allow = false`
source's declaration of any of them is inert, not refused. `[mount_sets]` /
`[egress_sets]` are declarations in every tier: a sourced file resolves
`set:NAME` inside itself, and the project config may nest other files' sets with
`set:ALIAS:NAME`. The built-in catalog refuses both by presence, because its
presence would ask for authority it may never have. A project or sourced *tool*'s
`mounts` is legal there too, and live on that tool's launch. A `default_tools` contributor's
read verdict is carried to the grant, so a blocked contributor refuses the shell
launch. A definition always belongs to its own **tool reference scope**, so the
rest of its file
keeps resolving it.

A load failure is **deferred**, not fatal at startup: `doctor` and configured
built-ins receive the carried failure, config-free fixed built-ins bypass the
load entirely, and the in-guest `clipboard`/`_intercept-hook` keep working, while
a launch verb reports the config error rather than clap's "unrecognized
subcommand".

## Config source

An entry of the project config's `[[sources]]` tables:
`name`, `path`, and the independent booleans `trust` and `allow`
([ADR-0076](docs/adr/0076-sources-tables-trust-and-allow.md)).
The **name** is the file's stable alias. **`trust`** decides the read and the
pinning bypass: `true` walks the whole route, refuses anything inside the active
checkout or an enclosing Git worktree, verifies the read unconditionally, and is
exempt from content pinning; `false` reads the bounded source bytes once and
requires their SHA-256 content pin before decoding. **Every** `trust = false`
source is pinned regardless of `allow`. **`allow`** decides what an approved
file's top-level keys mean: `true` adopts `image` (first in `[[sources]]` order),
`mounts`, `[network]` and `default_tools`; `false` leaves them **inert** — neither
adopted nor refused, and reported by `doctor` with its pin state. A relative
source spelling stays in the checkout scope; an intended outside file must use
an absolute or `~/` spelling. A pinned source must not contain secrets: its exact text is reviewable and
stored in the protected project store. A way-as-yet unadopted `image` takes
effect when the project config selects it with `image = "NAME:image"`. A tool
it declares is a **launch verb** either way — `allow` governs only the top-level
keys — and its `default_tools` contributes only when `allow = true`. A source
therefore needs no opt-out from anything shipped: there is no compiled-in catalog
for a declaration to replace since 0.8.8 (#750,
[ADR-0083](docs/adr/0083-no-compiled-in-runtime-tools.md)). A
project `use_tools` authorization names the source a bare `default_tools` entry
resolves to; a project `use_mounts`/`use_egress` authorization names the source a
bare `set:NAME` resolves to, and applies to the flags too. Sourcing is **flat**: only the project config may declare
sources. An
omitted key means the single implicit `{ name = "home", path =
"~/.config/agent-vm/config.toml", trust = true, allow = true }`.
_Not the same as_ an **OCI image pin**: a content pin approves exact source
bytes for one project; an OCI image pin approves an image digest. _Not the same
as_ an **inert top-level key**: that is a source field not adopted by `allow`;
`[[tools]]` declarations are never inert.

_Avoid_: include, import, `:trust` suffix.

## Project config store

The host-managed `$HOME/.config/agent-vm/projects/<project-id>/` directory holding one project's `config.toml`, its permanent **config coordination lock**, and its **source pin store**: `pins.json` (the approved content digests), the `pin-<store-id>-<sha256>.toml` snapshots those digests name, `pins.lock` (whose 144-byte header records the store generation and whether a removal or reset is staged), and the removal generation `config rm` advances. `config rm` removes `config.toml`, `pins.json` and the snapshots; the directory and both locks stay (ADR-0078 decision 7).

## Source pin store

The part of the **project config store** that records content approvals — of `trust = false` **config sources** and of the **Dockerfile pin** — in `pins.json`, its snapshots, and the permanent `pins.lock` the **source pin lock** names. It is not the image pin store, and it never holds an OCI digest.

## Dockerfile pin

The content approval of the Dockerfile a project config's `dockerfile` key names: the SHA-256 of that file's exact bytes, recorded in the **source pin store** and reviewed and approved exactly as a `trust = false` **config source** is, under the alias `:dockerfile`. It covers the Dockerfile's bytes only — not its build context, `.dockerignore` or `FROM` images — and the launch build consumes those approved bytes, never a later read of the path.
_Not the same as_ an **image pin**: the build result is never pinned.
_Avoid_: "image approval" for this (that is an OCI digest).

## Source pin lock

The permanent `pins.lock` inode in the project config store that serializes source approval, reset and removal (ADR-0077). It is not the **config coordination lock**: a commit that needs both holds the config lock first — `config rm`, and every approval commit that names the config revision it reviewed, `config approve`'s and the one `config edit` reaches after its own separate save — and re-reads that revision under both before recording anything. A commit that names no revision is a best-effort baseline recording, not a review, and takes only `pins.lock`.

## Config coordination lock

The verified permanent `config.lock` inode that serializes project-config publication; it is not `config.toml` and is never a source-pin lock.

## Authority manifest

A host-managed JSON authority file read through the shared read kernel
`crates/agent-vm/src/authority_manifest.rs`: `allowances.json`, `pins.json` or
`github-repos.json`. The kernel owns the shared damage classification and
refusal clauses; each store keeps its own bound, decoder, damage types, write
sentences and policy. The source pin store (`pins.json`) keeps its 64-byte
loose window probe (the first `"v"` in the prefix) for an oversized `pins.json`
— a file within the bound is judged by the pin decoder — so an ordinary
`config rm` still refuses an oversized manifest that window calls newer instead
of deleting it as damage.

_Not the same as_ `config.toml`, snapshots, lock files or the refusal log.

## Config snapshot

The read-only project-config base: identities only for the route levels that
existed, the existing lock identity if any, and either file identity plus bytes
or explicit file absence. It creates no directory, lock, or file; publication
bootstraps and then requires a lock identity.

## Config buffer

The private copy of the project config that `agent-vm config edit` hands to the
operator's editor: a `0600` `config.toml` inside a `0700` directory under an
admitted temporary root. It is the operator's artifact — every failure after the
editor starts keeps the whole directory and prints its path — and it is not a
**config snapshot**: the snapshot is a read of the store, the buffer is what will
be offered to the writer. Byte equality with the seed authorizes no cleanup, and
swap or backup files beside it are never read as the buffer.

## Saved-but-unloadable

A project config that `config edit` published and that then fails to load or to
catalogue: a dangling `ALIAS:tool`, a bad `ALIAS:image`, a missing trusted source,
any other semantic failure. The file is **live** and launches refuse, so the
message says "saved <path>, but it does not load" and exits 1; it is never
"nothing was written". Distinct from a **static refusal**, which is decided
without the store (TOML, misplaced keys, `[[sources]]` shape) and
publishes nothing.

## Stale config save

A refused publication because the snapshot's route, lock, file identity, bytes,
or absence no longer matches the under-lock state, or because the final route or
destination authority boundary changed.

## Project config revision

The `(device, inode)` and byte digest of the verified project config an approval
review read. A commit re-reads it twice — when it starts and as the final check
before the pin manifest rename — while holding `config.lock` then `pins.lock`
from that final check through the rename, and refuses if the file is absent or
different. So no config writer that goes through agent-vm can publish a
replacement into that interval. A same-user write that takes no lock can: it
lands if it starts after the final check, in a measured 0.3–2.4 ms that the
commit's staging temporary announces (ADR-0085).
_Not the same as_ a **generation**: the generation fences the source pin store.

## Expected digest

The `sha256:<hex>` half of one `agent-vm config approve --expect
SOURCE=sha256:HEX` binding. Approval requires an expected digest for every
declared `trust = false` source, each equal to the digest the same inspection
hashed; a missing or different one refuses the whole batch (ADR-0085).

## Image reference versus approval

A reference selects an OCI name such as a tag or digest; an **image approval** separately binds that canonical reference, project, platform, and measured child digest.

## Boot image

The finished image selected for a guest session, independently of **tool**
declarations and how the image was built. It contains the software used in the
guest; tool declarations do not install that software.

## Image pull

Explicit native reacquisition and candidate-scoped approval of a project's
in-use OCI references, without booting a guest. Its worklist contains the
ambient boot operation and recorded active-role holders on the host platform.
A **target filter** narrows the ambient-reference/held-reference set; it does
not select a boot image. An unheld historical pin is not a target merely because
uncertainty preserves it. The invocation is consent: nothing is asked or read.

Only the unfiltered ambient default-tier operation may establish or adopt.
Adoption acquires H instead of unheld D; held D is pulled independently. The
bookmark moves, not the recorded Boot holder. An unfiltered default
selection/offer error refuses the command before freeze; unreadable configuration
cannot fabricate a selection. After freeze, failures preserve only their own
transactions; successful siblings remain and may change effective defaults or
content even with exit 1. The ADR-0067 D9 recommendation-host-seed exception
remains. A pull preserves role knowledge and claims no role; new approvals it
creates are unheld and are protected by unresolved roles until the scope's
corresponding first claim.

_Avoid_: "image refresh" (the name before 0.7.56); "docker pull" (the Docker
daemon is never read).

## Image cache

agent-vm's own microsandbox image cache (the ambient backend's cache dir,
including a persisted shared redirect) — the only place a launch looks before
a registry. `agent-vm image build` and `agent-vm image import` publish into it
under a mutable **result reference** — `--tag`, or for import the `--docker`
source when no tag is given — plus any names the archive carries. The Docker
daemon store is not it.

It is not an approval authority: publishing an alias, deleting the cache or
redirecting it never changes an **image pin**, and a pinned launch reacquires
the approved digest rather than trusting whatever an alias names. Only the
**result reference** an explicit build/import names is approved, and only by
that command: an archive-carried alias never creates or replaces a pin.

_Avoid_: "local images" without saying which store.

## Default boot image

The **boot image** a session boots when neither the command line, nor the
environment, nor the user config, nor the project config selects another. An
established **project** keeps its default independently of later changes to the
host's **retained default boot image**.

A project establishes its default on its first successful default-tier
preparation — a launch, `setup` or `image pull` — from the retained default,
or from the **initial recommendation** when the host has none. It is recorded
with the project's approvals in `image-pins.json`, so establishing it and its
first pin are one save. Only an explicit `image pull` moves it, and only to
the host's existing retained default; running that command is the **image
approval** for the move. Nothing establishes a default from a selection made
while the tool configuration was unreadable: that selection is provisional. See
[USAGE.md#project-default-boot-images](USAGE.md#project-default-boot-images) and
[ADR-0067](docs/adr/0067-project-default-boot-image.md).

## Boot image contract

What any boot image must provide for a session — host-architecture Linux, Bash
on `PATH`, the selected program executable by the guest user,
`/etc/passwd`/`/etc/group` — defined in
[USAGE.md#boot-image-contract](USAGE.md#boot-image-contract). Not a version
stamp. _Avoid_: image API, image-API version.

## Image selection

The one image a session boots, chosen independently of the launched tool:
either a **launch build** (`--dockerfile`) or, when the launch does not type it,
`--image` (command line) > `AGENT_VM_IMAGE_TAG` (an empty value is unset) >
project config `dockerfile` (a **launch build**) or `image` (its own reference,
or `NAME:image` selecting a [config source](#config-source)'s image) — never
both > the first `allow = true` source in
`[[sources]]` order that declares an `image` (the implicit `home` source by
default) > the **default boot image**. The catalog is never an input, so changing a runtime
tool declaration cannot change the image. A config-file `image` must be an OCI
reference, except the project config's `ALIAS:image` selection; `--image`
additionally accepts whatever msb accepts (a local rootfs or disk image).
`--dockerfile` beside a typed `--image` is a usage error, not a precedence
question. Only a launch build
builds an image; nothing else a launch reads can. See
[USAGE.md#selecting-the-boot-image](USAGE.md#selecting-the-boot-image) and
[ADR-0035](docs/adr/0035-consume-user-owned-boot-images.md). Winning is not
authorization: every OCI source is recorded as an **image pin**, and a launch
consumes the approved child digest. Precedence only chooses which pin's source
is looked up. Local paths and a typed launch build remain unpinned; the project
config's `dockerfile` is the launch build that is pinned (see **Dockerfile
pin**). Selection is
recomputed per invocation; recorded use in the **active image set** is not
another selection tier or an edit of the **default boot image**.

## Launch build

A Docker build the **launcher** runs because the user typed `--dockerfile FILE`
on the command line, or because the project config's `dockerfile` key names a
file whose **Dockerfile pin** is approved — never because of an environment
variable, the user config, a config source or the **catalog**. For the typed
flag, its context is the Dockerfile's typed parent directory; for the pinned
route it is the directory descriptor the load retained when it admitted that
lexical parent, duplicated for the child and never re-walked by pathname. Every
such launch builds, and Docker's own build cache decides what is rebuilt. Each distinct
result is published into the **image cache** under an internal name derived from
the Dockerfile's path, and that launch boots exactly the content it just built.
Typing the flag, or approving the Dockerfile pin, is the consent, so a launch
build writes no **image pin** and needs no **image approval**. A build failure is the launcher's own failure,
never a guest status. For a named, reusable image, use `agent-vm image build`
and `--image`.

Its **launch-build export** is Docker writing the built image out as an OCI
archive for publication — a transfer distinct from publishing into the **image
cache**. Its **launch-build probe** is a first Docker run of the same build that
writes no image anywhere and reports the built manifest digest through a private
`--metadata-file`.

_Avoid_: "derived image", "project image" (retired terms for automatic builds);
"auto-build"; "re-import" for the launch-build export.


## Project

The canonical host working directory of an agent-vm command, not its Git
repository or build context. Worktrees and subdirectories are distinct projects;
symlink aliases of the same directory are one project.

The command captures it **once**, at its entry point, and the tool-config
discovery, session state and **image pins** all consume that one capture: an external `rename` changes what
the process's working directory is called without any `chdir`, so a second read
could name a second project mid-command. The identifier stored in approvals is
the lowercase hex SHA-256 of the captured path's bytes, and the same id names the
project's config directory under `~/.config/agent-vm/projects/` (holding
`config.toml`, `pins.json`, and `github-repos.json`) and its records
in `image-pins.json`/`allowances.json`; the 12-hex name of the project's state
directory under `$AGENT_VM_STATE_DIR` is that digest's prefix.

_Avoid_: "workspace", "repo" (both are other things), "current directory"
(the project is a capture, not an ambient read).

## Retained default boot image

The host's retained choice of exact image content, used to initialize a
**project**'s **default boot image** when that project has none. Changing this
host choice does not replace an established project's default.

It lives in the user-scoped `$HOME/.config/agent-vm/default-image.json` as a
digest-pinned bookmark, not a download cache: it is independent of the msb image
cache, `AGENT_VM_STATE_DIR` and any project, and it is written **only after** the
image was acquired (success-before-adoption). Automatic initialization is
insert-if-absent and happens only for the **initial recommendation**, so no
failed or concurrent first launch overwrites it and no project's own default
re-seeds it. A deliberate `image set-default` acquires its target and saves the reference in
the higher-precedence **Project config store**; it writes neither this retained
record nor an **image pin**. The retained record holds a digest only — no source
tag, platform or tool metadata — so a pull reacquires that digest rather than
following a tag (issue #392). See
[USAGE.md#setting-this-projects-boot-image](USAGE.md#setting-this-projects-boot-image)
and [ADR-0078](docs/adr/0078-project-config-writer.md).
Distinguished from the **initial recommendation** below. See
[USAGE.md#the-retained-default](USAGE.md#the-retained-default). _Avoid_: cache
entry, default config, pinned layer.

## Image pin

One **project**-scoped approval record: the **project** identifier, the canonical
OCI reference and the measured host Linux platform
(`linux/<arch>[/<variant>]`) of that reference, mapped to the approved
host-platform manifest **child** digest and a monotonic revision. Stored in the
user-scoped `$HOME/.config/agent-vm/image-pins.json` (with `image-pins.lock`),
host-managed and independent of the **image cache**, `AGENT_VM_STATE_DIR`,
repository files and the **retained default boot image**. A launch or `setup`
consumes `repo@child`, never the selected tag or index. Only `image pull`
re-resolves an in-use source and approves what it resolves; `image set-default` resolves
its target but approves nothing; `image build` and `image import` approve their
own result reference. Each of those reads and writes only the invoking project's
records:
approval changes in one project never change another project's approved content,
while cached bytes stay shared. Local rootfs/disk launches and **launch builds**
are never pinned.

_Avoid_: "lock file"; "tag pin" (a pin names a child digest, not a tag); "cache
entry" (cache evidence is not approval); "host-wide approval" (per project since
[ADR-0063](docs/adr/0063-project-scoped-oci-image-approval.md)).

An **image pin** remains while a role holds it or an unresolved role can still
need it. Both known-absent roles justify retirement. A first claim of one role
does not resolve the other. Its revision is an opaque approval token; role-only
bookkeeping does not replace approved content or that token.

## Active image set

A **project**'s last successfully acquired OCI boot selection plus the output
reference of its latest successful `image build` or `image import`, not a history
of earlier selections or publications. Shared references remain needed while any
active role needs them. The boot selection is the last OCI selection a launch or
`setup` successfully acquired, including a one-off override, not the ambient
next-launch selection. Roles are per Linux platform. There is no build-input
role: tracking literal build inputs (#544) and Dockerfile dependencies (#545) is
deferred and adds no placeholder here. The **image pull** worklist also
includes the ambient operation before a recorded role, with ADR-0067 D7's
unheld-D adoption substitution; a pull claims no role.

A role is **unresolved** in a project/platform scope until that single-holder
slot is first claimed. A successful claim resolves that role for every record in
the scope, not just its target. A record can hold one role while its other role
remains unknown. **Unclaimed** means it holds no known role, not that both roles
are known-absent. Only both known-absent roles justify retirement; uncertainty
can retain approvals beyond the two known holders until the missing role is
claimed once. A pull does not claim roles.

Retirement discards approval authority, not shared cached bytes. Later use
acquires the source under the ordinary cache-first policy; the old approval is
not restored, although the digest may be the same.

_Avoid_: approval history; running-session set; cache inventory.
See [ADR-0068](docs/adr/0068-active-image-set.md).

## Image candidate

Content acquired and validated by a native operation but **not yet approved**:
the resolved host-platform child plus the measured guest content identity
(verified config digest and ordered layer diff IDs). A candidate exists only
long enough to be approved, and it is frozen once resolved, so a registry moving
before the commit cannot substitute content.

_Avoid_: "pending image"; "download" (a candidate is validated, not merely
fetched).

## Image approval

The candidate-scoped replacement of an **image pin** by the explicit command
that causes it — `image pull`, `image build` or `image import`. The command is
itself the consent: the escaped source (or the default tier's fixed label), the
platform and the full old and new digests are rendered on stderr before the
commit, and nothing is asked or read. A first pin or an unchanged digest has no
replacement-consent render; the explicit command may still report its outcome. Distinct from **credential authorization** (which host credential may
be injected) and from cache repair. An immutable source that resolves to
different content is an integrity failure, never an approvable change.

To keep an approval, do not run `image pull` for that reference, or select it
by digest.

_Avoid_: "confirmation prompt" (nothing is asked); "update check" (there is no
launch-time probe); "cache approval".

## Initial recommendation

The immutable `@sha256:…` reference a launcher offers when neither the project
nor the host has a default, compiled into the binary (the released v0.1.3
multiarch index; a launcher release may change it). Reading it never writes; only
a successful acquisition initializes the host record with it. A release that
changes this value changes what a *new* host is offered, never an existing
retained default or an established project's default. _Avoid_: default image
(unqualified), tag default.

## Standard image

The maintained all-six-agent finished release product, distinct from the tool-free
base and from a user's retained selection. Sources belong to the independent
[image repository](https://github.com/gregwebs/agent-vm-images). The contributor
`vendor/agent-vm-images` gitlink records source provenance, not runtime image
identity; installed launchers need no source files.

## Base image

The tool-free foundation built from the image repository's sources, which the
**default boot image** and user-owned images can extend with ordinary Dockerfiles.
The launcher never builds it; it is local-only source content for image authors,
not a public release product.

## Image-owned Pi package

A pinned Pi extension the image installs as a real npm project root under
`/opt/agent-vm/pi-packages/` and activates with an explicit wrapper
`--extension` — as opposed to a bare `.js` file under
`/opt/agent-vm/pi-extensions/`, or a package Pi manages itself in per-project
guest state. Invisible to `pi list` / `pi update`. See
[ADR-0023](docs/adr/0023-image-owned-pi-extension-packages.md).

## Retired terms

These named a system the launcher no longer has; they are kept here so older
notes still resolve. See
[ADR-0035](docs/adr/0035-consume-user-owned-boot-images.md) and its appendix,
which also records why the design was abandoned (its own records, ADR-0029 to
ADR-0034, are removed).

**Base link** (the retired Docker-local import tag), **Layer**, **Composition root**, **Base selection**, **Composed default
image**, **Parent**, **Layer image**, **Current tag**, **Stitching**,
**Composed tool image**, **Tool image contract**, **Stitch check**, **Rebased
composition**, **Layer DAG**, **Derived image**, **Project image handle**,
**Layer identity / hash**, **Declared account**, **Layer image contract**.

## Boundary contract

A `verus!` block, in the module that owns a **pure** function whose decision is
a security boundary, a resource limit, or the parse of untrusted input,
carrying machine-checked `requires`/`ensures` and loop invariants. The rule for
when one is required, the **verified surface** (one row per site, naming what is
proved), the **trusted boundary** (what the proved code calls and trusts), and
the rule that a contract is obtained by **extracting the decision, not the
I/O**, are all
[ADR-0018](docs/adr/0018-machine-checked-boundary-contracts.md). A plain build
needs no Verus: the macro erases to ordinary Rust. CI verifies the contracts in
`.github/workflows/verus.yml`, gated and self-asserting (a run that verifies
nothing fails).

_Avoid_: "verified module" — the unit is the decision, not the module it lives
in; "contract test" — a test samples the input space, a contract is checked for
all inputs.

## Harness check

A boot-free check of the test harness's own fixtures, drivers and oracles,
run without a microVM. It samples inputs; it is not a **boundary contract**.

_Avoid_: "contract", "contract test" — reserved for machine-checked
properties.

## Git metadata mount

An additional live mount exposing the per-worktree or shared Git metadata of
the linked worktree at the launch directory; it is not a mount of another
checkout. Its mode describes that additional mount, not repository-wide write
permissions.

_Avoid_: "read-only repository", which promises more than a mount mode.

## Forked mount

A writable, project-scoped persistent mount initialized once from a host
**directory**. After initialization, the fork and source are independent; a
fork can omit entries while seeding (`:fork:exclude=REL`), never copies a
**Protected host file**, omits a node no snapshot can carry (a socket, FIFO or
device node) with a notice rather than refusing the seed, and files are never
forked (a regular file is a read-only bind). See
[ADR-0013](docs/adr/0013-add-forked-mounts.md),
[ADR-0014](docs/adr/0014-narrow-fork-mounts-to-directories.md) and
[ADR-0054](docs/adr/0054-omit-nodes-a-fork-seed-cannot-carry.md).

_Avoid_: "bind mount", which remains connected to the host path; "copy-on-write
mount", which implies lazy shared backing storage.

## Config mount

A mount declaration a config selects: an entry of a file's top-level `mounts`
defaults, or of a `[[tools]]`'s own `mounts`, or a leaf of a selected
**Mount set**. The defaults apply to every launch; a user tool's list is authority
and applies to a launch of that tool, own plus inherited through its `tools`
closure, while a project or sourced tool's list is live on that tool's launch —
a declaration is a launch verb (#749). All of it is suppressed for one launch by
`--no-config-mounts`, which never touches an explicit `--mount`. A config mount is
parsed, claimed and prepared exactly like a
`--mount` (same grammar, guest-path rules, merge/refuse rule and protections); it
differs in path spelling: `~/` in `HOST` or `GUEST` expands to the host `$HOME`
text (under `--root` too), a host starting with `.` or containing `/` is
project-relative, and no other relative form is accepted. It also
differs in origin, which diagnostics report as `mounts[N] in
"<file>"`, `tools[N].mounts[I] in "<file>"` or `mount_sets["NAME"][I] in
"<file>"`. Presence, not contents, is what makes the writing file
**authority-bearing** for its own read: the user config through ADR-0040's read
policy, the project config through its own unconditional verified read
([ADR-0073](docs/adr/0073-host-managed-project-config.md)), and a source through
its route check or pin. An `allow = false` source's top-level `mounts` is inert
(not refused), and a sourced file's tool mount is live on that tool's launch
(ADR-0079). See
[ADR-0046](docs/adr/0046-verified-user-config-mounts.md).

An entry may also be a **Mount set** reference (`set:[ALIAS:]NAME`), which selects
that set's direct declarations; the set's leaves are the config mounts,
attributed to the set entry rather than to the list that selected it.

_Avoid_: "default mount" — agent-vm's own project/state/home mounts are not
this, and a config mount can be read-only or forked; "persisted mount" — a
config mount is re-selected at each launch, not stored per project, and a fork
copy is persisted but is not a config mount.

## Mount set

A named list of mount declarations in one file's `[mount_sets]` table — the
user config, the project config or a sourced file (#738) — selectable by its exact
name from a defaults list, from a tool's own `mounts` list, from another set's
entries, or from `--mount set:NAME`: `set:ALIAS:NAME` names the holder, and a
sourced file's bare reference resolves inside itself. A set is a selector, never a mount mode, credential request,
tool or store: **declaring one mounts nothing**, and only a launch that selects
it grants filesystem access. Names are case-sensitive ASCII
(`[A-Za-z0-9_]` first, then `[A-Za-z0-9_.-]`), so a name can never look like a
flag, a path or a modifier, and tool/route words are not reserved; the config's own
top-level field names (`mounts`, `mount_sets`, `network`, `image`, `tools` and
`egress_sets`) are, so a key a `[mount_sets]` header scopes into that table is
reported as the scoping mistake instead of loading as a set. Sets compose:
a set's entries are direct declarations or other set names, forward references
resolve, and a set-reference **cycle** is invalid (a `tools` cycle is not). Each
declared set's transitive **closure** is validated at load — unknown names,
invalid definitions, cycles and a closure that claims one guest path twice with
different declarations are config errors even in an unused set and under
`--no-config-mounts` — with a bounded number of leaf visits, so a crafted file
cannot hang load. A set reference is `set:NAME` or `set:ALIAS:NAME`; a bare word
is refused, and modes, guest paths and exclusions belong to the leaves. Selection
is deduplicated and conflict-checked by the same claim rule as any other mount,
and a set name, nesting, config origin or traversal order never enters fork
identity. Every tier may **declare** sets: the built-in catalog still refuses one
by presence (its presence would ask for authority it may never have), a sourced
file resolves `set:NAME` inside itself and refuses a qualified spelling, and the
project config's own name wins unqualified while `set:ALIAS:NAME` nests another
file's set. Implemented in #397 and #738; see
[ADR-0048](docs/adr/0048-named-mount-sets-and-tier-local-tool-references.md) and
[USAGE.md](USAGE.md#named-mount-sets).

**Wiring note (#738 P3), for a reader who owns this code next.**

- `set_scope::SourceScope` owns the **alias inventory** and every read source's
  compiled table; `SourceScope::launch(project)` adds the project's table and is
  what a project consumer or a CLI flag resolves through. There is deliberately
  no `ConfigReport::declared_aliases()` or `default_user_alias()` accessor: the
  scope is the inventory, and a holder is built from the reads, never from the
  report.
- A bare name that reaches **no** holder is `Unknown`, and nothing consults a
  user-file verdict — "no user config at all" and "no such set name" are one
  refusal. Only a name that reaches a holder asks that holder's captured verdict.
  Do not restore a user-verdict refusal for the first case.

_Avoid_: "mount group" / "mount profile" — a set is a list of declarations, not
a policy; "enabled set" — declaration is not selection.

## Tool reference scope

The definitions in the one configuration file that declares a tool, within
which its `tools` references resolve — including definitions hidden from
launch-verb selection by another file. A name that only another file declares is
a config error, never an opt-in to crossing files. A tool defined in that scope
supplies its own credentials, requested names, `persist` paths, `env`,
`network_requests` and **Config
mount** declarations to any launch whose `tools` closure reaches it, verb
or no verb; the synthesized fallback `shell` is not a declaration in
any file's scope, so it cannot be named either and has no closure of its own
(it receives the effective `default_tools` grant as the shell affordance). Implemented in #395; see
[ADR-0048](docs/adr/0048-named-mount-sets-and-tier-local-tool-references.md)
and [ADR-0017](docs/adr/0017-tool-declared-provisioning.md).

## Protected config directory

`~/.config/agent-vm`, where `credentials.yaml`, `[network]`, `mounts`,
`[mount_sets]` and a full tool's own `mounts` authorize launch secrets, egress,
config mounts, mount sets and tool config mounts respectively, and where each
project's **tool config tier** lives under `projects/<project-id>/`. This
directory is never
inside a writable live bind. Protection includes directories its lookup searches
and prospective directories reached through missing components, measuring raw
`$HOME` and the account home. Because the project configs sit *inside* the
directory, `projects/` and every existing project directory are measured as
stores of their own — so a writable bind of one is refused while a bind strictly
inside it is not — and every `projects/<project-id>/config.toml` joins the
one-name (hard link) rule. Read-only binds and fork copies are exempt.
See [ADR-0038](docs/adr/0038-config-dir-exposure-guard.md) and
[ADR-0073](docs/adr/0073-host-managed-project-config.md) for the rules and gaps.

_Avoid_: "masked"; "protected host file", which means the Pi files.

## Protected host file

One of the two host Pi files agent-vm must never hand to a guest —
`~/.pi/agent/auth.json` and `~/.pi/agent/models.json`. A live bind that would
expose one is refused; a fork omits it from the copy. Reachability is decided
by canonical **identity** (`(dev, ino)`) and component-wise canonical
**containment**, never lexical path matching alone. See
[ADR-0020](docs/adr/0020-protect-host-pi-credential-files.md).

_Avoid_: "masked file" — masks were removed by
[ADR-0014](docs/adr/0014-narrow-fork-mounts-to-directories.md) and nothing is
overlaid; "excluded" — `:exclude=REL` is a user-declared seed option, while
this is an unconditional launch invariant.

## Egress authority

**Egress allowance**: a numeric IP/CIDR with optional transport and port.
Address-wide, never hostname-isolated; sharing an allowed address shares its
permission within those filters.

**Hostname allowance**: one exact ASCII DNS name (`api.example.com`, or a single
label such as `build`) authorized for **TLS on intercepted ports only** — SNI
and DNS-cache verified, never plain HTTP, never UDP. A bare name covers every
intercepted port of the launch; `tcp://HOST:PORT` pins one. This is the narrow
alternative to the internet grant; a hostname resolving to a private address
still needs a local or group allowance for answer eligibility. See
[ADR-0037](docs/adr/0037-hostname-egress-allowances.md).

**Intercepted port**: a port on which the runtime terminates guest TLS to
inspect the SNI. Interception is **per-port and global**: on an intercepted port
every destination needs a TLS ClientHello with SNI, and UDP/QUIC is dropped.
A hostname allowance's ports are the launch-wide `{443}` unioned with every
`tcp://HOST:PORT` port, so naming a port for one hostname widens every bare
hostname and makes that port TLS-only globally.

**Group grant**: internet = `Public`, LAN = `Private`, host = sandbox gateway.
Each is independent. Host includes host-resolver query authorization; internet
also authorizes DNS for any name. A hostname grant authorizes lookups of its
own name only, never arbitrary-name DNS. Numeric and LAN-only grants do not
authorize DNS.

**Tool authorization**: the `[[tools]]` declaration itself. Every declaration is
a launch verb, bare when it wins its name and always as `<alias>:<name>` for a
user or sourced one, and launching it activates every one of its fields —
command, args, `interactive_shell`, env, credentials, `persist`, `mounts` and
`network_requests` (ADR-0079). The top-level **`default_tools`** grant is what
`agent-vm shell` provisions automatically, and what a direct command receives
only when a config wrote the key; a project `use_tools` list authorizes which
source a bare `default_tools` name resolves to. A project
`use_mounts`/`use_egress` list
authorizes the source a bare `set:NAME` resolves to, in the project config and on
both flags.

**Network request**: a tool declaration's statement of a TLS destination (exact
name + port) it expects to contact. For a **declared** tool it is authority: the
launch grants each as an exact `tcp://HOST:PORT` hostname allowance. A request
folds over the same-file `tools` closure, and a `default_tools` grant folds the
same way. A shipped template grants nothing on its own: it is not a declaration
until a config file declares it (since 0.8.8, #750,
[ADR-0083](docs/adr/0083-no-compiled-in-runtime-tools.md)). An **image label's**
request is different and stays non-authoritative: reported, never granted.

**Egress reference**: an `allow_egress` entry (persisted or `--allow-egress`)
that stands for other allowances. `set:[ALIAS:]NAME` is an **Egress set** lookup:
the project config resolves its own set first, then the source `use_egress` authorizes, then
the one file that declares the name, and a qualified spelling names the holder;
a sourced file resolves `set:NAME` inside itself (#738). The built-in catalog
declares no set, so nothing resolves there. `set:NAME` implemented in #511.
`tool:NAME` existed from #506 and was removed by ADR-0075, because a declared
tool grants its requests directly (the ADR-0075 `allow_tools` requirement was
itself retired by ADR-0079).

**Egress set**: a named list of allowances and egress references in one file's
`[egress_sets]` table — the user config, the project config or a sourced file —
compiled at load into one closure with the sets it nests. Declaring one grants
nothing; only a selecting `set:NAME` reference does. Every declared set is
validated and compiled, used or not, under one bounded visit budget; a reference
cycle is a config error. A resolved reference is identified by `(resolved file,
exact name)`, so two spellings that reach one file are one row; notices render the
first-use spelling, and `doctor` attributes each row to the file that wrote it —
never to the sets it nests (#511, #738).

**Image request**: a **network request** a **boot image** declares in an
`org.agent-vm.network-requests.image.<component>` OCI label; it applies to every
launch of that image. Never a grant. Read from the validated OCI config of the
content the launch boots, before the sandbox is created, and reported as one
`for every launch` group (#505).
See [ADR-0060](docs/adr/0060-image-network-requests-reported-once-then-as-changes.md).

**Agent request**: a **network request** a **boot image** declares for one
agent in an `org.agent-vm.network-requests.agent.<agent>` label. The launcher
reports it grouped under that agent and never matches it to the launched tool, so
a renamed or wrapper tool cannot silently miss its group (#505).

**Image request baseline**: the set last **shown** for each label group of one
selected image reference, kept in the display store
(`<state root>/image-network-requests.json`) with the ignored-label facts. It
advances for a group only when a launch printed a line for that group, so a
covered-only change stays **pending** until some launch shows it; a covered
addition that arrives in the same launch as its own group's line is absorbed
(`agent-vm doctor` lists it). Display state, never authority, bounded at 256
references and 8 MiB. See
[ADR-0060](docs/adr/0060-image-network-requests-reported-once-then-as-changes.md).

**Persisted grant**: user-authored host authority in a user-tier `[network]`
setting, read only from a verified file and merged per launch. CLI flags override
persisted Boolean values and add allowances for that launch; launches never
write grants back. The project tier refuses `[network]`.
See [ADR-0040](docs/adr/0040-persisted-user-network-authority.md).

**Session**: one launch — one launcher process and its VM, from boot to
teardown. A relaunch is a new session; there is no resume.

**Session allowance**: a network allowance that lives only as long as its
session and is never persisted. It exists only in the launcher's memory
(`allowances::apply::LiveAllowances`) and vanishes at teardown; `agent-vm access
allow` without `--project` creates one, and it is never written to
`allowances.json`, `refusals.json` or any other file. See
[ADR-0066](docs/adr/0066-live-egress-allowances-and-writer.md).

**Project allowance**: a permanent network allowance (until revoked, no expiry)
bound to one project's path identity, whatever tool is launched. A moved or
copied project does not inherit it. Its authorization record — the **project
allowance record** — is host-controlled and not writable through any guest bind
(a read-only bind can read it, which is what `m13`/`m14` in
`tests/mount_protected_config.rs` show). Host-wide breadth is never granted from
a live approval. See
[ADR-0065](docs/adr/0065-project-allowance-record.md).

**Live policy swap**: the one way a running sandbox's policy changes. The
launcher derives `session ∪ project` through the same `EgressAuthority` the launch
used (`set_recorded`, then `policy`), requires the candidate's intercepted ports to
be a **subset** of the launch's (removals narrow; additions are refused or
deferred), and calls `Sandbox::update_network_policy`, which returns the runtime's
monotonic revision (boot is 1). Nothing else constructs a rule. See
[ADR-0066](docs/adr/0066-live-egress-allowances-and-writer.md).

**Configured, recorded, session**: the three sources of one launch's authority.
**Configured** is `EgressAuthority.configured` — this launch's flags and the
verified user `[network]`, fixed at `resolve`. **Recorded** is the project
allowance record, adopted at boot and replaceable live. **Session** is a live
in-memory grant. No single signature carries two of these senses.

**Effective egress**: what one session's guest may reach right now — its
configured authority, its applied project allowances and its session
allowances, as of the runtime's latest confirmed policy revision. A recorded
allowance not yet applied to the session is not effective egress. Credential
and GitHub repository rules narrow effective egress; they never add to it.
`agent-vm access egress` shows it, asked of the launcher over protocol v3;
nothing about it is stored.
_Avoid_: "all egress", "allow list".

**Project allowance record**: the file one project's allowances are read from:
`~/.config/agent-vm/allowances.json`, keyed by the full SHA-256 of the project's
canonical path, with each record's `path` column as that digest's preimage. It is
written by `agent-vm access allow --project` and deleted by `agent-vm access
revoke` in 0.7.45, under `allowances.lock`; the writer refuses to replace a file
it cannot decode, so a hand-edited or damaged file is never reset. For a running
reachable session, project/all revoke deletes the record inside the controller's
`op_lock` through the protocol-v5 `revoke-record` operation, bound to the selected
8-hex SID and a SHA-256 fingerprint of the store-directory spelling; direct
deletion offline is allowed only when the strict observation is healthy with no
live writer or unresolved peer (or the project/path-bound absent `SessionsDir::open
Ok(None)` case). Session allowance semantics are unchanged: memory only, never
persisted. It is an
**authority** store, so it refuses rather than heals: an unusable file is not
applied, is named once, and leaves the launch with its configured authority. The only launch refusals it adds
are the guard's — a hard link (`nlink != 1`), or a file the guard cannot inspect.
`doctor` calls a recorded path **orphaned** when it no longer reaches a
directory: a path replaced by a symlink to a live directory is followed and
reported as a project, a dangling link is an orphan, and a path that cannot be
inspected at all is `unknown`, never asserted gone.

**Project ignore record**: the display-side file one project's project-scoped
ignores are read from: `~/.config/agent-vm/ignores.json`, keyed like the project
allowance record by the full SHA-256 of the project's canonical path, written
under `ignores.lock` by `agent-vm access ignore --project` and removed by
`access unignore --project` (or default unignore). Each record carries a fresh
32-hex `record_id` used to join a running launch's adopted project source
against the store; timestamps are display-only. It is never egress authority: a
damaged or unreadable file is not applied, is named once, and is never rewritten,
so every refusal stays announced. A launch adopts the project's records beside
its declared `ignore_egress` marks; removing a row from the store does not
change a running session's adopted copy until relaunch. See
[ADR-0088](docs/adr/0088-ignored-destinations.md).

**Recorded, admissible, applied**: the three levels of "an allowance covers this
refusal", kept apart everywhere. **Recorded** — a usable record for this project
names the destination, by a conservative syntactic query (`covers`); the only
level this release computes or displays. **Admissible** — the runtime's own
evaluator would admit the flow under a policy containing that record; never
computed in production, only as a test oracle. **Applied** — this session's
runtime confirmed a policy revision **after** the refusal, so the allowance is in
force *now* and was not in force when the flow was refused — which is why the flow
was refused at all. `access` says "allowed in this session (rev N)", and says
"not confirmed for this session" when no such revision exists. See
[ADR-0065](docs/adr/0065-project-allowance-record.md) and
[ADR-0066](docs/adr/0066-live-egress-allowances-and-writer.md).

**Sandbox refusal**: any refusal the sandbox imposes on the guest and can
report. Its kinds are **network denial**, **policy lock** (administrator or
platform), **credential refusal** and **GitHub repository refusal**; only a
network denial can be lifted by an allowance. Showing a refusal never
authorizes anything.

_Avoid_: "block" as a noun ("sandbox block"); "denial" for the non-network
kinds.

**Access prompt**: the launcher's in-terminal question about one **network
denial**, shown only on a direct launch whose terminal the launcher relays. It
holds the guest's terminal stream — output is kept back, keystrokes go to the
question — and never pauses the VM. It is answered by typing a letter (or its
word) and pressing Enter; nothing but Enter submits, the input is ignored for a
settle window after the question appears, and a read that is not one clean key
stroke clears the line. It answers through the same live grant as
`agent-vm access allow`, and an answer given elsewhere first wins. See
[ADR-0069](docs/adr/0069-in-terminal-access-prompt.md).

_Avoid_: "block prompt"; "pausing the guest".

**Ignored destination**: an exact hostname whose **network denials** are recorded
but never announced — no hint line, no **access prompt**, no notification. It
grants nothing: the destination stays refused, and `agent-vm access` still lists
its refusals, marked ignored and naming where the ignore came from. An ignored
refusal uses up nothing, so a later refusal of another destination is announced as
if the ignored one never happened. Only a network denial of a name can be ignored;
an address, a policy lock, a credential refusal and a GitHub repository refusal
cannot. Ignoring is not a third answer beside allow and refuse — refusal is the
default, and an ignore only changes whether it is announced. An ignore never
refuses: when a launch's authority grants a name that something also ignores, the
name is allowed and the ignore has nothing to act on. One tool declaration that
both requests and ignores a name contradicts itself and is refused.

_Avoid_: "ignored domain" (the unit is an exact name, not a suffix); "silenced" or
"hidden" (it is shown in `access`); "blocked".

**Refusal ID**: the 8-hex ID of one entry in the **project refusal log**,
derived once from the session and the entry's key — the kind, the destination,
and, for a credential refusal, the credential refused — and then stored, never
recomputed. It coalesces every refusal of that key in that session — for a
credential refusal, of that credential at that destination — so it names a row a
reader can quote and a later slice can grant against. The same destination in
another session gets a different ID; the same ID appearing in two sessions is
flagged in a footer and never renamed. See
[ADR-0064](docs/adr/0064-read-only-refusal-feed.md).

**Project refusal log**: the launcher's own bounded copy of what this project's
sessions refused — `<state root>/<hash>.sessions/refusals.json`, a host-only
sibling of the guest-visible state directory, beside `<hash>.secrets` and
`<hash>.mounts`. It exists because the runtime's `network.log` dies with its
sandbox; it is a *display* store, so it self-heals (a damaged file is set aside
and rewritten) where an authority store refuses. Its directory also holds the
**session control sockets** `<hash>.sessions/<sid>.sock` that `agent-vm access`
dials, owned by the launcher and never TCP. A guest bind cannot write it.

_Avoid_: "block log", "refusal cache" (it is the record, not a cache of one), and
"refusal list" for anything but the rendered table.

See [ADR-0036](docs/adr/0036-default-deny-launch-egress.md) for DNS limitations and
[ADR-0037](docs/adr/0037-hostname-egress-allowances.md) for hostname allowances;
[ADR-0039](docs/adr/0039-non-authoritative-tool-network-requests.md) for requests
— since 0.8.8 only an image label's requests can be reported, because a declared
tool's are granted and nothing shipped is a declaration
([ADR-0083](docs/adr/0083-no-compiled-in-runtime-tools.md)).

_Avoid_: "saved policy" / "profile" for a persisted grant;
"requested allowance" and "tool allowance" for a network request or an
egress reference (a request is not an allowance; a reference selects allowances); "domain allowance", "wildcard host" and
"host allowance" for a hostname grant — the unit is an exact name, not a suffix or a host; "allow list" for the
whole policy; "network profile" (the runtime's `from_profiles` abstraction,
deliberately not used for tool launches).

## Sandbox resources

**Resource ceiling**: a **session**'s boot-time maximum vCPU and memory capacity
(`max_cpus`, `max_memory_mib`), configured by `--cpus` / `AGENT_VM_CPUS`
(default `2`) and `--memory` / `AGENT_VM_MEMORY_GIB` (default `8` GiB). Live
resize grows and shrinks a running guest's **resource commitment** within this
ceiling without restarting the VM, and can never exceed it. Both axes move:
memory and vCPUs.

_Avoid_: calling `--memory` or `--cpus` the initial or fixed allocation — they
set the ceiling.

**Boot commitment**: the initial online vCPUs and memory (`cpus`, `memory_mib` /
`boot_mib`) a **session** starts with at VM creation: `min(1, max_cpus)` vCPUs
and `min(512 MiB, max_memory_mib)` RAM. Because `virtio-mem` plugs and unplugs
blocks above `boot_mib` (`boot_mib <= target_mib <= max_memory_mib`) and
`virtio_msb_cpu` scales online vCPUs down to `1`, the boot commitment is also
the session's lower bound (floor). Both resize devices are attached at creation.
`agent-vm setup`'s verification guest is not a tool/command launch and keeps its
fixed `1` vCPU / `512 MiB` configuration.

**Resource commitment**: the online vCPU count and usable guest memory target
(`cpus`, `target_mib`) currently enforced for a running **session** between its
**boot commitment** and its **resource ceiling**.
[ADR-0070](docs/adr/0070-dynamic-resource-commitment.md) decides how the launcher
adjusts it.

_Avoid_: treating the commitment as the ceiling, or as host memory actually
resident.

**Reaction chain**: the loop from a guest's page fault to free plugged memory it
can use — the 200 ms poll that observes the demand, the balloon sample that poll
reads, the live apply, and the guest's own `virtio-mem` plug. Linux does not pause
page faults waiting for `virtio-mem`, so the **memory commitment**'s reserve has
to cover demand arriving as a rate across that chain.

_Avoid_: treating the chain as a deadline — its length is nominal.

**Memory commitment**: the memory half of a **resource commitment**, which is
live. An in-process 200 ms monitor reads the guest's limit and available memory
and moves the target in 128 MiB steps, never below the boot commitment and never
above the ceiling, keeping `max(2 GiB, 25% of used)` free — a reserve of free
plugged memory covering one **reaction chain**, not a margin on use. Growth is
immediate; reclamation needs 50 consecutive lower-demand ticks *and* a limit that
has converged to the target; a tick without usable availability holds the
commitment. Both the 200 ms period and the resulting 10 s dwell are nominal: the
interval requests samples and guarantees no rate. Both axes are live: see the
canonical [ADR-0070](docs/adr/0070-dynamic-resource-commitment.md) for the exact
policy.

_Avoid_: "reservation" (which in `microsandbox` means the host virtual-address
aperture `max_memory_mib`), and treating the reserve as a margin on use — and
reading Linux's commit accounting (`Committed_AS`, `vm.overcommit_memory`) as
this commitment: it counts address space, which the guest overcommits
([ADR-0080](docs/adr/0080-guest-allows-virtual-memory-overcommit.md)).

**CPU commitment**: the vCPU half of a **resource commitment**, which is live. The
same 200 ms monitor grows it by one vCPU on the 10th consecutive **distinct**
observation at `C x 95%` and shrinks it by one on the 5th at `(C-1) x 85%`, within
`1..=max_cpus`. A duplicate row is neutral; a gap, an absent or published-zero rate,
an unusable rate and an unusable lifecycle reset the run — a zero or unusable rate
resets it on any row, whatever the lifecycle cache's age. The counts are dwell in
observations, not deadlines. Exactly-zero guests are not reclaimed by demand
policy, and lifecycle eligibility is checked lazily rather than as a pause fence;
[ADR-0070](docs/adr/0070-dynamic-resource-commitment.md) D4.1 is the canonical
statement.

_Avoid_: "reservation" (which in `microsandbox` means the host virtual-address
aperture `max_memory_mib`).
