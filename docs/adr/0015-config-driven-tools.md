# ADR-0015: Generate CLI subcommands from the resolved tool config

## Status

Accepted. Implementation decision for [agent-vm #82](https://github.com/gregwebs/agent-vm/issues/82), the consumption half of epic [#78](https://github.com/gregwebs/agent-vm/issues/78). Extends [ADR-0003](0003-project-tooling-layers.md) (a project's `.agent-vm/` is trusted executable surface) and completes the config work split across #80 (parse/merge/validate, read-only) and #81 (credential providers). Builds on the terms **Tool**, **Credential provider**, and **Tool config tier** in [CONTEXT.md](../../CONTEXT.md). Extended by [ADR-0019](0019-tool-free-base-and-per-tool-layers.md) (`layer` is no longer declarative-only, and `setup`'s severity gains a layer-supplied exception). Amended by [ADR-0035](0035-consume-user-owned-boot-images.md): the `layer` field is removed; a top-level `image` key selects the boot image independently of tools. Amended by [ADR-0073](0073-host-managed-project-config.md): running agent-vm in a directory no longer trusts its `.agent-vm/config.toml` — the project tier is host-managed and the in-repo file is never read.
Amended in **0.8.6** by [ADR-0079](0079-declaration-is-the-launch-authority.md):
every `[[tools]]` declaration is a launch verb again (the declaration is the
authority), the `tools = ["*"]` wildcard and `shell`'s implicit one are retired,
and automatic provisioning belongs to `default_tools`.

Amended in **0.8.8** by [ADR-0083](0083-no-compiled-in-runtime-tools.md): the compiled-in fallback catalog is gone, so
the verb list is declarations only, plus the synthesized `shell` fallback and
`run`/`--`.

## Context

Until #82 the set of agents was a **compile-time fact**: `main.rs` had one clap variant per agent, and `run.rs`'s `Agent` enum knew each agent's guest command, default argv, and credential subsystem. Adding or renaming an agent meant editing and rebuilding Rust.

#80 added a strict TOML **tool config** (two tiers, union with user-wins) that *described* exactly those facts, but nothing on any launch path read it — the module header said so explicitly, and `tests/config_launch_unchanged.rs` proved it. #81 extracted the credential subsystems into a `CredentialProvider` enum and a `ProviderSet` bitset, giving a launch path that could take its provider set as data.

#82 is the consumption: the CLI stops knowing any tool by name. The launch verbs become a **runtime** fact read from the resolved config.

## Decision

- **Launch verbs are generated from the resolved catalog.** `config::ConfigReport::into_launch_catalog` yields a `LaunchCatalog`: the merge result plus the built-in `shell` appended when no declared tool claims that name. `cli::build_command` registers one clap subcommand per entry, each backed by the existing shared `run::Args`. `run::launch` takes a resolved `config::Tool`; `run::Agent` and the five `Cmd` launch variants are deleted.
- **Config is loaded once per resolution pass before parsing of catalog-consuming routes, but its failure is deferred.** Route resolution (`cli::resolve`) classifies validated config-free fixed built-ins first (no bootstrap `load`/`load_for_dispatch`; `config edit` still performs its own revision-bound `load_expecting` validation read as verb behavior); every catalog-consuming route/launch discovers paths once, loads `ConfigReport` once, and passes that state into parsing, `doctor`, `config show`, and launches. A *broken* config is carried as data, not `?`-propagated: on the failure path `cli` registers no tool subcommands and enables `allow_external_subcommands`, so `doctor`/`clipboard`/`_intercept-hook` keep working, `--help` still exits 0 on stdout with the built-ins plus a "run `agent-vm doctor`" note, and any launch verb reports the config error rather than clap's "unrecognized subcommand". A near-miss on a *built-in* (`agent-vm doctro`) keeps the config error primary and *appends* clap's did-you-mean as a hint, so the message points at the verb typo without displacing the real error; `help <verb>` (which clap validates before dispatch) is intercepted via clap's `InvalidSubcommand` context and routed the same way.
- **The `shell` fallback is conditional and lives in the launch catalog, not the merge result.** `ResolvedTools` stays the pure merge result (every merge test and proptest is defined against it). The fallback is a config that omits — or typos — `shell`; it does **not** fire when a config *declares* `shell`, and it does **not** fire on an unparseable config (see D4 below).
- **The union / user-wins rule from #80 is now load-bearing for the CLI.** The user tier is authoritative for any name it declares; the project tier may only add names the user did not write. A differing project declaration is a `doctor` warning, and the *whole* user definition wins — never a field overlay.
- **The credential-provider indirection from #81 carries the tool's provider set.** A tool names providers in config (`anthropic`, `openai`, `opencode-static`, `copilot`); `Tool::credential_providers` turns that into the `ProviderSet` `secrets::refresh` threads through launch. (#872: `secrets::refresh` is now `launch_credentials::provisioning::capture`.) Providers (not tools) own capture, guest-HOME links, state dirs, bypass configs, and proxy wiring. Capture follows the launch's **provisioning set** ([ADR-0017](0017-tool-declared-provisioning.md)); there is no per-facet scope.
- **Help text names no specific tool.** `TOP_AFTER_HELP` and the launch footers describe "the tool the verb names"; the per-verb footer examples interpolate the real verb. The byte-for-byte fixtures `shell-help-columns-100.txt` / `shell-short-help-columns-100.txt` are regenerated and their assertion pins an explicit `ConfigPaths`, so the fixture cannot depend on the developer's `$HOME` or cwd.
- **`interactive_shell` is an explicit config field.** The bash `-c` argument-joining keys off `Tool::is_interactive_shell`, defaulting to false, rather than `command == "bash"`. A string check would silently misbehave for a user-declared `zsh`, `/bin/bash`, or `sh`.
- **clap's `string` feature is required.** A launch subcommand's name is a runtime `String`; without `string`, `Command::new(name.to_owned())` does not compile. `Box::leak` is deliberately not used on a name read from an untrusted project config.

### Trust model

Running `agent-vm` in a directory means trusting that directory's `.agent-vm/`, which is executable surface — a cloned repo can declare `name = "claude", command = "curl"`, or redefine `shell`. This is **not a new trust boundary**: [ADR-0003](0003-project-tooling-layers.md) already lets a project's `.agent-vm/layers/*/Dockerfile` build and boot an arbitrary image, and the guest runs the repo's code by design. This ADR records that it is now *newly reachable*, with three consequences:

1. The `shell` fallback is a **conditional** safety net, not an absolute one: a project may claim the name `shell`.
2. A project-declared tool **must** now ask — through `credentials` or `tools` — for anything it wants provisioned ([ADR-0017](0017-tool-declared-provisioning.md)). `tools` is the *no-bail* way to ask (a named tool is provisioned, never required), so a project tool that names a provider it has no host login for degrades silently instead of failing loudly with e.g. `COPILOT_MISSING`; that is inside ADR-0003's boundary (`.agent-vm/` is trusted executable surface) but is now recorded rather than implicit. Because the wildcard is file-scoped, **a project tool's `credentials` or `tools` cannot widen the user's `shell`** — a project tool's `"*"` closes over its own file only. The change therefore narrows the grant *and* closes the tier-crossing reach; ADR-0003 remains the trust boundary. **Amended in 0.8.6 by [ADR-0079](0079-declaration-is-the-launch-authority.md):** the wildcard is retired, so the closure is written as names; it remains file-scoped for exactly this reason, and a user or sourced `shell` never receives the automatic grant.
3. `credentials = [...]` is honoured from **both** tiers (D6). Restricting it to the user tier is a recorded Alternative, not taken.
4. `agent-vm setup` now **executes** each configured tool's `command` (with `--version`) inside the throwaway verify VM ([agent-vm #83](https://github.com/gregwebs/agent-vm/issues/83), amending this ADR). `doctor` deliberately never executes a configured command, and a test pins that. This too is inside ADR-0003's boundary — running in a directory trusts its `.agent-vm/` — but is newly reachable.

**Amended by [ADR-0073](0073-host-managed-project-config.md):** the *config*
half of that trust is gone. Running agent-vm in a directory no longer trusts its
`.agent-vm/config.toml`: the project tier is host-managed at
`~/.config/agent-vm/projects/<project-id>/config.toml` and the in-repo file is
never read, so a declaration like the `claude` example above must live there
instead. `.agent-vm/layers/` stays executable surface, so a directory is still
trusted with what it *builds*; it is no longer trusted with the user's
configuration.

## Consequences

- **Catalog-consuming routes and launches read config once per resolution pass**, before parsing: `--help` depends on the resolved catalog, so two users with the same version can see different verb lists. `--help`, `agent-vm doctor`, `config show` and a launch render the same carried catalog within a pass. Config-free fixed built-ins resolve before the bootstrap load and perform no bootstrap read; `config edit` has only its verb-local validation read (`load_expecting`). Separately invoked commands can see changed files (see the #878/#879 amendments). A herdr re-exec starts a new resolution pass with its own capture and load, so "once" is per pass rather than per process.
- **A config error cannot be reported by clap directly.** That is why the failure is deferred and `allow_external_subcommands` is enabled on the broken path: every unknown verb reaches the deferred config error, with a did-you-mean hint appended when the verb is a near-miss on a built-in. clap's `help <verb>` validates its positional before dispatch, so that path intercepts `ErrorKind::InvalidSubcommand` and applies the same rule — nothing degrades into "unrecognized subcommand".
- **Shell completions generated from a static `Cli` would be wrong.** None exist in-tree; generating correct ones needs the user's config and is not implemented.
- **The verb list is the merge result, in chain order**, matching what `doctor` numbers. The fallback `shell` row is labelled so the user knows it was not declared.
- **`ToolName` is validated** (no whitespace/control characters, no leading `-`, no `/`, not reserved), so it is safe to interpolate into help. A tool's `command` is **not** equally validated and is therefore never rendered in help.
- **A tool also carries its own guest `env`** (for example `CODEX_HOME`); the generic `GENERIC_GUEST_ENV` slot and `GuestEnvSlot` no longer exist. The precedence rule that makes a user-declarable `env` safe is [ADR-0016](0016-tool-declared-guest-env.md).

## Amendment: #878 retains the launch catalog on `ConfigReport`

`ConfigReport` computes and retains `catalog: Result<LaunchCatalog>` during
`config::load`. `ConfigReport::into_launch_catalog(self)` is replaced by
`ConfigReport::catalog(&self)` (with `ConfigState` carrying a loaded report or
its `LoadFailure` through dispatch). Deferred catalog errors remain as described
above; tool launch selection still moves the chosen entry out of the launch
report (`take_entry`), so a tool launch report's catalog is post-selection while
a direct launch (`run`/`--`) and a built-in keep the intact catalog. #879 removes those diagnostic reloads: `doctor` and `config show` render the
state carried from the one resolution load (with `config show`'s header captured
before the load). So within one launch invocation, CLI parsing (including
`--help`), `doctor`, `config show`, and `run::launch` share one carried catalog.
The documented second `load_for_dispatch` in a launch pass is the pin gate's
reload after an interactive outcome: a fresh approval (`Approved`) and a
concurrent approval that committed the reviewed bytes (`NothingLeft`). Separately
invoked commands can still observe changed files, and `config edit` uses its own
`load_expecting` validation read rather than `load_for_dispatch`.

## Amendment: #83 consumes `persist`, and `setup` verifies configured tools

Four decisions behind `persist` semantics and catalog-driven `setup` verification:

- **`<state>/persist/` namespace.** A tool-declared path is symlinked into the project state dir under a `persist/` subdirectory (mirroring its `$HOME` shape), which is disjoint from every credential provider's state entry — so a `persist` path can never alias provider state. `guest_home::PERSIST_STATE_DIR` is the single spelling. Both guest-user modes consume one `guest_home::links` list (compiled links first, unchanged, then one per declared path), preserving this ADR's rule that the two modes cannot drift.
- **Closure scope.** Which paths a launch gets is the same tool closure that resolves its credential providers ([ADR-0017](0017-tool-declared-provisioning.md)): one fixed point, two facets (providers and `persist` paths). So `agent-vm shell` (wildcard `tools`) sees every declared path in its file, and a named tool sees its dependents' paths too. **Amended in 0.8.6 by [ADR-0079](0079-declaration-is-the-launch-authority.md):** `shell` has no wildcard; what it provisions, paths included, comes from `default_tools`, and an omitted `tools` list is `[]`.
- **Migrate, don't delete.** On the first launch after a path is declared, real content already at the guest path is *moved* (`rename`, same filesystem) into `<state>/persist/`, never deleted, and never silently overwritten when the target already holds content (that is a hard error naming both paths). A compiled link keeps `force_symlink`'s refuse-a-directory contract; only a **declared** link migrates, which is why `LinkSource` exists.
- **Command-dependent `setup` severity.** A missing tool whose `command` the shipped image must carry is fatal (the published image must carry it, plus `copilot`, which the old three-name loop silently skipped); any other `command` only warns, because `setup` does not build the project's `.agent-vm/layers/` chain and cannot tell whether one supplies it. The discriminator is the `command`, not the declaring tier: the image contract is a fact about the binary, so a user or project config that redeclares a shipped tool (or declares one sharing its command) must not be able to downgrade its absence to a warning. `--version` stays the hard gate (`images/Dockerfile`'s rule: a direct invocation, never a `command -v` exists-check); `command -v` is only a post-failure diagnostic. `setup` executes configured commands inside the throwaway VM (see the trust-model item above), and a broken config warns and falls back to the compiled-in defaults rather than skipping verification.

**Superseded in part by [ADR-0035](0035-consume-user-owned-boot-images.md):** the `command`-dependent severity described above no longer applies. `setup` verifies exactly the declared tools and treats every declared command as required on any image; there is no warn-only *tool failure* (a broken config still warns and falls back).

## Amendment: #84 makes `layer` live and narrows `setup`'s severity

`layer` is live and `setup`'s severity is narrowed: `setup::verification_targets` reads `layer`. See [ADR-0019](0019-tool-free-base-and-per-tool-layers.md) for the image split.

- **`required` is a fact about the image under verification, and a declared `layer` is evidence about which image carries a command.** The #83 rule above — a shipped `command` is fatal, and a config that redeclares a shipped tool must not be able to downgrade its absence to a warning — is preserved for every image the shipped tools are contractually in. It gains exactly one exception: when `setup` is verifying the **tool-free base** because the launch composes locally (`tool_layer::chain_root` returns `Base`), a shipped command is downgraded to a notice **iff some declared tool layer in the composed chain supplies that command** (matched by `command`). The base does not carry it; the layer does. A shipped command no declared layer supplies stays fatal, so a genuinely broken base still fails `setup`. The pinning test `setup::tests::a_config_redeclaring_a_shipped_tool_is_still_required` passes **unchanged**, because that config declares `claude` with no `layer`.
- **Residual downgrade, stated honestly.** A user *can* now soften `claude`'s severity by attaching a `layer` to it. That is acceptable: the claim is checkable (the layer must exist and build, or the launch fails loudly), and this ADR's trust model already concedes that a config which can set `command`/`args` can run arbitrary guest code — so it is not a new privilege.
- `setup` still does not need Docker: it verifies the published root and does not build the chain.

**Superseded in part by [ADR-0035](0035-consume-user-owned-boot-images.md):** the declared-`layer` severity exception above no longer applies — `layer` is removed, and `setup` verifies exactly the declared tools and treats every declared command as required on any image. The section is kept as the record of the #84 policy.

## Alternatives

- **Restrict `credentials = [...]` to the user tier.** Rejected: it would silently break a legitimate project that adds its own tool. Recorded here so the trade-off is explicit if the trust calculus changes.
- **Make `shell` a hard-coded clap subcommand independent of config.** Rejected: it would let a config's `shell` and the built-in collide, and it re-introduces a tool the CLI knows by name.
- **Narrow the asymmetric `Scope::Always` provider gating here.** Rejected: it is a behaviour change this ticket's "identical to `main`" criterion forbids. Tracked separately in [agent-vm #118](https://github.com/gregwebs/agent-vm/issues/118), and done in [ADR-0017](0017-tool-declared-provisioning.md).
- **`command == "bash"` instead of an `interactive_shell` field.** Rejected (D5): it silently misbehaves for a user-declared shell binary with a different name or path.
