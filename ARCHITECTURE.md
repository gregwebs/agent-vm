# Architecture

How `agent-vm` is structured and why. This document describes the current system by subsystem. For end-user behavior see [USAGE.md](USAGE.md); for vocabulary see [CONTEXT.md](CONTEXT.md); for individual trade-offs see [`docs/adr/`](docs/adr/).

## Module layout

```text
crates/agent-vm/src/
├── main.rs                  # CLI entry; resolves msb and pins MSB_PATH/MSB_HOME before Tokio starts
├── cli/resolve.rs           # Probe parse, single config load, lazy pin gate, phase-partitioned Dispatch
├── runtime.rs               # Production Tokio runtime constructor
├── run.rs                   # Launch orchestration: prepare LaunchPlan, create sandbox, hand to SessionRunner
├── launch_target.rs         # Lowers Tool or Direct target once into CatalogGrant + GuestInvocation
├── session_runner.rs        # Post-boot session supervisor (ToolAttach, ToolStream, DirectStream, DirectPty)
│   ├── exec.rs              #   SDK Created/Execution adapter
│   └── stream.rs            #   Streamed exec loop, stdin pump, signal grace, single teardown
├── teardown.rs              # Single stop/kill/reap/remove order (ordinary or forced)
├── direct_input.rs          # Detached std stdin reader + bounded pump for streamed direct commands
├── host_stdio.rs            # Process-wide refcounted O_NONBLOCK coordination for host stdout/stderr
├── host_signals.rs          # SIGINT/SIGTERM self-pipe handlers and fixed 5s grace supervision
├── session.rs               # Project hash, state directories, sandbox name, guest HOME
├── project.rs               # Single canonical cwd capture per invocation
├── config.rs                # Multi-tier config load, source pinning, verb merge, LaunchCatalog
├── config_authority.rs      # Verified read gate for authority-bearing files
├── config_pins.rs           # Content pin manifest, hashes, diffs, foreground prompt
├── pins_cmd.rs              # Shared review and revision-fenced pin commit path
├── project_config_writer.rs # Descriptor-walked project config store, splice, config.lock, rm
├── authority_manifest.rs    # Bounded JSON read kernel for allowances.json, pins.json, github-repos.json
├── boot_image.rs            # Single boot-image precedence seam
├── image_pin.rs             # Project-scoped OCI approval store, active image set, defaults
├── image_acquire.rs         # Boot-free native OCI acquisition, canonical references, publication barrier
├── image_build.rs           # Explicit Dockerfile export (`image build`)
├── image_import.rs          # Docker daemon / archive import (`image import`)
├── image_publish.rs         # Exclusive-barrier native cache publication and requested-ref rollback
├── image_staging.rs         # Project config `dockerfile` admission and staged copy
├── launch_mounts.rs         # Mount pipeline: select -> git metadata -> prepare -> verify -> finalize
├── mount.rs                 # Mount grammar, claim/merge rules, fork staging and publication
├── config_mounts.rs         # Config `mounts` and `[mount_sets]` graph validation and closure compilation
├── protected_config_dir.rs  # Blocks writable live exposure of ~/.config/agent-vm and project stores
├── protected_host_files.rs  # Blocks live exposure of host credential files
├── credential_provider.rs   # Built-in provider metadata, placeholders, ProviderSet
├── launch_credentials.rs    # Per-launch credential transaction (provisioning + proxy injection overlay)
├── host_credential.rs       # Host Anthropic credential lookup (file + macOS keychain; freshest wins)
├── intercept_hook.rs        # Hidden `_intercept-hook` subcommand for OAuth refresh and GitHub policy
├── github_repos.rs          # Pure-Rust O_NOFOLLOW git remote parser + host-managed repo decision store and approve/decline selector
├── egress_grammar.rs        # Shared IP/CIDR/hostname/port allowance grammar
├── egress_policy.rs         # Default-deny launch egress authority
├── egress_hostname.rs       # Exact TLS hostname allowance rules
├── egress_reference.rs      # `set:[ALIAS:]NAME` resolution and `[egress_sets]` closures
├── network.rs               # Port publishing, proxy notices, launch Plan, LivePolicyPlan
├── allowances.rs            # Project allowance record (`allowances.json`) and LiveAllowances swapper
├── refusal.rs               # Refusal coalescing, IDs, project refusal log, network.log feed
├── ignores.rs               # Declared/session/project ignored destinations (`ignores.json`) and `access ignores`
├── manifest_store.rs        # Shared atomic refuse-on-damage JSON manifest store (`allowances.json`, `ignores.json`)
├── session_control.rs       # Per-session Unix control socket (client, access orchestration, mutations)
├── session_egress.rs        # Synchronous pre-boot socket publish + allowance adoption + narrowing
├── resources.rs             # Dynamic memory and vCPU commitment monitor
├── msb_install.rs           # Bundled `msb` discovery, version verification, private MSB_HOME
├── msb_preflight.rs         # Fail-fast guard against forward-migrated msb.db
├── doctor.rs                # Read-only diagnostics and `--reset-msb-db`
├── *_cmd.rs                 # CLI subcommand handlers (`image`, `config`, `access`, `tools`, `secret`, `msb`)

vendor/microsandbox/         # Git submodule: vendored runtime, SDK, and libkrunfw build
vendor/agent-vm-images/      # Contributor-only submodule pin for standard image sources
bin/agent-vm-ccusage         # Host-side token usage aggregator across host and sandbox Claude projects dirs
```

## Launch pipeline

```text
argv ─► cli::resolve (config-free built-ins bypass load & Tokio)
          │
          ▼
     config::load (verify tiers + check content pins + build LaunchCatalog once)
          │
          ▼
     main() (capture source:env secrets; verify msb; set MSB_PATH/MSB_HOME before Tokio)
          │
          ▼
     run::launch ─► lower target (Tool | Direct) ─► LaunchPlan::prepare
          │           (network, mounts, git metadata, github repos, credentials, image acquire)
          ▼
     SessionEgress::boot (control socket, adopt allowances, fix credential narrowing)
          │
          ▼
     Sandbox::create ─► SessionRunner::start ─► ToolAttach | ToolStream | DirectStream | DirectPty
          │
          ▼
     LaunchTeardown (stop/kill/reap/remove once; verify credential snapshot)
```

Key ordering invariants:

1. **Pre-runtime dispatch:** Config-free built-ins (`_intercept-hook`, `clipboard`, `secret`, `access`, `tools`, `image pins`, `config rm|edit|diff|approve|repos`, `doctor --reset-msb-db`) run without loading config or starting Tokio. `access` uses a synchronous Unix socket client and `_intercept-hook` uses blocking `ureq`.
2. **Single config load and single cwd capture:** `project.rs` captures canonical cwd once per invocation (enforced via clippy `disallowed-methods`). `config::load` reads, verifies, and builds `LaunchCatalog` once per command; `doctor` and `config show` render that carried state without reloading.
3. **Pre-Tokio environment mutations:** `main()` captures and removes `source: env` credential variables and sets `MSB_PATH`/`MSB_HOME` before constructing the Tokio runtime, because `setenv` is not thread-safe under POSIX.
4. **Target lowering:** `launch_target.rs` lowers `Tool` or `Direct` into `CatalogGrant` + `GuestInvocation` once at launch start so downstream code never re-queries the catalog. A `Direct` target receives no tool entry (only explicitly authored `default_tools`, if any).
5. **Ordered pre-boot cleanup:** `PendingResources` holds the shared image cache barrier, credential sessions, and live session so pre-boot aborts drop in fixed order (image barrier -> credentials -> control socket).
6. **Single post-boot supervisor:** `SessionRunner` matches `ExecutionMode` once exhaustively and hands resolved consequences (`StreamOperation`, `ExecStdio::Terminal`, or `AttachRequest`) to adapters. `LaunchTeardown` is the sole owner of sandbox stop/kill/reap/remove.

## Configuration and authority

Configuration is host-managed under `$HOME/.config/agent-vm/`:

- **User config:** `$HOME/.config/agent-vm/config.toml` (implicit `home` source with `trust = true, allow = true` when the project config omits `[[sources]]`).
- **Project config:** `$HOME/.config/agent-vm/projects/<sha256(cwd)>/config.toml`, edited through `project_config_writer` under `config.lock` with descriptor-anchored route verification.
- **Sources (`[[sources]]`):** Flat sourcing declared only in project config.
  - `trust = true`: must lie outside the active checkout/worktree, verified by `config_authority`, exempt from content pinning.
  - `trust = false`: bounded bytes are hashed and checked against `pins.json` before UTF-8 or TOML decoding; only approved bytes reach parsing.
  - `allow = true`: adopts top-level `image`, `mounts`, `[network]`, and `default_tools`. `allow = false` leaves top-level authority fields inert while exposing `[[tools]]` and set tables.
- **Verb resolution:** Every `[[tools]]` block is a launch verb. Project declarations win bare names; user/sourced declarations are always addressable as `<alias>:<name>`. Tool references (`tools = [...]`) resolve strictly within their declaring file. There is no compiled-in runtime tool catalog; `default-tools.toml` holds templates for `tools print` plus the isolated `shell` fallback.
- **Project `dockerfile` pin:** Stored in the same `pins.json` under purpose `dockerfile` (alias `:dockerfile`). Launches stage a private `0600` copy of the approved bytes and pass `-f` with a held context directory descriptor so post-approval edits cannot alter the build.

## Sandboxes, mounts, and sessions

- **Project identity:** State lives in `${AGENT_VM_STATE_DIR:-~/.local/state/agent-vm}/<first-12-hex-of-sha256(cwd)>/`. Sandboxes are named `agent-vm-<hash>-<pid>` so multiple sessions can run concurrently in one project; stale dead-PID sandboxes are reaped at launch.
- **Core binds:** Two core bind mounts keep mount count constant regardless of configured agents: `cwd -> <host cwd>` and `<state-dir> -> /agent-vm-state`. Agent dotfiles (`~/.claude`, `~/.pi`, `~/.local/share/opencode`) symlink into `/agent-vm-state/...`. Codex uses `CODEX_HOME=/agent-vm-state/codex` so a symlink does not shadow its binary.
- **Guest user:** Defaults to host `uid:gid` (so passthroughfs grants owner permissions on project/state binds) with `$HOME` mirrored to the host home path (backed by `<state>/home`). `--root` switches to UID 0 (`HOME=/root`).
- **Extra and forked mounts:** `mount_selection` combines adopted config mounts, tool mounts, CLI `--mount`, and linked Git worktree metadata (`git_metadata::discover`). Set graphs (`[mount_sets]`) are cycle-checked and expanded under a bounded leaf-visit budget at load time. `:fork` copies a host directory once under `<hash>.mounts/{locks,staging,forks}` using per-fork locks and atomic staging rename; sockets/FIFOs/devices are omitted.
- **Host path guards:**
  - `protected_config_dir.rs` blocks writable live binds exposing `~/.config/agent-vm`, `projects/`, `MSB_HOME`, or `<hash>.sessions`, and rejects authority files with `nlink != 1`.
  - `protected_host_files.rs` blocks live binds exposing any protected host credential file (canonical list and severity: [Protected host paths](docs/operations/mounts.md#protected-host-paths); ADR-0020, ADR-0091) by canonical `(dev, ino)` and containment; `:fork` omits them from copies.
- **Direct commands and signals:** Streamed direct commands use a detached `std::thread` stdin reader (`direct_input.rs`) with a 1-chunk channel so `Runtime::drop` never hangs on an open FIFO. Guest bootstrap isolates setup (IPv6 cleanup and image seed hooks) in `{ ... } </dev/null` so the command owns stdin exclusively. Direct PTY sessions manage raw mode over a duplicated tty descriptor with bounded output draining. `host_signals.rs` installs self-pipe `SIGINT`/`SIGTERM` handlers with a 5-second grace window; guest exit signal identity (`WTERMSIG`) flows from `agentd` through the SDK and outranks host signals.
- **Dynamic resources:** Sessions boot at `min(ceiling, max(2 GiB, ceiling / 4))` memory / 1 vCPU and scale within `--memory` / `--cpus` ceilings via a 200 ms monitor (`resources.rs`) keeping `max(2 GiB, 25% used)` memory free and scaling vCPUs on sustained load. Guest `vm.overcommit_memory=1` allows large virtual mappings without physical backing, and `vm.lowmem_reserve_ratio` keeps a reserve for the boot zone.
- **Liveness:** Heartbeat checks answer only idle vs active (active exec sessions are never idle; stale heartbeats never kill a session). Boot timeout (180 s) belongs to the agent relay. Streaming exec races events against `Sandbox::wait()` to catch VMM death.

## Boot images and approval

`agent-vm` consumes finished OCI images (never building unless `--dockerfile`, project `dockerfile`, or `image build` is invoked). The standard image lives in the independent [agent-vm-images](https://github.com/gregwebs/agent-vm-images) repository.

```text
Selection precedence: --dockerfile > --image > AGENT_VM_IMAGE_TAG > project config > first allow=true source > project default > host retained default > initial recommendation
```

- **Project-scoped pins (`image-pins.json`):** Keyed by `(project, canonical_ref, linux_platform) -> child_digest`. Launches always pass `repo@approved_digest` to the SDK. `image pull`, `image build`, and `image import` approve their resolved child digest; `image set-default` saves the reference in project config without changing pins.
- **Active image set:** Each project/platform tracks single-holder `boot` and `output` roles plus a global write sequence; pins are retired once both roles are known absent.
- **Cache barrier and lock hierarchy:** `<cache>/.agent-vm-publication.lock` is held shared during acquisition/launch and exclusive during `image build`/`import` publication (released before shared read-back). Lock order is strictly `publication barrier -> sorted reference guards -> native pull/content locks`. HOME transactions (`image-pins.lock -> default-image.lock`) run only after acquisition completes and never nest inside cache locks.
- **Launch-build probe:** `--dockerfile` and project `dockerfile` probe the build digest via `docker buildx build --output type=image,...,store=false --metadata-file` first and skip archive export if that digest is already cached.

## Credentials

Real secrets never enter the VM, its environment, or durable sandbox config.

- **Built-in providers:** Host credentials are captured into host-only `<state-root>/<hash>.secrets/` (mode `0700`), outside guest mounts. Guest config receives short placeholders; the microsandbox TLS proxy reads token files per connection (`SecretSource::File`) and substitutes on exact allowed hosts, only in each secret's credential header fields ([ADR-0026](docs/adr/0026-accept-basic-auth-in-header-substitution-scope.md)).
- **OAuth refresh hook:** `_intercept-hook` intercepts `POST` refresh routes for Claude, Codex, and Antigravity. It validates HTTP/1.1 framing, SNI, host, path, and placeholder before taking a per-provider host lock, runs the host CLI in a cleared environment only when the token is near expiry, installs the rotated token under the lock, and returns synthesized placeholder JSON.
- **YAML credentials (`credentials.yaml`) and `agent-vm secret`:** User-authorized entries map `service` to `keychain` (`dev.agent-vm.credentials`, indexed by names-only `secret-inventory.json`), `env` (captured and removed before Tokio starts), or `secretspec` (`secretspec serve --read-only`). Values resolve host-side at fork over a private launch descriptor; no plaintext is written to `.secrets/`. A YAML entry with a built-in provider name completely replaces that provider's credential handling without fallback.
- **GitHub allow-list:** Candidate repositories are parsed in pure Rust (`O_NOFOLLOW`) from `.git/config` and `.gitmodules` and checked against host-managed `github-repos.json` ([ADR-0086](docs/adr/0086-host-managed-github-repo-allowlist.md), [ADR-0090](docs/adr/0090-selective-github-repo-approval.md)). Approved repositories get scope; declined repositories are recorded without scope; undecided candidates open the approve/decline selector on a foreground terminal or fail closed before VM creation. REST calls that are off-list, or outside the day-to-day routes of an approved repository ([ADR-0095](docs/adr/0095-repository-approval-excludes-administration.md)), receive `403`, off-list smart-HTTP strips `Authorization` (allowing public clones), and GraphQL mutations are denied.
- **Guest-managed Pi inspection:** `pi_credential_inspection` structurally classifies `<state>/pi/agent/{auth,models}.json` via descriptor-anchored no-follow reads for launch notices and `doctor` without exposing values.

## Egress, refusals, and live approvals

- **Shared allowance stack:** `egress_policy` -> `egress_hostname` -> `dns_name`, with both sharing `egress_grammar`.
- **Default-deny:** Launch egress starts empty and composes CLI flags, verified `[network]`, declared tool `network_requests`, `set:` closures, and adopted project allowances (`allowances.json`).
- **Refusal feed:** The launcher tails microsandbox's `network.log` into `<state-root>/<hash>.sessions/refusals.json` (self-healing display store), coalesces by `(session, kind, destination[, credential])` with a stable 8-hex ID, applies declared, session, and project (`ignores.json`) ignores with ingest-ordered cutoffs and a first-write visibility fence across hints, prompts, and notifications, and exposes live queries/mutations over `<hash>.sessions/<sid>.sock`.
- **Live policy swaps:** `LiveAllowances` computes `session U project` through `EgressAuthority`, verifies intercepted ports do not widen, and calls `Sandbox::update_network_policy_with_passthrough` (monotonic revision) so placeholder passthrough hosts track the projected egress allowlist. Interactive direct launches prompt in-terminal via the same live path; macOS bundles post notifications via `lib/AgentVMNotifier.app`.

## Runtime vendoring and state

- **Submodule pin:** `vendor/microsandbox` is a git submodule pinned to `gregwebs/microsandbox` (upstream v0.8.7 + fork credential/interception/network features) building against crates.io `msb_krun*` 0.1.48. Startup forces upstream's owner-private file host secret store (`MSB_SECRET_STORE=file`) so launches never prompt for macOS Keychain access.
- **Private `MSB_HOME`:** Every invocation verifies the bundled `msb` version and points `MSB_PATH`/`MSB_HOME` at agent-vm's private directory (`~/.local/state/agent-vm/msb-home` on Linux; `~/.agent-vm-msb` on macOS to stay under the 104-byte `sun_path` limit).
- **Forward-migration preflight:** `msb_preflight` detects forward-migrated `msb.db` files before boot or `agent-vm msb` passthrough and directs operators to `agent-vm doctor --reset-msb-db`, which moves `db/` aside reversibly.
- **Single-binary form:** Optional `--single-binary` builds embed `msb` and `libkrunfw` and unpack them into `<cache_root>/runtime/<id>/` on first use.

## Boundary contracts

Pure security-boundary predicates (path containment, mount validation, allowance parsing, pin/source decisions) carry machine-checked Verus `verus!` contracts ([ADR-0018](docs/adr/0018-machine-checked-boundary-contracts.md)). Plain Cargo builds erase `verus!` blocks with zero Verus toolchain requirement; CI verifies them in `.github/workflows/verus.yml`.

## Decision record index

| Decision | ADR |
|---|---|
| Non-root guest via native user | [ADR-0001](docs/adr/0001-non-root-guest-via-native-user.md) |
| Mirror host `$HOME` and username into guest | [ADR-0002](docs/adr/0002-mirror-host-home-and-username.md) |
| Single shared `MSB_HOME` with detect-and-recover | [ADR-0004](docs/adr/0004-single-shared-msb-home.md) |
| File-backed credential injection and OAuth hook | [ADR-0010](docs/adr/0010-wire-file-backed-credential-injection.md) |
| Pi mixed credential ownership and inspection | [ADR-0011](docs/adr/0011-pi-mixed-credential-ownership.md) |
| Stable wrapper seam around image-installed Pi | [ADR-0012](docs/adr/0012-stable-pi-image-customization-seam.md) |
| Forked mounts and atomic staging store | [ADR-0013](docs/adr/0013-add-forked-mounts.md) |
| Directory-only forks and read-only file binds | [ADR-0014](docs/adr/0014-narrow-fork-mounts-to-directories.md) |
| Config-driven CLI tool verbs | [ADR-0015](docs/adr/0015-config-driven-tools.md) |
| Tool-declared guest environment and precedence | [ADR-0016](docs/adr/0016-tool-declared-guest-env.md) |
| Tool-declared credential and state provisioning | [ADR-0017](docs/adr/0017-tool-declared-provisioning.md) |
| Machine-checked Verus boundary contracts | [ADR-0018](docs/adr/0018-machine-checked-boundary-contracts.md) |
| Protect host credential files from mounts | [ADR-0020](docs/adr/0020-protect-host-pi-credential-files.md), [ADR-0091](docs/adr/0091-protect-all-host-credential-mounts.md) |
| Project-scoped Pi home and wrapper parity | [ADR-0021](docs/adr/0021-project-scoped-pi-home-and-wrapper-parity.md) |
| Image-owned Pi extension packages | [ADR-0023](docs/adr/0023-image-owned-pi-extension-packages.md) |
| Host-side secret inventory for `agent-vm secret` | [ADR-0024](docs/adr/0024-host-secret-inventory.md) |
| User-authorized YAML credential shielding | [ADR-0025](docs/adr/0025-yaml-credential-shielding.md) |
| Accept Basic auth in header substitution scope | [ADR-0026](docs/adr/0026-accept-basic-auth-in-header-substitution-scope.md) |
| Vendored microsandbox v0.8.7 fork baseline | [Fork inventory](docs/operations/microsandbox-fork.md) (supersedes [ADR-0027](docs/adr/0027-adopt-v0.7.4-fork-baseline.md)) |
| Consume finished user-owned boot images | [ADR-0035](docs/adr/0035-consume-user-owned-boot-images.md) |
| Default-deny launch egress | [ADR-0036](docs/adr/0036-default-deny-launch-egress.md) |
| Exact TLS hostname egress allowances | [ADR-0037](docs/adr/0037-hostname-egress-allowances.md) |
| Authority config-directory exposure guard | [ADR-0038](docs/adr/0038-config-dir-exposure-guard.md) |
| Persisted user network authority | [ADR-0040](docs/adr/0040-persisted-user-network-authority.md) |
| Single-binary embedded runtime | [ADR-0041](docs/adr/0041-single-binary-embedded-runtime.md) |
| Launch options before the tool verb | [ADR-0042](docs/adr/0042-launch-options-before-the-tool-verb.md) |
| `image` command group and Docker/archive import | [ADR-0043](docs/adr/0043-image-command-group-and-daemon-import.md) |
| Pi reaches host Codex via image-owned provider | [ADR-0044](docs/adr/0044-pi-reaches-host-codex-through-an-image-owned-provider.md) |
| Verified user config mounts | [ADR-0046](docs/adr/0046-verified-user-config-mounts.md) |
| Named mount sets and file-local tool references | [ADR-0048](docs/adr/0048-named-mount-sets-and-tier-local-tool-references.md) |
| One shell dialect rule for printed commands | [ADR-0049](docs/adr/0049-one-dialect-rule-for-printed-commands.md) |
| Absolute state-root rule | [ADR-0050](docs/adr/0050-one-rule-for-a-relative-state-root.md) |
| Reset undo refuses a recreated db | [ADR-0051](docs/adr/0051-the-reset-undo-refuses-a-recreated-db.md) |
| Direct-command stdin ownership and detached reader | [ADR-0052](docs/adr/0052-direct-command-input-ownership.md) |
| Guest exit-signal identity across agentd and SDK | [ADR-0053](docs/adr/0053-guest-exit-signal-identity.md) |
| Omit special nodes during fork seeding | [ADR-0054](docs/adr/0054-omit-nodes-a-fork-seed-cannot-carry.md) |
| SecretSpec read-only credential source | [ADR-0055](docs/adr/0055-secretspec-serve-credential-source.md) |
| macOS keychain as second Anthropic host location | [ADR-0056](docs/adr/0056-macos-keychain-as-a-host-credential-location.md) |
| Generic runtime extension points for live approvals | [ADR-0057](docs/adr/0057-live-approvals-use-two-generic-runtime-extension-points.md) |
| Antigravity credential provider | [ADR-0058](docs/adr/0058-antigravity-credential-provider.md) |
| Tool network requests and egress sets as authority | [ADR-0059](docs/adr/0059-user-tool-requests-as-egress-authority.md) |
| Image network requests reported once then on change | [ADR-0060](docs/adr/0060-image-network-requests-reported-once-then-as-changes.md) |
| Explicit `--dockerfile` launch builds | [ADR-0061](docs/adr/0061-explicit-launch-builds.md) |
| Automatic linked Git worktree metadata mounts | [ADR-0062](docs/adr/0062-automatic-git-metadata-mounts.md) |
| Project-scoped OCI image approval | [ADR-0063](docs/adr/0063-project-scoped-oci-image-approval.md) |
| Read-only refusal feed and session control socket | [ADR-0064](docs/adr/0064-read-only-refusal-feed.md) |
| Project allowance record | [ADR-0065](docs/adr/0065-project-allowance-record.md) |
| Live egress allowances and refuse-on-damage writer | [ADR-0066](docs/adr/0066-live-egress-allowances-and-writer.md) |
| Project default boot image | [ADR-0067](docs/adr/0067-project-default-boot-image.md) |
| Active image set and role-based pin retirement | [ADR-0068](docs/adr/0068-active-image-set.md) |
| In-terminal access prompt for direct launches | [ADR-0069](docs/adr/0069-in-terminal-access-prompt.md) |
| Dynamic memory and CPU resource commitment | [ADR-0070](docs/adr/0070-dynamic-resource-commitment.md) |
| Launch builds skip unchanged archive exports | [ADR-0071](docs/adr/0071-launch-builds-skip-an-unchanged-export.md) |
| No host Python in repository tooling | [ADR-0072](docs/adr/0072-no-host-python.md) |
| Host-managed project configuration | [ADR-0073](docs/adr/0073-host-managed-project-config.md) |
| `[[sources]]` tables with independent `trust` and `allow` | [ADR-0076](docs/adr/0076-sources-tables-trust-and-allow.md) |
| Content-pinned configuration sources | [ADR-0077](docs/adr/0077-pinned-config-sources.md) |
| Descriptor-verified project config writer | [ADR-0078](docs/adr/0078-project-config-writer.md) |
| Tool declaration is the launch authority | [ADR-0079](docs/adr/0079-declaration-is-the-launch-authority.md) |
| Guest virtual-memory overcommit | [ADR-0080](docs/adr/0080-guest-allows-virtual-memory-overcommit.md) |
| Sets are inert declarations in every tier | [ADR-0081](docs/adr/0081-sets-are-inert-declarations-in-every-tier.md) |
| macOS notification helper for refused egress | [ADR-0082](docs/adr/0082-macos-notification-helper.md) |
| No compiled-in runtime tools (templates only) | [ADR-0083](docs/adr/0083-no-compiled-in-runtime-tools.md) |
| `config diff` and `config approve` consent binding | [ADR-0085](docs/adr/0085-config-diff-and-approve-consent.md) |
| Host-managed GitHub repository allow-list | [ADR-0086](docs/adr/0086-host-managed-github-repo-allowlist.md) |
| Content-pinned project config `dockerfile` | [ADR-0087](docs/adr/0087-project-config-dockerfile-pin.md) |
| Ignored egress destinations | [ADR-0088](docs/adr/0088-ignored-destinations.md) |
| `agy` shares the Antigravity credential | [ADR-0089](docs/adr/0089-agy-shares-the-antigravity-credential.md) |
| Selective GitHub repository approval with declined repositories | [ADR-0090](docs/adr/0090-selective-github-repo-approval.md) |
| Remove the project runtime hook | [ADR-0092](docs/adr/0092-remove-project-runtime-hook.md) |
| Raise boot memory floor and reserve boot zone | [ADR-0094](docs/adr/0094-raise-boot-memory-floor-and-reserve-boot-zone.md) |
| Repository approval excludes administration | [ADR-0095](docs/adr/0095-repository-approval-excludes-administration.md) |

## Deliberate non-goals

- **No proactive token-expiry timer:** Guest 401 refresh attempts drive the OAuth hook, which rotates the host credential and updates the host-only token file for subsequent proxy connections.
- **No replacing `~/.microsandbox/bin/msb`:** `MSB_PATH` stays scoped per invocation so other microsandbox users on the host are unaffected.
- **No cross-project refresh lock:** Refresh locking is per provider, per project.
- **No heartbeat staleness kill budget:** Quiet busy sessions must not be killed; boot timeouts belong to the relay.
- **No in-VM proxy:** Interception happens host-side in microsandbox.
- **No raw secret env-var forwarding:** Use `credentials.yaml` with `source: env` so secrets stay off `/proc/$$/environ` in the guest.
