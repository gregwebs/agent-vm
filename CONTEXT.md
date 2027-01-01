# CONTEXT.md — domain vocabulary

Canonical terms used across code, docs, and commit messages. Mechanism and rationale live in [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/adr/](docs/adr/); this file defines the terms only.

## Execution and sessions

### Launcher

The host-side `agent-vm` process for a single launch: resolves config, selects and acquires the boot image, sets up credentials and mounts, boots the microVM, and hands it to the **session runner**.

_Avoid_: using it for `agent-vm image`, `doctor`, `setup`, or microsandbox itself.

### Launch plan

The complete pre-boot specification for one launch: sandbox config, terminal/I/O mode, guest bootstrap, notices, and host resources ready to boot or release cleanly on abort.

### Session

One launch lifecycle (one launcher process and its microVM) from boot to teardown. There is no resume; relaunching starts a new session.

### Session runner

The post-boot half of the launcher: runs the exec or attach stream, relays I/O and signals, emits notices, captures guest exit status, and executes teardown once.

_Avoid_: calling it the launcher, or using it for pre-boot preparation.

### Execution mode

The single post-boot I/O contract chosen once before boot: `ToolAttach`, `ToolStream`, `DirectStream`, or `DirectPty`.

### Launch option

An `agent-vm` flag placed before the launch verb or `run`/`--` (`--mount`, `--image`, `--memory`, etc.). Built-in commands take their flags after the command name.

### Tool argument

Any argv token after a tool verb, forwarded verbatim to the tool without interpretation by `agent-vm`.

_Avoid_: "agent args", "trailing args".

### Direct command

A guest executable and literal argv launched without a catalog tool entry (`agent-vm run PROGRAM [ARG...]` or `agent-vm -- PROGRAM [ARG...]`). Receives no tool's defaults, env, credentials, or persist links (only explicitly authored `default_tools`).

### Direct terminal policy

Pre-boot I/O choice for a direct command: `Pty` (auto when both stdin and stdout are terminals, or `-t`) or `Stream` (separate stdout/stderr with **reserved input**, or `-T`).

_Avoid_: calling it a heuristic.

### Reserved input

Exclusive ownership of streamed host stdin by a direct command: guest setup sees `/dev/null` so the program receives the full input stream and EOF.

_Avoid_: "stdin passthrough".

### Guest user

The numeric `uid:gid` that in-guest processes run as. Defaults to the invoking host user's `uid:gid` so bind-mounted project and state directories have matching owner permissions.

_Avoid_: "dev user", "container user".

### Guest username

The cosmetic username shown by `whoami` and prompts inside the guest, distinct from the access-control identity (**guest user**).

### Root mode

Opt-in `--root` (or `AGENT_VM_ROOT=1`) mode running guest processes as UID 0 with `HOME=/root`. Needed for workloads like Docker-in-VM.

_Avoid_: "privileged mode" (the microVM isolation boundary is unchanged).

### Guest HOME

The in-guest `$HOME`: in non-root mode, the mirrored host `$HOME` path backed by `<state>/home`; in root mode, `/root`.

### Guest home link

A mapping from a guest `$HOME`-relative dotfile to persistent project state under `/agent-vm-state/`.

### Private MSB_HOME

The single host-wide microsandbox home directory managed by `agent-vm` (`~/.local/state/agent-vm/msb-home` on Linux; `~/.agent-vm-msb` on macOS), kept separate from any user-installed `~/.microsandbox`.

### Runtime pair

The matched `msb` VMM binary and `libkrunfw` firmware library. Shipped either as a **bundle** (`bin/` + `lib/`) or embedded in a **single binary** unpacked on first use to `<cache_root>/runtime/<id>/`.

_Avoid_: "install" for single-binary unpacking.

## Configuration and tools

### Project

The canonical host working directory captured once at command entry (not the Git repository root). Worktrees and subdirectories are distinct projects; symlinks to the same directory are one project. Identified by the SHA-256 hex digest of its canonical path bytes (prefix of 12 hex chars for state dirs; full 64 hex chars for config and authority stores).

_Avoid_: "workspace", "repo", "current directory".

### Tool

A declarative `[[tools]]` entry specifying how to invoke a program already present in the boot image (`command`, `args`, `credentials`, `tools`, `persist`, `env`, `mounts`, `network_requests`, `ignore_egress`, `herdr_agent`). Declaring a tool never installs software or builds an image.

### Launch catalog

The resolved set of launch verbs for one invocation: every declared tool from loaded config files plus the built-in `shell` fallback when no project `shell` claims the bare route.

_Avoid_: using "catalog" to mean a raw config file.

### Tool config tier

One of the config sources resolved per run: the host-managed **project** config (`~/.config/agent-vm/projects/<project-id>/config.toml`), the **user** config (`~/.config/agent-vm/config.toml`), or a **config source** listed in `[[sources]]`.

### Config source

A `[[sources]]` entry in the project config (`name`, `path`, `trust`, `allow`). `trust = true` verifies file ownership/permissions and skips content pinning; `trust = false` requires SHA-256 content-pin approval before parsing. `allow = true` adopts top-level `image`, `mounts`, `[network]`, and `default_tools`; `allow = false` leaves top-level authority fields inert while exposing tools and sets.

_Avoid_: "include", "import".

### Project config store

`$HOME/.config/agent-vm/projects/<project-id>/`, holding `config.toml`, `config.lock`, the **source pin store** (`pins.json`, `pins.lock`, snapshots), and `github-repos.json`.

### Source pin store

The content-approval store (`pins.json`, `pins.lock`, and snapshots) inside a project config store recording approved SHA-256 digests for `trust = false` config sources and project **Dockerfile pins**. Distinct from the OCI **image pin** store.

### Dockerfile pin

Content approval of the exact bytes of a project config's `dockerfile`, stored in the source pin store under alias `:dockerfile`. Does not cover build context or `FROM` images.

_Avoid_: "image approval" (which applies to OCI digests).

### Tool reference scope

The single config file that declares a tool. `tools = [...]` references resolve strictly within that file so a sourced repo cannot pull in user-defined tools.

### Provisioning set

The transitive closure of credentials, `persist` paths, `mounts`, `network_requests`, and `ignore_egress` accumulated across a launched tool and its file-local `tools` references (or `default_tools` for bare `shell`).

_Avoid_: "the selected tool's providers".

### Pane agent hint

The `herdr_agent` metadata a tool declares so a host terminal multiplexer (`herdr`) labels the pane. Host-only metadata, never passed to the guest.

## Boot images

### Boot image

The finished OCI image (or local rootfs) booted for a session, chosen independently of the launched tool.

### Boot image contract

The minimal guest capabilities any boot image must provide: host-architecture Linux, `/bin/sh` and Bash on `PATH`, the tool's executable, and standard `/etc/passwd` and `/etc/group`.

_Avoid_: "image API", "image-API version".

### Image selection

The precedence ladder choosing a session's boot image: `--dockerfile` > `--image` > `AGENT_VM_IMAGE_TAG` > project config (`dockerfile` or `image`) > first `allow = true` source `image` > **default boot image**.

### Launch build

A Docker build triggered at launch by `--dockerfile FILE` or an approved project config `dockerfile`. Publishes into the image cache under an internal name and boots directly without creating an OCI image pin.

_Avoid_: "derived image", "project image", "auto-build".

### Image cache

`agent-vm`'s microsandbox OCI cache. Distinct from the Docker daemon store and not an approval authority.

_Avoid_: "local images" without specifying which store.

### Initial recommendation

The immutable `@sha256:...` reference compiled into `agent-vm` as the starting choice when neither the project nor the host has a default yet.

### Retained default boot image

The host's starting digest recorded in `$HOME/.config/agent-vm/default-image.json` after first successful acquisition of the initial recommendation. Seeds new projects that have no default yet.

### Default boot image

The boot image a project uses when no higher-precedence flag, env var, or config overrides it. Established once per project in `image-pins.json` and moved only by `image pull`.

### Image pin

A project-scoped OCI approval in `$HOME/.config/agent-vm/image-pins.json` binding `(project, canonical_ref, linux_platform)` to an approved child manifest digest and global revision token. Launches boot `repo@child_digest` directly.

_Avoid_: "lock file", "tag pin", "cache entry".

### Active image set

A project's currently held OCI image pins on the host platform: its latest acquired `boot` reference and latest `image build`/`image import` `output` reference. Pins are retired only when both roles are known absent.

_Avoid_: "approval history", "running-session set".

### Image candidate

Validated OCI content resolved by a native operation prior to approval.

### Image approval

Committing or replacing an **image pin** via an explicit command (`image pull`, `image build`, or `image import`). Running the command is the consent; old and new digests print to stderr before commit.

### Image pull

Explicit boot-free re-resolution and approval (`agent-vm image pull`) of a project's in-use OCI references.

_Avoid_: "docker pull".

### Standard image

The maintained multi-agent image (`ghcr.io/gregwebs/agent-vm-standard`) published by the independent `agent-vm-images` repository.

## Mounts and host protection

### Forked mount

A writable, project-scoped persistent copy initialized once from a host directory (`:fork`). Independent of the host source after initialization; omits sockets, FIFOs, devices, and protected host files.

_Avoid_: "bind mount", "copy-on-write mount".

### Config mount

A mount declared in config (`mounts`, `[[tools]].mounts`, or a selected **mount set**). Suppressed per launch by `--no-config-mounts`.

_Avoid_: "default mount", "persisted mount".

### Mount set

A named list of mount declarations in `[mount_sets]`. Declaring a set mounts nothing until selected with `set:[ALIAS:]NAME`.

_Avoid_: "mount group", "mount profile", "enabled set".

### Shadow Git directory

A writable per-session copy of a checkout's `.git` directory for `--git-mount=shadow`. It uses read-only host `objects/` via `objects/info/alternates`, discards guest configuration changes at exit, and harvests changed refs into host `refs/agent-vm/*`.

_Avoid_: "Git fork", "forked `.git`".

### Git metadata mount

An automatic live Git mount (`--git-mount=shadow|ro|rw|off`) for ordinary checkouts and linked worktrees. `shadow` is the default and uses a **Shadow Git directory**. `ro` mounts `.git` read-only for an ordinary checkout and keeps [ADR-0062](docs/adr/0062-automatic-git-metadata-mounts.md) metadata mounts plus a read-only `<worktree>/.git` bind for a linked worktree. `rw` and `off` opt out with a launch warning. Governs only that mount, not repository-wide write permissions. A **Forked mount** (`:fork`) is different: it persists a project-scoped copy initialized once from a host directory and never syncs; a Shadow Git directory is per-session and harvests refs to the host repository.

_Avoid_: "read-only repository", "Git fork", "forked `.git`".

### Protected config directory

`$HOME/.config/agent-vm` (and its `projects/` subdirectories), plus `MSB_HOME` and `<state>/<hash>.sessions`. Refused from writable guest live binds so guests cannot alter launch authority.

### Protected host file

Any of the eight host credential files agent-vm shields: `~/.pi/agent/auth.json`, `~/.pi/agent/models.json`, `~/.pi/agent/antigravity-accounts.json`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.local/share/opencode/auth.json`, `~/.config/gh/hosts.yml`, and `~/.cache/claude-vm/copilot-token.json`. Such a file must never enter a live guest bind and is omitted from `:fork` copies. Severity is snapshot-wide: any protected credential directory existing makes exposing live binds refused; with none present, a broad mount only advises. Consequence: `~/.config:ro`, `~/.cache:ro`, `~/.local:ro`, and `~/.local/share:ro` are refused whenever any protected credential directory exists (for example `~/.claude`), even when that mount's own credential directory is absent (ADR-0091).

_Avoid_: "masked file", "excluded".

## Credentials

### Credential shielding

Keeping authorized secret values on the host and injecting them into approved outbound HTTPS headers while giving the guest only non-secret placeholders.

_Avoid_: "credential masking".

### Credential provider

One of the five built-in host credential subsystems: `anthropic`, `openai`, `opencode-static`, `copilot`, and `antigravity`.

### Host credential location

Where a vendor CLI stores its login on the host (for example `~/.claude/.credentials.json` or macOS Keychain `Claude Code-credentials`). Distinct from `credentials.yaml` sources and `agent-vm`'s secret store.

### Secret store

`agent-vm`'s own OS credential store namespace (`dev.agent-vm.credentials`), managed by `agent-vm secret set|ls|rm`.

_Avoid_: unqualified "keychain", "vault".

### Secret inventory

`$HOME/.config/agent-vm/secret-inventory.json`, a names-only index of entries stored via `agent-vm secret set`. Holds no secret values and confers no authorization.

_Avoid_: "credential list", "allowlist".

### Credential source

Where a `credentials.yaml` entry reads its secret value: `keychain` (default), `env`, or `secretspec`.

### Authorized credential

A user-authored entry in `$HOME/.config/agent-vm/credentials.yaml` pairing a credential source with exact HTTPS destinations and request headers.

### Credential request

A tool's `credentials = [...]` declaration requesting an authorized credential or built-in provider. A request never grants authorization.

### Replaced provider

A built-in credential provider whose credential handling is completely taken over by a same-named entry in `credentials.yaml`, with no fallback to the built-in login.

_Avoid_: "overridden provider".

### Sentinel

The literal `proxy-managed` placeholder placed in a guest env var when a `credentials.yaml` entry sets `sentinelEnv: true`.

### Provider placeholder

A non-secret stand-in placed in guest env or config for a built-in provider (replaced host-side in headers on allowed hosts).

_Avoid_: unqualified "placeholder", "fake token".

### Placeholder passthrough

Forwarding a placeholder unchanged, never substituted, to a destination listed as accepting it, instead of a credential refusal. Scoped by destination host, not by where in the request the placeholder appears.

_Avoid_: "location-scoped refusal" (the rejected upstream alternative).

### Credential refusal

A `403` (`secret_policy_denied`) proxy refusal when a guest sends a placeholder to a destination that neither owns the credential nor accepts placeholder passthrough, or when its host secret cannot be read.

_Avoid_: "secret violation".

### GitHub repository approval

Host-managed authorization in `projects/<project-id>/github-repos.json` controlling which detected GitHub repositories may receive `gh`/`git` credentials on launch. Each detected repository is **approved** or **declined**; an undecided candidate never auto-approves, and a launch grants credentials only to approved repositories.

### Declined repository

A detected GitHub repository the operator chose not to approve for a project. It grants no credentials, is recorded in `github-repos.json`, stops prompting, and becomes **approved** on an explicit approval.

_Avoid_: "ignored" (reserved for ignored destinations), "denied", "skipped".

## Egress, refusals, and resources

### Egress allowance

A numeric IP/CIDR rule (optional transport/port) allowing outbound traffic to matching addresses.

### Hostname allowance

An exact ASCII DNS name allowed for TLS traffic on intercepted ports only (SNI and DNS-cache verified).

_Avoid_: "domain allowance", "wildcard host".

### Egress set

A named list of allowances in `[egress_sets]`. Declaring a set grants nothing until selected with `set:[ALIAS:]NAME`.

### Network request

A tool's `network_requests` destination (granted as exact TLS allowances on launch) or an image's `org.agent-vm.network-requests.*` OCI label (informational only, never granted).

### Persisted grant

Egress authority stored in a verified `[network]` config table.

### Project allowance

A persistent egress allowance stored in `$HOME/.config/agent-vm/allowances.json` bound to one canonical project path.

### Session allowance

An in-memory egress allowance granted to one running session and discarded at teardown.

### Effective egress

What a running session's guest may currently reach (configured authority + applied project allowances + session allowances), narrowed by credential and GitHub rules.

### Sandbox refusal

Any blocked guest request recorded by the sandbox: `network denial`, `policy lock`, `credential refusal`, or `GitHub repository refusal`. Only a network denial can be lifted by an allowance.

_Avoid_: "block" as a noun.

### Refusal ID

Stable 8-hex identifier for one coalesced refusal row within a session.

### Project refusal log

`<state-root>/<hash>.sessions/refusals.json`, the host-only display log of refusals across a project's sessions, alongside per-session `<sid>.sock` control sockets.

### Access prompt

The in-terminal prompt shown during an interactive direct launch to allow or deny a network refusal without pausing the VM.

### Ignored destination

An exact hostname declared in `ignore_egress`, added via `agent-vm access ignore`, or adopted from the **project ignore record** whose eligible DNS/TLS refusals stay refused and recorded in `agent-vm access` without emitting hints, prompts, or notifications.

_Avoid_: "ignored domain", "silenced", "hidden".

### Project ignore record

`$HOME/.config/agent-vm/ignores.json`, the host-managed display-side store of project-scoped ignored destinations keyed by the canonical project path's SHA-256. Never egress authority: a damaged or unreadable file is named once, left untouched, and leaves refusals announced.

### Session ignore

An ignored destination added to one running session with `access ignore`, held only in its memory and discarded at teardown; distinct from an adopted project ignore record.

_Avoid_: "session mark".

### Resource ceiling

The maximum memory (`--memory`) and vCPUs (`--cpus`) a session may scale to.

### Boot commitment

The initial online memory (`min(ceiling, max(2 GiB, ceiling / 4))`) and vCPUs (1) a fresh session starts with, also serving as its floor.

### Resource commitment

The live memory target and online vCPU count currently enforced between the boot commitment and the resource ceiling.

## Verification

### Boundary contract

A machine-checked Verus `verus!` specification on a pure security-boundary predicate.

_Avoid_: "verified module", "contract test".

### Harness check

A boot-free test of test-harness fixtures, drivers, and oracles (samples inputs; not a machine-checked boundary contract).
