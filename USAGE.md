# Using agent-vm

This page is the end-user reference for `agent-vm`: commands, launch options, configuration files, networking, credentials, and troubleshooting.

- [README.md](README.md): Overview and quick start.
- [docs/operations/](docs/operations/): Detailed guides for each subsystem.
- [macos-build.md](macos-build.md): Building on Apple Silicon macOS.
- [CONTRIBUTING.md](CONTRIBUTING.md): Developing and testing `agent-vm`.
- [ARCHITECTURE.md](ARCHITECTURE.md): Internal architecture and design decisions.

## Requirements

- **Linux:** `/dev/kvm` (read/write) and membership in the `kvm` group. Node.js 18+ for the npm package.
- **macOS (Apple Silicon):** Build a signed bundle or single binary with `./script/build/macos.sh`. See [macos-build.md](macos-build.md).

The packaged Linux release installs its matching `libkrunfw` on first launch and bundles `msb` beside `agent-vm`, so a separate `~/.microsandbox/bin/msb` does not shadow it.

## Quick start

```bash
cargo build

# Create the starter tool config (only when the file does not exist)
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml

# Pull the boot image and verify configured tools
agent-vm setup

cd ~/your-project
agent-vm --allow-internet-egress claude
```

The starter config declares `default_tools` for its six agents. Launching `agent-vm claude` allows Claude's three API hosts, and `agent-vm shell` allows the 12 hosts from those starter tools ([full list](docs/default-tool-network-requests.md#the-starters-twelve-destinations)). Without `default_tools`, `shell` and direct commands receive no automatic tool grants.

## Commands

```text
agent-vm [launch options] <tool> [tool arguments...]   Launch a configured tool
agent-vm [launch options] run PROGRAM [ARG...]         Run a guest executable
agent-vm [launch options] -- PROGRAM [ARG...]          Same as `run`
agent-vm <command> [options]                           Run a built-in command
```

Each `[[tools]]` block in your configuration defines an `agent-vm <name>` launch verb. User and sourced tools are also reachable as `<alias>:<name>` (for example `home:pi` or `repo:pi`). With no config file, only `shell` and `run` (or `--`) are available.

Running bare `agent-vm` prints help and exits.

**Option placement matters.** Put launch options before the tool verb or `run`. Put built-in command options after the built-in command name (`agent-vm image pull --image REF`). Every token after a tool verb is passed verbatim to the tool without warning. For example, write `agent-vm --mount ~/ref pi`, not `agent-vm pi --mount ~/ref`.

### Built-in commands

| Command | Purpose |
|---|---|
| `setup [--no-verify] [--image REF]` | Acquire (or build) the selected image and verify configured tools boot |
| `image show` | Print the image a launch here would select (offline) |
| `image pins` | List this project's approved images across platforms (offline) |
| `image pull [--image REF]` | Re-resolve and approve in-use image references without booting |
| `image set-default --image REF` | Save this project's boot image reference in project config |
| `image build --tag REF [OPTIONS] [CONTEXT]` | Build a Dockerfile into the `agent-vm` image cache |
| `image import (--docker REF [-t REF] \| --input FILE -t REF)` | Import a finished image into the `agent-vm` cache |
| `tools print [NAME...]` | Print shipped tool templates as config TOML (offline) |
| `doctor [--reset-msb-db]` | Inspect credentials, config, image selection, and microsandbox state |
| `secret set SERVICE` / `secret ls` / `secret rm SERVICE` | Manage values in `agent-vm`'s host credential store |
| `access [--session ID] [--all]` | Show network and credential refusals for this project |
| `access allow <ID> [--project] [--session ID]` | Allow a refused destination for the session or project |
| `access allowances [--session ID]` | List project and live session allowances |
| `access egress [--session ID]` | Show what a running session may currently reach |
| `access ignores [--session ID]` | List ignored destinations adopted by running sessions (tool, project, or session) |
| `access ignore <ID> [--session ID] [--project]` | Suppress announcements for one refused destination (session memory, or project store with `--project`) |
| `access unignore <DEST> [--session ID] [--project\|--session-only]` | Remove session ignore and/or project ignore record |
| `access revoke <DEST> [--project] [--session-only] [--session ID]` | Revoke an allowance |
| `config show` | Print effective configuration for this project (offline) |
| `config diff [SOURCE...]` | Show unapproved changes in pinned sources or `:dockerfile` (offline) |
| `config approve [--expect SOURCE=sha256:HEX]` | Review and approve pinned sources or `:dockerfile` |
| `config edit` | Edit this project's config in `$VISUAL`, `$EDITOR`, or `vi` |
| `config rm` | Remove this project's config and revoke its content pins |
| `config repos [show \| approve [--expect OWNER/REPO] \| decline --expect OWNER/REPO \| revoke [OWNER/REPO]... [--all]]` | Inspect, approve, decline, or revoke host GitHub repository decisions |
| `clipboard get [--sys]` / `clipboard put [--sys] [VALUE]` | Share text between host and sandbox (`-s` is short for `--sys`) |
| `msb <args...>` | Forward arguments to the bundled `msb` binary (`msb ls`, `msb status`) |
| `help [COMMAND]` | Show help for a built-in command or launch verb |

### Launch options

Place these before `<tool>`, `run`, or `--`.

#### Sandbox resources

| Flag | Effect |
|---|---|
| `--memory <GIB>` | Maximum VM memory in GiB (default `8`; env `AGENT_VM_MEMORY_GIB`). Boots at `min(ceiling, max(2 GiB, ceiling / 4))` and scales up to this ceiling. See [Resources](docs/operations/resources.md) |
| `--cpus <N>` | Maximum vCPUs (default `2`; env `AGENT_VM_CPUS`). Boots with 1 vCPU and scales on sustained load |
| `--root-disk <GIB>` | Ephemeral writable root-disk size in GiB (default `16`; env `AGENT_VM_ROOT_DISK_GIB`). Discarded on exit; put caches in `$HOME`, the project, or a `--mount` |

#### GitHub access

| Flag | Effect |
|---|---|
| `--no-git` | Disable host `gh` and `git` credential injection |
| `--repo OWNER/REPO` | Add one GitHub repository to this launch's allow-list (repeatable, not saved) |

An allowed repository is open to day-to-day work, not administration. See [What repository approval grants](docs/operations/credentials.md#what-repository-approval-grants) and use a fine-grained token.

Repositories detected from `.git/config` and `.gitmodules` require a host decision: approve them with `agent-vm config repos approve` or decline them with `agent-vm config repos decline --expect OWNER/REPO`. When every detected repository is approved or declined, a launch proceeds with credentials only for approved repositories; declined repositories get none and do not prompt. If any repository is undecided, a foreground launch opens the repository selector and a non-interactive launch fails closed before VM creation. The selector renders pending repositories and a final `Done — confirm and finish` row inline under the header and redraws in place. Long lists scroll to keep the cursor and Done visible; if the row count is unknown, the full list renders. **Up**/**Down** move the cursor, **Tab**/**Space**/**Enter** toggles the current repository mark, `a`/`A` marks all and `n`/`N` clears all, and **Enter** on Done finishes immediately: marked repositories are approved and unmarked repositories are declined. The summary prints both sets for the record without a `[y/N]` confirmation, writes both in one atomic store write, and prints `==> approved GitHub repository X` or `==> declined GitHub repository X`. Esc, Ctrl-C, Ctrl-D/EOF, read errors, a narrow or unknown-width terminal, or a one-row terminal write nothing and start no VM; resizing the terminal width aborts the selector without redrawing. Unsupported keys are ignored. When the terminal supports bracketed paste, pasted content cannot mark or finish, and Enter on Done is refused when input was queued before the key read or remains queued after it. Untrusted provenance is ASCII-escaped and clipped so every row fits `cols - 1`. Later launches with every repository decided are silent about declines; `config repos show` and `doctor` list them. `--repo OWNER/REPO` still grants single-launch scope for a declined repository without storing a decision.

#### Credentials

| Flag | Effect |
|---|---|
| `--allow-missing-credentials` | Warn instead of failing when a requested `credentials.yaml` entry is missing or unreadable. Does not bypass built-in provider requirements |

#### Mounts and ports

| Flag | Effect |
|---|---|
| `--mount <set:[ALIAS:]NAME\|HOST[:GUEST][:MODE]...>` | Bind an extra host path or select a named mount set (repeatable). See [Mounts](#mounts) |
| `--no-config-mounts` | Skip automatic config mounts (top-level `mounts` and tool `mounts`) for this launch. Explicit `--mount` flags still apply |
| `--git-mount <MODE>` | Linked Git worktree metadata mode: `ro` (default), `rw`, or `off`. Independent of `--no-git` |
| `-p`, `--publish <[BIND:]HOST_PORT:GUEST_PORT>` | Publish a guest TCP port on the host (repeatable; `BIND` defaults to `127.0.0.1`). Guest must bind `0.0.0.0` or `MSB_NET_IPV4` |
| `--auto-publish` | Mirror every guest TCP listener onto host `127.0.0.1`, including loopback-only services. See [Egress](docs/operations/egress.md) |

#### Direct-command terminal

| Flag | Effect |
|---|---|
| `-t`, `--tty` | Force a PTY for `run`/`--` even when stdout is redirected (requires terminal stdin) |
| `-T`, `--no-tty` | Force streaming I/O for `run`/`--` even from a terminal (separate stdout and stderr) |

#### Network egress

Egress is denied by default. All flags compose.

| Flag | Effect |
|---|---|
| `--allow-internet-egress[=<BOOL>]` | Allow public internet and DNS |
| `--allow-lan[=<BOOL>]` | Allow private LAN ranges (`RFC1918`, `100.64.0.0/10`, `fc00::/7`) |
| `--allow-host[=<BOOL>]` | Allow host loopback via `host.microsandbox.internal` and host DNS resolver |
| `--allow-egress <IP\|CIDR[:PORT] \| HOST[:PORT] \| set:[ALIAS:]NAME>` | Allow an IP/CIDR, TLS hostname, or egress set (repeatable) |

#### Image and guest user

| Flag | Effect |
|---|---|
| `--image <REF>` | Boot this image instead of the configured one (env `AGENT_VM_IMAGE_TAG`) |
| `--dockerfile <FILE>` | Build this Dockerfile (context: its parent directory) and boot the result. Cannot be combined with `--image` |
| `--root` | Run the guest as UID 0 (`HOME=/root`) instead of your host user (env `AGENT_VM_ROOT`) |

### Direct commands

`agent-vm run PROGRAM [ARG...]` and `agent-vm -- PROGRAM [ARG...]` run a guest executable directly without selecting a catalog tool. Arguments are literal (no shell splitting or defaults). Exit status is the guest program's status, `127` if missing, `126` if not executable, `128 + N` on signal `N`, or `125` on launcher failure. There is no detach mode.

Details: [Direct commands](docs/operations/direct-commands.md).

### Pulling in-use images

`agent-vm image pull` re-resolves and approves OCI references this project already uses (the active boot selection and recorded boot/output images) without booting a VM or running Docker. Pass `--image REF` to pull one specific in-use reference. A reference not yet used by this project is refused; acquire new references with `agent-vm setup --image REF --no-verify`. If the project selects a `dockerfile`, a bare pull skips it and refreshes only held OCI references.

Details: [Boot images](docs/operations/boot-images.md#pulling-in-use-images).

### Running under herdr

When `HERDR_ENV=1` and `HERDR_AGENT` is unset, launching a tool with `herdr_agent = "<kind>"` sets `HERDR_AGENT` on the launcher process so [herdr](https://herdr.dev/tui/docs/agents/) labels the pane. See [Troubleshooting](docs/operations/troubleshooting.md#running-under-herdr).

### Version and build identity

`agent-vm --version` (or `-V`) prints the release version and the build-time Git commit ID (plus `dirty` if tracked files differed at build time, or `unknown` if built without Git metadata).

## Tool configuration

Launch verbs come from host-managed TOML files resolved on each run. Run `agent-vm doctor` to inspect the resolved configuration.

Project configuration is **host-managed**: it lives under `$HOME`, not inside the repository. Running `agent-vm` in a directory never auto-loads a config file from that directory.

### Config file locations

| Tier | Path |
|---|---|
| User | `$HOME/.config/agent-vm/config.toml` |
| Project | `$HOME/.config/agent-vm/projects/<project-id>/config.toml` |
| Repo (opt-in) | `<project root>/config/agent-vm.toml` (read only when listed in the project config's `[[sources]]`) |

`<project-id>` is the 64-character lowercase hex SHA-256 of the canonical project path. `$XDG_CONFIG_HOME` is ignored for config files.

Files that grant authority (a project config, a `trust = true` source, or a user config declaring `[network]`, `mounts`, `mount_sets`, `egress_sets`, or `default_tools`) must be regular files with one hard link, owned by you, not writable by group or others, and not reached through a symlink.

### Editing and reviewing project config

Use `agent-vm config edit` to create or edit this project's `config.toml` in `$VISUAL`, `$EDITOR`, or `vi`. `agent-vm config` commands run without `msb` or a VM and work even when the current config is broken.

To include a repository config, add a `[[sources]]` entry in the project config:

```toml
[[sources]]
name = "repo"
path = "./config/agent-vm.toml"
```

Every `trust = false` source (the default) is content-pinned by SHA-256. When its bytes change, review with `agent-vm config diff` and approve with `agent-vm config approve` (or interactively on launch). Details: [Configuration](docs/operations/configuration.md).

### Top-level fields

Top-level keys must appear before the first `[table]` or `[[array]]` header.

| Key | Tiers | Type | Meaning |
|---|---|---|---|
| `image` | any | string | Boot OCI image reference. In project config, `ALIAS:image` selects a source's `image` |
| `dockerfile` | project only | string | Path to a Dockerfile to build and boot instead of pulling an OCI image. Cannot combine with `image` |
| `default_tools` | any | array of strings | Tools provisioned automatically by bare `shell` (and by direct commands when explicitly authored) |
| `use_tools` | project only | array of strings | Disambiguates which source answers a bare `default_tools` name (for example `repo:pi`) |
| `use_mounts` | project only | array of strings | Disambiguates which source answers a bare `set:NAME` mount reference |
| `use_egress` | project only | array of strings | Disambiguates which source answers a bare `set:NAME` egress reference |
| `mounts` | user, project, `allow = true` sources | array of strings | Extra mounts applied to every launch |
| `mount_sets` | any | table of arrays | Named mount lists selectable with `set:NAME`. Declaring a set mounts nothing |
| `egress_sets` | any | table of arrays | Named egress lists selectable with `set:NAME`. Declaring a set grants nothing |
| `network` | user, project, `allow = true` sources | table | Persisted network egress grants |
| `sources` | project only | array of tables | Additional config files read by this project |
| `tools` | any | array of tables | Tool launch verb declarations |

### `[[tools]]`

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Launch verb (`agent-vm <name>`). Case-sensitive, unique per file, cannot be a reserved built-in (`image`, `setup`, `msb`, `clipboard`, `doctor`, `secret`, `tools`, `config`, `run`, `help`) |
| `command` | yes | Guest executable to run |
| `args` | no | Default arguments prepended before user arguments (not shell-split; skipped if the user passes the same flag) |
| `credentials` | no | Credential names required by this tool (`anthropic`, `openai`, `opencode-static`, `copilot`, `antigravity`, or a service in `credentials.yaml`) |
| `tools` | no | Other tools in the **same file** whose credentials, `persist`, `mounts`, `network_requests`, and `ignore_egress` this tool inherits |
| `persist` | no | Guest `$HOME`-relative paths persisted under `<state>/persist/`. Absolute paths, `..`, and overlapping paths are errors |
| `env` | no | Literal guest environment variables for this tool. Cannot be `HOME`, `USER`, `LOGNAME`, or start with `MSB_` |
| `interactive_shell` | no | Default `false`. When `true`, joins user arguments into a single `bash -c` command |
| `network_requests` | no | Up to 64 exact hostnames (or `HOST:PORT`) granted as TLS egress allowances when this tool runs |
| `ignore_egress` | no | Up to 64 exact hostnames whose DNS/TLS refusals are recorded quietly without terminal hints or notifications. Cannot overlap with this tool's `network_requests` |
| `herdr_agent` | no | Pane label hint for herdr (`[a-z0-9-]+`). Host metadata only, not inherited |
| `mounts` | no | Mount declarations selected when launching this tool (or a tool referencing it in `tools`) |

### `[[sources]]`

Project config only.

| Field | Default | Meaning |
|---|---|---|
| `name` | required | Alias for qualified references (`repo:pi`, `repo:image`, `set:repo:NAME`) |
| `path` | required | Absolute, `~/`, or project-relative file path |
| `trust` | `false` | `true` verifies file ownership/permissions and skips content pinning (must be outside the repo). `false` requires content-pin approval before parsing |
| `allow` | `false` | `true` adopts the source's top-level `image`, `mounts`, `[network]`, and `default_tools`. `false` leaves those top-level keys inert while still exposing `[[tools]]` and sets |

When `[[sources]]` is omitted, the project implicitly sources `~/.config/agent-vm/config.toml` as `name = "home", trust = true, allow = true`.

### `[network]`

| Field | Default | Meaning |
|---|---|---|
| `allow_internet_egress` | `false` | Allow public internet and DNS |
| `allow_lan` | `false` | Allow private LAN ranges |
| `allow_host` | `false` | Allow host loopback and host DNS resolver |
| `allow_egress` | `[]` | Numeric IPs/CIDRs, TLS hostnames, or `set:[ALIAS:]NAME` entries |

CLI boolean flags override persisted `[network]` booleans. CLI `--allow-egress` entries union with persisted `allow_egress`.

### `[mount_sets]` and `[egress_sets]`

Declare reusable lists once and select them by name (`set:NAME` or `set:ALIAS:NAME`). Declaring a set grants nothing until selected.

```toml
[mount_sets]
agent = ["~/.agents:ro", "~/.agents/skills:ro"]
everything = ["set:agent", "~/reference:ro"]

[egress_sets]
corp = ["10.20.0.0/16", "registry.corp.example", "tcp://10.20.0.5:8443"]
```

### Example config

```toml
image = "ghcr.io/gregwebs/agent-vm-standard:v0.1.3"
# dockerfile = "docker/Dockerfile"   # project config only; mutually exclusive with `image`
default_tools = ["mytool"]
# mounts = ["~/reference:ro", "set:agent"]

# [network]
# allow_lan = true
# allow_egress = ["api.example.com", "set:corp"]

[[tools]]
name = "mytool"
command = "mytool"
args = ["--flag"]
credentials = ["openai"]
persist = [".cache/mytool"]
env = { VAR = "value" }
network_requests = ["api.example.com"]
ignore_egress = ["telemetry.example.com"]
herdr_agent = "mytool"
```

### Tool resolution and rules

- **Every `[[tools]]` block is a launch verb.** A project declaration wins the bare name `agent-vm <name>`. Otherwise a unique user or sourced declaration wins it. If two sources declare the same name, launch with `<alias>:<name>` (for example `home:pi` or `repo:pi`).
- **References stay inside their file.** A tool's `tools = [...]` list resolves only within the same file so a sourced repo cannot pull in tools from your user config.
- **Built-in `shell` fallback.** If the project config does not declare `shell`, `agent-vm shell` uses a built-in `bash -c` fallback that receives the effective `default_tools` closure. A user or sourced `shell` is reachable as `home:shell` or `<alias>:shell`.
- **Strict validation.** Unknown keys, wrong types, malformed TOML, duplicate tool names in one file, overlapping `persist` paths, and invalid `env` or egress entries fail the launch with a diagnostic rather than falling back silently.

### Generating your tool config

`agent-vm tools print` outputs the starter tool definitions as TOML. Pass tool names to print specific blocks.

```bash
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml      # new file
agent-vm tools print agy >> ~/.config/agent-vm/config.toml # append one tool
```

`agy` is not part of the default starter and prints only when named explicitly. Edit existing blocks in place rather than appending a duplicate. A copyable starter with agent mounts is in [Mounts](docs/operations/mounts.md#complete-copyable-catalog).

### The credentials file (`credentials.yaml`)

`$HOME/.config/agent-vm/credentials.yaml` authorizes host credentials for injection into outbound HTTPS headers. It contains no secret values; values come from the host keychain, an environment variable, or SecretSpec.

```yaml
credentials:
  - service: my-service
    required: true
    source: keychain         # keychain (default) | env | secretspec
    apiKey:
      name: MY_SERVICE_KEY
      sentinelEnv: true      # sets guest env to literal `proxy-managed`
      inject:
        - domain: api.my-service.example
          header: x-api-key
          format: "%s"
        - domain: api-2.my-service.example:8443
          scheme: bearer
```

| Field | Meaning |
|---|---|
| `service` | Credential name requested by `[[tools]].credentials` |
| `required` | If `true`, refuse launch when the secret value is unavailable (default `false`) |
| `source` | `keychain` (default), `env`, or `secretspec` |
| `apiKey.name` | Guest environment variable name (and host env var name for `source: env`) |
| `apiKey.sentinelEnv` | If `true`, set the guest variable to `proxy-managed` (`proxyManaged` is an accepted alias) |
| `apiKey.inject[]` | Authorized HTTPS targets: `domain` (default port 443) plus `scheme: bearer` or `header` + `format` (one `%s`) |
| `secretspec.*` | `executable` (abs path), `manifest` (abs path), `profile`, optional `scope`, `name`, `reason` |

`credentials.yaml` must be a regular file owned by you and not writable by group or others. Egress policy must also allow each target `domain`. Details: [Credentials](docs/operations/credentials.md).

## Boot images

Each session boots one image, selected independently of the launched tool.

### Selecting the boot image

First present source wins:

| Priority | Source |
|---|---|
| 1 | `--dockerfile FILE` (build and boot; cannot combine with `--image`) |
| 2 | `--image REF` |
| 3 | `AGENT_VM_IMAGE_TAG=REF` (empty counts as unset) |
| 4 | Project config `image = "REF"`, `image = "ALIAS:image"`, or `dockerfile = "PATH"` |
| 5 | `image` from the first `allow = true` source in `[[sources]]` order (defaults to user config) |
| 6 | Project default, else host retained default, else built-in initial recommendation |

Config-file `image` values must be OCI references (or `ALIAS:image` in project config); local rootfs paths are accepted only via `--image` or `AGENT_VM_IMAGE_TAG`.

Every selected OCI image is approved once per project and platform in `$HOME/.config/agent-vm/image-pins.json`. Launches boot the approved digest directly. Run `agent-vm image show` to see what a launch will select, `agent-vm image pins` to list approvals, and `agent-vm image set-default --image REF` to save a project boot image.

Details: [Boot images](docs/operations/boot-images.md) and [Approved images](docs/operations/image-pins.md).

### Building and importing images

Build a Dockerfile into the `agent-vm` cache:

```sh
agent-vm image build --tag my-image:dev --builder native-oci .
agent-vm --image my-image:dev shell my-program
```

The bounded option surface is:

```text
agent-vm image build --tag REF [-f|--file DOCKERFILE]
  [--build-arg KEY[=VALUE]]... [--build-context NAME=PATH]...
  [--target STAGE] [--builder NAME] [--pull] [--no-cache]
  [--progress MODE] [CONTEXT]
```

Import an existing image from Docker or an OCI/Docker tar archive:

```sh
agent-vm image import --docker my-image:dev --tag my-image:dev
agent-vm image import --input ./image.tar --tag my-image:dev
```

### Launch builds (`--dockerfile` and project `dockerfile`)

Passing `--dockerfile FILE` builds the Dockerfile using its parent directory as context and boots the result directly without pinning it.

- **No build options.** `--build-arg`, `--build-context`, `--target`, `--builder`, `--no-cache`, `--progress`, and `--pull` are not accepted here; use `agent-vm image build` with `--image` when you need them. Docker still honors `BUILDX_BUILDER` and `DOCKER_HOST`.
- **Ephemeral name.** For a reusable tagged image, use `agent-vm image build --tag`.

A project config can instead declare `dockerfile = "docker/Dockerfile"`. Its bytes are content-pinned under the `:dockerfile` alias (`agent-vm config diff :dockerfile` and `agent-vm config approve`) and built from a staged copy of the approved bytes. See [Boot images](docs/operations/boot-images.md#the-project-config-dockerfile).

### Boot image contract

Any image you boot must provide:

- A Linux rootfs matching the host architecture (`amd64` or `arm64`) with `/bin/sh`, Bash on `PATH`, and standard core utilities.
- The configured tool's `command` on guest `PATH` (or at its configured path). `agent-vm` never installs software.
- Standard `/etc/passwd` and `/etc/group` so the runtime can set up the guest user and writable `$HOME`.

Optional capabilities are detected by files or OCI labels: `/etc/agent-vm-capabilities/chrome-devtools-mcp` (or `/usr/local/bin/agent-vm-chrome-mcp`) for Chrome DevTools MCP, and `org.agent-vm.network-requests.*` labels for image network notices.

## Mounts

Mount syntax is `HOST[:GUEST][:MODE]...` or `set:[ALIAS:]NAME`.

- `HOST` and `GUEST` must be absolute on `--mount`. Config files also accept `~/` in both paths and project-relative `./` paths for `HOST`. `GUEST` defaults to `HOST`.
- Directories default to writable (`:rw`). Regular files require `:ro` and cannot use `:fork`.
- Modes: `ro`, `rw`, `fork`, `follow-links` (implies `ro`, binds resolved symlink targets inside `$HOME`), and repeatable `exclude=REL` (fork-only).
- `:fork` copies a directory once into project-scoped state and mounts that copy on later launches without syncing back to the host.
- Equivalent mounts merge; conflicting mounts at the same guest path fail before boot.

### Protected paths

- **Host credential files:** Live binds that would expose `~/.pi/agent/auth.json`, `~/.pi/agent/models.json`, `~/.pi/agent/antigravity-accounts.json`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.local/share/opencode/auth.json`, `~/.config/gh/hosts.yml`, or `~/.cache/claude-vm/copilot-token.json` are refused; `:fork` copies omit them. Severity is snapshot-wide: `~/.config:ro`, `~/.cache:ro`, `~/.local:ro`, and `~/.local/share:ro` are refused whenever any protected credential directory exists (for example `~/.claude`), even if that mount's own credential directory is absent. With no protected credential directory present, a broad mount only advises.
- **agent-vm config directory:** Writable live binds that expose `~/.config/agent-vm` are refused so a guest cannot modify launch authority (separate from host credential files).

Details: [Mounts](docs/operations/mounts.md).

### Project files that run on the host

The project is mounted writable, so a guest can change Git hooks, Git config, `Makefile`, `.envrc`, and other files that later run on your host. `agent-vm` warns at exit when `.git` hooks or config changed. It does not prevent the change, and host Git may already have run it: avoid running Git on the host in a project, including through editors and shell prompts, while its session is open. See [Files in your project that run on the host](docs/operations/mounts.md#files-in-your-project-that-run-on-the-host).

## Credentials

**Sign in on the host, not inside the VM.** Run `claude login`, `codex login`, and `gh auth login` on your host. The guest holds placeholders and the host proxy injects real credentials on outbound requests. Run `agent-vm doctor` to verify what host credentials are detected.

Each launch provisions only the credentials declared by its tool and its `tools` closure (or `default_tools` for bare `shell`). `pi` and `dsh` require no host credentials by default and persist in-guest logins per project; `agy` uses host Antigravity credentials when present and otherwise launches signed out.

### Managing host secrets (`agent-vm secret`)

Store your own API keys in the host OS credential store (`dev.agent-vm.credentials`):

```bash
printf '%s' "$KEY" | agent-vm secret set my-service   # or omit stdin for a hidden prompt
agent-vm secret ls                                   # names and status only
agent-vm secret rm my-service
```

Storing a secret does not authorize it. Add a matching entry in `~/.config/agent-vm/credentials.yaml` to authorize injection.

### Environment and SecretSpec sources

Use `source: env` to read a host environment variable once at launch (without exposing it to child processes), or `source: secretspec` (SecretSpec 0.21+) to read values through `secretspec serve --read-only`. Details and examples: [Credentials](docs/operations/credentials.md).

## Ports and egress

Guest egress is **denied by default**. Grants come from CLI flags, `[network]`, a declared tool's `network_requests`, `set:NAME` references, and project allowances saved in `$HOME/.config/agent-vm/allowances.json`.

### Allowance grammar

| Form | Example | Scope |
|---|---|---|
| IP or CIDR | `192.0.2.7`, `10.0.0.0/8`, `2001:db8::/32` | Any transport and port |
| Transport + IP/CIDR | `tcp://10.0.0.0/8`, `udp://2001:db8::/32` | Selected transport, any port |
| IP/CIDR + port | `tcp://192.0.2.7:443`, `[2001:db8::7]:22`, `udp://[10.0.0.0/8]:53` | Selected port |
| Hostname | `api.example.com`, `tcp://api.example.com:8443` | Exact TLS hostname on intercepted ports (443 by default) |
| Egress set | `set:corp`, `set:home:corp` | Expands an `[egress_sets]` entry |

Hostname allowances cover TLS on intercepted ports only (not plain HTTP or UDP) and cannot be combined with a host HTTP proxy.

### DNS behavior

| Active grants | DNS queries |
|---|---|
| None, numeric only, or LAN only | Denied |
| `--allow-host` | Host resolver allowed |
| `--allow-internet-egress` | Public DNS allowed (private answers blocked unless LAN is allowed) |
| Hostname allowances only | Allowed hostnames resolve; all other names denied |

### Inspecting and approving refusals

When the sandbox refuses a network or credential request, run `agent-vm access` to inspect it:

```bash
agent-vm access                            # refusals from the last 24 hours
agent-vm access allow <ID> --session <SID> # allow for this session
agent-vm access allow <ID> --project       # allow for this project
agent-vm access egress                     # view current session's effective egress
agent-vm access ignores                    # view ignored hostnames
agent-vm access ignore <ID> [--project]    # suppress announcements without allowing egress
agent-vm access unignore <DEST>            # remove session and project ignores
agent-vm access revoke <DEST>              # revoke an allowance
```

Interactive direct commands prompt in the terminal on network refusals, and macOS bundles can post Notification Center banners. Non-terminal launches print a single hint and continue.

Details: [Egress](docs/operations/egress.md) and [Refusals](docs/operations/refusals.md).

## Environment variables

Boolean switches parse ASCII case-insensitive values listed in their row. Variables standing in for value flags use their literal value. All others are presence-only.

| Variable | Effect |
|---|---|
| `RUST_LOG` | Tracing filter (default `warn`, for example `RUST_LOG=agent_vm=debug`) |
| `AGENT_VM_PROFILE` | Print per-phase launch timings |
| `AGENT_VM_DEBUG_CONFIG` | Print the `SandboxConfig` JSON before boot |
| `AGENT_VM_NO_CHROME_MCP` | Disable automatic Chrome DevTools MCP configuration |
| `AGENT_VM_NO_ACCESS_PROMPT` | Disable in-terminal refusal prompts (accepted: `1`/`true`/`yes`/`on` disables; `0`/`false`/`no`/`off` keeps on) |
| `AGENT_VM_NO_NOTIFICATIONS` | Disable macOS refusal notifications (accepted: `1`/`true`/`yes`/`on` disables; `0`/`false`/`no`/`off` keeps on) |
| `AGENT_VM_NOTIFY_TERMINAL` | Terminal opened on notification click: `terminal` (default), `ghostty`, `wezterm`, or `alacritty` |
| `AGENT_VM_IMAGE_TAG` | Override boot image (same as `--image`; empty counts as unset) |
| `AGENT_VM_MEMORY_GIB` | Same as `--memory` |
| `AGENT_VM_CPUS` | Same as `--cpus` |
| `AGENT_VM_ROOT_DISK_GIB` | Same as `--root-disk` |
| `AGENT_VM_ROOT` | Same as `--root` (accepted: `1`/`true`/`yes`/`on`) |
| `AGENT_VM_SHARE_MSB_CACHE` | Share the OCI image cache with another `msb` install (accepted: `1`/`true`/`yes`/`on`). See [Troubleshooting](docs/operations/troubleshooting.md#shared-microsandbox-image-cache) |
| `AGENT_VM_MSB_CACHE_DIR` | Override shared image cache directory (requires `AGENT_VM_SHARE_MSB_CACHE`) |
| `AGENT_VM_STATE_DIR` | Override state root (must be absolute; default `~/.local/state/agent-vm`) |

## Clipboard and extras

- **Clipboard:** `agent-vm clipboard put [VALUE]` and `agent-vm clipboard get` read/write `<state>/clipboard.txt` (mounted at `/agent-vm-state/clipboard.txt`). Pass `-s` or `--sys` to sync with the host clipboard.
- **Token usage (`bin/agent-vm-ccusage`):** Unions host Claude session directories (`~/.claude/projects`, `~/.config/claude/projects`) with all per-project sandbox session directories, forwards arguments verbatim, and runs a locally installed `ccusage` 20.1.4. Install it with `npm install -g ccusage@20.1.4`; the wrapper refuses a missing, malformed, or different version and refuses a `$HOME` containing a comma (which `CLAUDE_CONFIG_DIR` cannot escape). It passes only `projects/` directories in `CLAUDE_CONFIG_DIR`, never `~/.claude` or `~/.config/claude`. This is not a sandbox: `ccusage` still runs as the host user, can read `~/.claude/.credentials.json` directly, and may use the network; narrowing only keeps the credential directory out of `CLAUDE_CONFIG_DIR`. `ccusage` 20.1.4's default and `daily` reports aggregate every detected coding-agent CLI by default (inherited behavior, not introduced by pinning); `agent-vm-ccusage claude daily` selects Claude only. See [Credentials and secrets](docs/operations/credentials.md).
- **Chrome DevTools MCP:** Automatically configured when the boot image provides Chromium and the Chrome DevTools marker/wrapper. Set `AGENT_VM_NO_CHROME_MCP=1` to disable.

## Troubleshooting

- **`secret_policy_denied` / `API Error: 403`:** A credential placeholder was sent to an uncovered destination or its host secret could not be read. Do not sign in inside the VM; run `agent-vm access` on the host to see the exact cause.
- **A provider or gateway rejects the credential (`401`), and `agent-vm access` shows nothing:** An allowed host that does not own the credential receives only the placeholder. Check the tool's base URL; see [Credentials and secrets](docs/operations/credentials.md).
- **Cannot find bundled `msb`:** Copy the full bundle (`bin/agent-vm`, `bin/msb`, and `lib/libkrunfw.5.dylib` on macOS) or build a single binary (`./script/build/macos.sh --single-binary`).
- **Config directory or state root exposure error:** Run from a project directory instead of `$HOME`, use `:ro`, or move `AGENT_VM_STATE_DIR` outside the project. See [Moving the state root](docs/operations/troubleshooting.md#moving-the-state-root).
- **Config file rejected (symlink, permissions, or hard links):** Inspect the file, replace symlinks with a regular file, run `chmod go-w`, and remove extra hard links (`find "$HOME" -xdev -samefile <file>`).
- **`RegisterNetDevice(IrqsExhausted)`:** Remove an extra `--mount`, or pass `--cpus 1` to free a device slot.
- **`handshake read id_offset: timed out`:** Free host memory; launches boot at their `--memory` ceiling when it is 2 GiB or less, and at a backing commitment of at least 2 GiB or a quarter of the ceiling above that.
- **GitHub `403`:** If the message says the repo is not on the allow-list, run `agent-vm config repos approve --expect OWNER/REPO` or pass `--repo OWNER/REPO` for one launch. If it says the route is not permitted, approval does not cover it ([what it grants](docs/operations/credentials.md#what-repository-approval-grants)); do it on the host.
- **Undecided repository refusal:** Approve it with `agent-vm config repos approve --expect OWNER/REPO`, decline it with `agent-vm config repos decline --expect OWNER/REPO`, or pass `--no-git` (optionally with `--repo OWNER/REPO`).
- **Forward-migrated `msb.db`:** Run `agent-vm doctor --reset-msb-db`.

More diagnostics and host integration details: [Troubleshooting](docs/operations/troubleshooting.md).

## Detailed guides

| Guide | Topics |
|---|---|
| [Boot images](docs/operations/boot-images.md) | Image selection, `image pull`, project defaults, builds, imports, boot contract |
| [Approved images](docs/operations/image-pins.md) | `image pins` output and migrating from a v1 pin store |
| [Configuration](docs/operations/configuration.md) | Project config, `config edit`, `[[sources]]`, content pinning, merge rules |
| [Mounts](docs/operations/mounts.md) | Git worktree mounts, `--mount`, `:fork`, mount sets, copyable catalog, protected paths |
| [Credentials](docs/operations/credentials.md) | Provisioning, host logins, `agent-vm secret`, `credentials.yaml`, SecretSpec |
| [Egress](docs/operations/egress.md) | Effective egress, project allowances, hostname rules, egress sets, TLS interception |
| [Refusals](docs/operations/refusals.md) | `agent-vm access`, `ignore_egress`, terminal prompts, macOS notifications |
| [Direct commands](docs/operations/direct-commands.md) | `run` and `--`, exit statuses, signals, stdin, PTY vs streaming |
| [Resources](docs/operations/resources.md) | Dynamic memory and vCPU scaling, overcommit |
| [Troubleshooting](docs/operations/troubleshooting.md) | `doctor`, `herdr`, shared cache, `msb.db` reset, `--root`, disk space |
