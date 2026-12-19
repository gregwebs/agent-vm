# Using agent-vm

agent-vm runs AI coding agents in per-project microVMs. This page is the
reference for using it: what it needs, the commands and options, and every
field of the three configuration files.

- [README.md](README.md) — overview and install.
- [CONTRIBUTING.md](CONTRIBUTING.md) — build from source and develop agent-vm.
- [ARCHITECTURE.md](ARCHITECTURE.md) — how it works inside.
- [docs/operations/](docs/operations/) — the long form of the sections below
  that link there.

## Requirements

- Linux with `/dev/kvm` (rw) and membership in the `kvm` group, or an
  Apple Silicon Mac for the [supported source-build workflow](macos-build.md).
- Node.js 18+ for the npm-distributed launchers.

The packaged Linux workflow installs its matching libkrunfw on first launch.
Apple Silicon source builds assemble a self-contained local runtime bundle, or
a [single binary](macos-build.md#build-a-single-binary) with `./script/build/macos.sh --single-binary`.

## Quick start

```bash
cargo build

# Write the starter tool config. A new file, so `>` is safe here:
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml

agent-vm setup            # acquires the selected image (or builds the project's
                          # approved Dockerfile) and verifies it boots

cd ~/your-project
agent-vm --allow-internet-egress claude
```

**What that starter grants.** A declaration is authority, so the pasted starter
grants what it declares: `agent-vm claude` gets Claude's three hosts, and
`agent-vm shell` gets exactly 12 destinations — the union over the six
`default_tools` names
([the list](docs/default-tool-network-requests.md#the-starters-twelve-destinations)).
That is narrower than `--allow-internet-egress`. A config that declares no
`default_tools` provisions nothing on a shell launch; a direct command gets the
authored list only.

The npm package bundles a prebuilt `agent-vm` binary, `msb`, and libkrunfw.
agent-vm finds them via `current_exe()`-relative paths, so a user's separate
`~/.microsandbox/bin/msb` (if any) never shadows the bundled build.

## Commands

```
agent-vm [launch options] <tool> [tool arguments...]   launch a configured tool
agent-vm [launch options] run PROGRAM [ARG...]         run a guest executable
agent-vm [launch options] -- PROGRAM [ARG...]          the same, with `--`
agent-vm <command> [options]                           a built-in command
```

The **launch verbs are the tools your configuration declares**: every
`[[tools]]` block is an `agent-vm <name>` verb, and a user or sourced
declaration is also reachable as `<alias>:<name>` (`home:pi`, `repo:pi`). With
no config file only `shell` and `run`/`--` exist. `agent-vm --help` and
`agent-vm doctor` show the same verb list, in the same order.

A bare `agent-vm` prints help and exits; it launches nothing. Help, version and
invalid argv are never launches, so none of them can ask for an approval.

**Flags belong to the command they follow.** `agent-vm image pull --image REF`
works; `agent-vm --image REF image pull` does not: launch options go before the
tool verb or `run`, and a built-in takes its own options after its name. A
token after the tool verb is forwarded to the tool verbatim.

Built-in commands:

| command | what it does |
|---|---|
| `setup [--no-verify] [--image REF]` | acquire (or build) the selected image and verify it boots |
| `image show` | print the image a launch here would select, and its source (offline) |
| `image pins` | list this project's approvals and recorded roles (offline) |
| `image pull [--image REF]` | pull and approve in-use references without booting |
| `image set-default --image REF` | save this project's boot-image reference (refused when the project declares `dockerfile`) |
| `image build --tag REF [OPTIONS] [CONTEXT]` | build a Dockerfile into the image cache |
| `image import (--docker REF [-t REF] \| --input FILE -t REF)` | import a finished image |
| `tools print [NAME...]` | print the shipped tool definitions as config TOML |
| `doctor [--reset-msb-db]` | report host credentials, microsandbox state, resolved config |
| `secret set SERVICE` / `secret ls` / `secret rm SERVICE` | manage agent-vm's own keychain values |
| `access [--session ID] [--all]` | show what sandboxes refused (see below) |
| `config show \| diff \| approve \| edit \| rm \| repos` | manage this project's configuration |
| `clipboard get [-s]` / `clipboard put [-s] [VALUE]` | exchange a string with the sandbox |
| `msb <args...>` | forward to the bundled `msb` (`msb ls`, `msb status`) |
| `help [COMMAND]` | print help for a command or launch verb |

`access` subcommands: `allow <ID> [--project] [--session ID]` allows one refused
destination; `allowances [--session ID]` lists project and session allowances;
`egress [--session ID]` shows what a running session may reach now; `ignores
[--session ID]` lists the destinations running sessions ignore; `ignore <ID>
[--session ID] [--project]` stops announcing one refused destination for this
session (in memory) and with `--project` also records it for this project;
`unignore <DESTINATION> [--session ID] [--project|--session-only]` removes a
session mark and/or project record; `revoke <DESTINATION> [--project]
[--session-only] [--session ID]` removes an allowance.

`config` subcommands: `show` prints the effective configuration; `diff
[SOURCE...]` prints how pinned files changed (a source name, or `:dockerfile`
for the project config's Dockerfile; exit 0 unchanged, 1 changed, 2
failure); `approve [--expect SOURCE=sha256:HEX]` records reviewed bytes; `edit`
edits the config in `$VISUAL`, `$EDITOR` or `vi` and publishes it; `rm` removes
the project config and its pins; `repos show | approve [--expect
OWNER/REPO] | decline --expect OWNER/REPO | revoke [OWNER/REPO]...
[--all]` manages host GitHub repository decisions. Only `image show`,
`image pins`, `config show`, `config diff` and `tools print` are offline.

### Launch options

Launch options go before the tool verb or the runner:
`agent-vm [launch options] <tool> [tool arguments…]`,
`agent-vm [launch options] run PROGRAM [ARG…]`, or
`agent-vm [launch options] -- PROGRAM [ARG…]`.

> **A flag after the verb belongs to the tool.** Write
> `agent-vm --mount ~/ref pi`, not `agent-vm pi --mount ~/ref`: the second form
> forwards the flag to Pi **without a warning**. `agent-vm <tool> --help` shows
> the tool's help; `agent-vm --help` shows these options. A `--` after the verb
> is forwarded too.

#### Sandbox resources

| flag | what |
|---|---|
| `--memory <GIB>` | maximum VM memory in GiB (default 8; env `AGENT_VM_MEMORY_GIB`). Boots at 512 MiB, then the commitment follows the guest's use up to this ceiling — see [Resource commitment](docs/operations/resources.md) |
| `--cpus <N>` | maximum vCPUs (default 2; env `AGENT_VM_CPUS`). Boots with 1 online vCPU and scales on sustained saturation |
| `--root-disk <GIB>` | writable root-disk size in GiB (default 16; env `AGENT_VM_ROOT_DISK_GIB`) |

`--root-disk` sizes the writable OCI upper layer: what the guest writes outside a
bind mount, such as `/tmp`, `/var` or `/usr`. It is created at that size on every
launch and discarded with the sandbox, so it holds no build cache across launches.
`$HOME`, the project and every `--mount` are host binds and draw nothing from it,
so a cache belongs in one of those — see
[`No space left on device`](docs/operations/troubleshooting.md#no-space-left-on-device).

#### GitHub access

| flag | what |
|---|---|
| `--no-git` | don't inject host `gh`/`git` credentials; the guest can't `git push` or `gh pr create` |
| `--repo OWNER/REPO` | add one repository to this launch's GitHub allow-list (repeatable), without storing it |

Detected `.git/config` and `.gitmodules` repositories need a host decision:
`agent-vm config repos approve` or `agent-vm config repos decline --expect
OWNER/REPO`. When every detected repository is approved or declined, a launch
proceeds with token scope only for the approved repositories; declined
repositories get no scope and do not prompt. If any detected repository is
undecided, an interactive foreground launch opens the repository selector, and a
non-interactive launch refuses before VM creation. In the selector, **Enter**
approves the current row and advances, **Down** declines it and advances, and
**Up** returns to an earlier row to change its decision. Type `a` or `all` and
press Enter to approve every row; type `n` or `none` and press Enter to decline
every row. A summary lists both chosen sets and asks for confirmation. Confirming
writes both sets in one atomic decision store write and prints `==> approved
GitHub repository X` or `==> declined GitHub repository X` per repository.
Declining the summary, EOF, Ctrl-C, or invalid input writes nothing and starts no
VM. Later launches with every detected repository decided are silent about
declined repositories; `agent-vm config repos show` and `agent-vm doctor` list
them. Once every detected repository is decided, pass `--repo OWNER/REPO` to
grant one repository scope for that launch without storing a decision, including
a declined repository; `--repo` does not decide an undecided detected repository.

#### Credentials

| flag | what |
|---|---|
| `--allow-missing-credentials` | warn and launch when a requested YAML credential is missing or unreadable instead of refusing. Never covers a built-in provider's own missing host credential |

#### Mounts and ports

| flag | what |
|---|---|
| `--mount <set:[ALIAS:]NAME\|HOST[:GUEST][:MODE]...>` | bind an extra host path, or select a named mount set (repeatable). See [Mounts](#mounts) |
| `--no-config-mounts` | skip this launch's automatic config mounts (top-level `mounts`, the launched tool's own and inherited mounts). An explicit `--mount` still applies |
| `--git-mount <MODE>` | automatic Git metadata mounts for a linked worktree: `ro` (default), `rw` or `off`. Independent of `--no-git` |
| `-p, --publish <[BIND:]HOST_PORT:GUEST_PORT>` | publish a guest TCP port on the host (repeatable); `BIND` defaults to `127.0.0.1`. The guest service must listen on `0.0.0.0` or `MSB_NET_IPV4` |
| `--auto-publish` | mirror every guest TCP listener onto host `127.0.0.1`, including loopback-only services (polled every ~2s). Read the security note in [Egress](docs/operations/egress.md) |

#### Direct-command terminal

| flag | what |
|---|---|
| `-t`, `--tty` | force a PTY for a **direct** command even with redirected stdout; requires terminal stdin |
| `-T`, `--no-tty` | stream a direct command's I/O even from a terminal (no PTY; merged streams become separate) |

#### Network egress

Egress is denied by default. Every flag composes; the grammar is in
[Egress](docs/operations/egress.md#egress).

| flag | what |
|---|---|
| `--allow-internet-egress[=<BOOL>]` | public internet and DNS |
| `--allow-lan[=<BOOL>]` | RFC1918, 100.64/10 and fc00::/7 — every device on your LAN |
| `--allow-host[=<BOOL>]` | host loopback services through `host.microsandbox.internal`, including the host resolver |
| `--allow-egress <IP\|CIDR[:PORT] \| HOST[:PORT]>` | one address range or TLS hostname, repeatable; `set:[ALIAS:]NAME` selects an egress set |

#### Image

| flag | what |
|---|---|
| `--image <REF>` | boot this image instead of the configured one (env `AGENT_VM_IMAGE_TAG`; outranks any config `image`) |
| `--dockerfile <FILE>` | build this Dockerfile and boot the result; context is the Dockerfile's directory. Mutually exclusive with `--image` |

#### Guest user

| flag | what |
|---|---|
| `--root` | run the guest as root (uid 0) instead of the host user (env `AGENT_VM_ROOT`) |

### Direct commands

`run PROGRAM [ARG...]` and `-- PROGRAM [ARG...]` run a guest executable with no
catalog entry: no configured `command`, `args`, environment, credentials,
mounts or persistence. Every argument is literal. Exit status is the program's
own, or 125 when the launch itself fails. There is no detach mode.

Both routes accept the launch options above. Details:
[Direct commands](docs/operations/direct-commands.md).

### Pulling in-use images

`image pull` is not `docker pull`: it re-resolves and approves OCI references
this project already uses — the ambient boot selection and every recorded
boot/output holder — without booting a VM. Docker never runs. `--image REF`
pulls exactly one in-use reference and changes no selection; a reference
outside the in-use set is refused. Partial success is kept. A mutable tag whose
content changed is re-approved and the change printed. A project config
`dockerfile` is a build, not a reference: a bare pull prints
`launch build: nothing to pull` and refreshes only the held references.

Full behavior: [Boot images](docs/operations/boot-images.md#pulling-in-use-images).

### Running under herdr

[herdr](https://herdr.dev/tui/docs/agents/) labels each pane with the agent it
detects. A tool definition may declare `herdr_agent = "<kind>"`; with `HERDR_ENV=1`
and no `HERDR_AGENT`, launching that tool labels the pane with the hint. The
hint is public metadata and is not inherited through `tools` or `default_tools`.

Details: [Running under herdr](docs/operations/troubleshooting.md#running-under-herdr).

### Version / build identity

```text
$ agent-vm --version
agent-vm 0.8.20 (08f515f2c4f8a1c3c9d2b7e6a5f4c3b2a1908f7e)
```

`--version`/`-V` print the release number and the Git commit the binary was
built from, measured once at build time:

```text
agent-vm 0.8.20 (08f515f..., dirty)         tracked files differ from the commit
agent-vm 0.8.20 (08f515f..., state unknown) Git/status could not be measured
agent-vm 0.8.20 (unknown)                  built without Git metadata
```

The revision is always a full object id and is baked into the binary: copying
it to a machine without Git changes nothing, and setting
`AGENT_VM_GIT_SHA`/`GITHUB_SHA`/`AGENT_VM_BUILD_PROVENANCE_STRICT` at runtime
does nothing. It is build metadata, not a signature.
[CONTRIBUTING.md](CONTRIBUTING.md#build-identity-in-agent-vm---version) has the
mechanism.

## Tool configuration

The launch verbs come from a tool configuration resolved on every invocation.
`agent-vm doctor` prints exactly what was resolved. The design rationale is
[ADR-0015](docs/adr/0015-config-driven-tools.md).

> The project tier is **host-managed**: it lives under `$HOME`, not in the
> repository, and running `agent-vm` in a directory never auto-loads a file in
> that directory. A repository config is read only when the project config
> sources it. See [ADR-0073](docs/adr/0073-host-managed-project-config.md).

### Where the files live

| tier | path |
|---|---|
| user | `$HOME/.config/agent-vm/config.toml` |
| project | `$HOME/.config/agent-vm/projects/<project-id>/config.toml` |
| repo | `<project root>/config/agent-vm.toml` — the suggested repository path, read only when the project config names it in `[[sources]]` |

`<project-id>` is the 64-character lowercase hex SHA-256 of the canonical
project path, the same id `image-pins.json` and `allowances.json` use.
`$XDG_CONFIG_HOME` and any config-path override are deliberately **not**
honored.

A present project config is verified whatever it declares: a regular file,
reached directly (never through a final symlink), with one hard link, owned by
you and not group/other-writable, in a `projects/<project-id>` directory with
the same owner and mode rules. The user tier's verified read is triggered by
the presence of an authority field (`[network]`, `mounts`, `mount_sets`,
`egress_sets`, `default_tools`). Both tiers are optional.

### Managing the project config (agent-vm config)

`agent-vm config` reads and writes this project's `config.toml` **without a
runtime**: it works with no `msb`, no cached image and a state directory that
does not exist, and while the configuration is broken or has unapproved source
pins. `config show` prints the effective configuration, `diff` and `approve`
review pinned bytes, `edit` changes the file, and `rm` removes it with its pins.
Command reference:
[Writing the configuration](docs/operations/configuration.md#managing-the-project-config-agent-vm-config).

### Editing the project config (agent-vm config edit)

`agent-vm config edit` opens a private copy in `$VISUAL`, `$EDITOR` or `vi`,
checks it (TOML, misplaced keys, `[[sources]]` shape) and publishes
it only if its bytes changed; an absent config is created. A pinned source that
still needs approval is then reviewed on a foreground terminal. There is no
second publication path and no second consent path.

### The repo file

A repository config is **not** auto-loaded. Put it at `./config/agent-vm.toml`
and name it as a source in the project config:

```toml
[[sources]]
name = "repo"
path = "./config/agent-vm.toml"
```

The legacy `.agent-vm/config.toml` is never auto-loaded either; it is read only
if the project config sources it. See [Sources](#sources) and
[configuration](docs/operations/configuration.md#in-repo-configagent-vmtoml).

### Top-level fields

Root-only keys must precede the first table header.

| key | tiers | type | meaning |
|---|---|---|---|
| `image` | any | string | the boot image for every session in this project. An OCI reference, except the project config's `ALIAS:image`, which selects a source's `image`. See [Selecting the boot image](#selecting-the-boot-image) |
| `dockerfile` | project, root-only | string | the Dockerfile a launch in this project builds, instead of acquiring an image. Never with `image`; approved by its own content pin. See [The project config `dockerfile`](#the-project-config-dockerfile) |
| `default_tools` | any, root-only | array of tool names | tools provisioned automatically: the bare `shell` route and, for a direct command, the authored list. Presence makes the file authority-bearing. See [`default_tools`](#default_tools-the-automatic-grant) |
| `use_tools` | project | array | authorizes the source whose declaration a bare `default_tools` name resolves to when several declare it (`repo:pi`) |
| `use_mounts` | project | array | authorizes the source whose `[mount_sets]` entry a bare `set:NAME` in a mount list resolves to |
| `use_egress` | project | array | authorizes the source whose `[egress_sets]` entry a bare `set:NAME` in `[network]` or `--allow-egress` resolves to |
| `mounts` | user, project, trusted/`allow = true` sources | array of strings | mounts for every launch in this project. Grammar in [Mounts](#mounts) |
| `mount_sets` | any | table of arrays | named mount lists, selected by `set:NAME`. Declaring one mounts nothing |
| `egress_sets` | any | table of arrays | named egress lists, selected by `set:NAME`. Declaring one grants nothing |
| `network` | user, project, trusted/`allow = true` sources | table | persisted egress grants. See [`[network]`](#network) |
| `sources` | project, root-only | array of tables | other config files this project reads. See [`[[sources]]`](#sources) |
| `tools` | any | array of tables | launch verbs. See [`[[tools]]`](#tools) |

`[network]`, `mounts`, `mount_sets`, `egress_sets` and `default_tools` are
authority-bearing: they are accepted only from the verified user config, the
host-managed project config, a `trust = true` source, or an approved
`trust = false, allow = true` source. Presence decides, not contents — an empty
list still requires the verified read.

### `[[tools]]`

| field | required | meaning |
|---|---|---|
| `name` | yes | the `agent-vm <name>` verb. One command-name token: no whitespace, `/`, leading `-`, or all-dots spelling, and not a reserved subcommand (`image`, `setup`, `msb`, `clipboard`, `doctor`, `secret`, `tools`, `config`, `run`, `help`, …). Case-sensitive; unique within its file |
| `command` | yes | the guest command to execute. Never run by `doctor` |
| `args` | no | default argv prepended to the user's arguments unless the user passed the same flag. Not shell-split |
| `credentials` | no | credential names this tool **requests** (`anthropic`, `openai`, `opencode-static`, `copilot`, `antigravity`, or a service authorized in `credentials.yaml`). Requests, not grants |
| `tools` | no | other tools whose facets this launch inherits. Resolves in the same file only. Omitted means `[]`. See [Tool references](#tool-references-are-local-to-their-file) |
| `persist` | no | guest-`$HOME`-relative paths kept across runs under `<state>/persist/`. Absolute paths, `..` and overlapping entries are refused |
| `env` | no | guest environment variables for this tool only. Keys may not be empty, contain `=`/whitespace/control characters, start with `MSB_`, or be `HOME`/`USER`/`LOGNAME`; values are literal |
| `interactive_shell` | no | default `false`. When true, the user's arguments are joined into one `bash -c` command line (the shipped `shell` sets it) |
| `network_requests` | no | hostnames (or `HOST:PORT`) granted on a launch of this tool and inherited through `tools`. A declaration only; at most 64 |
| `ignore_egress` | no | exact hostnames whose **eligible** refusals (a DNS query or a TLS name; not plain HTTP) are recorded but not announced; never grants; inherited through `tools`; at most 64; a name may not also be in this tool's `network_requests` |
| `herdr_agent` | no | pane-agent hint for herdr, `[a-z0-9-]+`. Host-only public metadata, never inherited |
| `mounts` | no | **user tier only**: this tool's own mount selections, selected on a launch of the tool and of any tool that references it through `tools` |

### `[[sources]]`

Project config only, after all top-level keys.

| field | default | meaning |
|---|---|---|
| `name` | required | the alias used by `ALIAS:` references (`repo:pi`, `ALIAS:image`, `set:ALIAS:NAME`). A sourced file cannot itself declare `sources` |
| `path` | required | the file to read: absolute, `~/`-prefixed, or project-relative |
| `trust` | `false` | `true` reads the file through the strict path and exempts it from content pinning. A `trust = false` source is pinned; changed bytes stop the load until approved |
| `allow` | `false` | `true` adopts the source's top-level `image`, `mounts`, `[network]` and `default_tools`. `false` reads it inert: its tools and sets exist, its authority fields do nothing |

All four combinations are legal. `trust = false` without `allow` is the
narrowest: declarations exist, nothing is adopted, and every byte change needs
review (`agent-vm config diff` / `config approve`). Details:
[Writing the configuration](docs/operations/configuration.md#sources).

### `[network]`

| field | default | meaning |
|---|---|---|
| `allow_internet_egress` | `false` | public internet and DNS |
| `allow_lan` | `false` | private ranges: RFC1918, 100.64/10, fc00::/7 |
| `allow_host` | `false` | host loopback through `host.microsandbox.internal`, including the host resolver |
| `allow_egress` | `[]` | allowances: numeric or hostname entries, or `set:NAME`. Same grammar as `--allow-egress` |

Command-line booleans override persisted booleans; allowances are the union of
persisted and command-line entries, persisted first. Launches never write grants
back. See [Persisted grants](#persisted-grants-user-config).

### `[mount_sets]`

Each key is a set name; each value is an array of mount declarations or other
`set:NAME` references. Nothing is mounted until a launch selects the set.

```toml
[mount_sets]
agent = ["~/.agents", "~/.agents/skills:ro", "~/.config/github-app:ro"]
everything = ["set:agent", "~/reference:ro"]
```

### `[egress_sets]`

Each key is a set name; each value is an array of allowance entries (numeric,
hostname, or `set:NAME`). Nothing is granted until a launch references it.

```toml
[egress_sets]
corp = ["10.20.0.0/16", "registry.corp.example", "tcp://10.20.0.5:8443"]
```

### Full annotated example

```toml
# Top-level, optional: the boot image for every session (an OCI reference).
# In the project config only, "ALIAS:image" selects a sourced file's image.
image = "ghcr.io/gregwebs/agent-vm-standard:v0.1.3"

# Top-level, optional, PROJECT CONFIG ONLY: build this Dockerfile and boot the
# result instead of acquiring an image. Never together with `image`; see
# "The project config `dockerfile`".
# dockerfile = "docker/Dockerfile"

# Optional, and it must come before the first [[tools]] block: what `agent-vm
# shell` provisions automatically, and what a direct command gets once you write
# it. Every [[tools]] block below is already a launch verb. In the project config
# an entry may name its source explicitly: default_tools = ["repo:mytool"].
default_tools = ["mytool"]

# Optional, project config only: authorize which source a bare default_tools
# name resolves to when two of them declare it.
# use_tools = ["repo:mytool"]

# Optional top-level mounts are adopted from the verified user or project config,
# or an allowed source. They must come before the first table header:
# mounts = ["~/reference:ro", "~/scratch:/work/scratch:rw"]

# Optional [network] is adopted from the verified user or project config, or an
# allowed source:
# [network]
# allow_internet_egress = false
# allow_lan = true
# allow_host = false
# allow_egress = ["10.0.0.5", "api.example.com", "set:corp"]

# Project config only, and the top-level keys must come before the first table header:
# [[sources]]
# name = "home"
# path = "~/.config/agent-vm/config.toml"
# trust = true
# allow = true

[[tools]]
name = "mytool"                      # required; the `agent-vm <name>` verb
command = "mytool"                   # required; the guest command name
args = ["--flag"]                    # optional; default argv (array of strings)
credentials = ["openai"]             # optional; credential provider names
tools = ["claude"]                   # optional; tools to provision (same file, or name one)
persist = [".cache/mytool"]          # optional; guest-HOME-relative, kept under <state>/persist/
env = { VAR = "value" }              # optional; guest env pairs for this tool
interactive_shell = false            # optional; join tool arguments into `-c`
network_requests = ["api.example.com"] # optional; granted on launch with this tool's closure
ignore_egress = ["telemetry.example.com"] # optional; refused and recorded, never announced
herdr_agent = "mytool"               # optional; herdr pane label for a launch of this tool
```

A minimal file is one `[[tools]]` block:

```toml
[[tools]]
name = "claude"
command = "claude"
credentials = ["anthropic"]
```

### Field rules

- `image` is independent of the tools: a file that sets only `image` declares
  zero tools, so a launch here has only the `shell` fallback and `run`/`--`.
  Only OCI references are accepted in a config file; a local path is rejected
  (use `--image` for a local rootfs).
- `dockerfile` is a path string, project config only, and never with `image`.
  A missing, unreadable or refused Dockerfile makes the project config fail to
  load for *every* command that loads it: there is no fallback image. `config
  edit` still saves such a file and reports it as unloadable.
- `name` may not be `image`, `setup`, `msb`, `clipboard`, `doctor`, `secret`,
  `tools`, `config`, `_intercept-hook`, `run` or `help`. `pull` and `upgrade`
  are ordinary names.
- `credentials` is the **requirement** set. A name with a same-named
  `credentials.yaml` authorization follows that authorization's own `required`;
  a name that is neither built-in nor authorized refuses the launch (with
  `--allow-missing-credentials`, it is withheld). `anthropic` and `copilot`
  refuse a launch whose host login is unusable; `openai`, `opencode-static` and
  `antigravity` launch signed out or degraded.
- `tools` names tools, never providers, and named tools are *provisioned*, not
  *required*: a named tool's own `anthropic`/`copilot` bail is not inherited.
  Every reference resolves inside the declaring file. A name declared only in
  another tier is a hard error. `tools = ["shell"]` needs a local `shell`.
- `persist` entries that overlap — equal, or one an ancestor of the other — are
  a hard error, as is a path that collides with the project bind or a
  `--mount` under `$HOME`. Real content already at the guest path is moved into
  `<state>/persist/` on the first launch, never deleted. A directory-valued
  entry needs one `mkdir -p '<state>/persist/<path>'` on the host first; a
  file-valued entry is created by the guest. Leftover links from another tool
  are benign.
- `env` values are literal: no `$VAR` expansion, no shell splitting. agent-vm's
  own environment wins for `PATH`, `IS_SANDBOX` and `LANG`. `doctor` shows only
  the count, never the values.
- Unknown keys, wrong types, malformed TOML, unknown credential names,
  duplicate tool names in one file, invalid `tools`/`env`/`persist`/
  `network_requests`/`ignore_egress` entries, and one declaration that both
  requests and ignores a name are all hard errors. There is no silent fallback
  to the defaults.

### Tool authorization (the declaration is the verb)

A `[[tools]]` block **is** the authorization. Declaring it makes
`agent-vm <name>` a launch verb and activates every one of its fields:
`command`, `args`, `interactive_shell`, `env`, `persist`, `credentials`,
`tools`, `mounts`, `network_requests` and `ignore_egress`.

- **The bare name is resolved.** A project declaration wins it; otherwise the
  one user or sourced declaration does. Two files declaring one name leave the
  bare name in conflict, and `agent-vm <name>` then fails naming both
  candidates.
- **A user or sourced declaration is always reachable as `<alias>:<name>`**
  (`home:fetcher` for the user config, `repo:fetcher` for a source), whether or
  not it also wins the bare name. `:` may not appear in a tool name.
- **The bare `shell` route is reserved**: a project `shell` claims it, otherwise
  the shipped fallback does. A user or sourced `shell` is `home:shell` /
  `repo:shell`.
- **A shipped template is not a declaration.** Nothing compiled in is
  launchable, so a `default_tools` entry names a tool the declaring file must
  declare.

#### `default_tools`: the automatic grant

`default_tools = [...]` is a root-only list naming tools to provision
automatically. It is the one key that grants something no launch asked for:

- **`agent-vm shell` gets the effective closure** — the union of the project's
  list and each `allow = true` source's list (the user config is the implicit
  `home` source). Every facet folds over the same visited mask: credentials,
  requested names, `persist`, `mounts`, tool `env` and `network_requests`.
- **A direct command gets the authored list only**, and only when a readable
  config wrote the key. The shipped list never reaches a direct command.
- **A project entry resolves project-local first**, then through the source
  `use_tools` authorizes, then the one other file that declares the name;
  otherwise the entry is a config error naming both candidates. The user
  config's own list and a source's list resolve inside that file.
- **`use_mounts`/`use_egress` are the same authorization for a lookup.** They
  authorize which source answers a bare `set:NAME` in a mount list or
  `[network]`, in the project config **and** on
  `--mount`/`--allow-egress`. Unlike `use_tools`, they choose per reference
  rather than for a route: a set reference is a lookup any number of files may
  make.
- **A contributor must pass its own read.** A blocked contributor refuses the
  shell launch with its verdict rather than shrinking the grant.

`default_tools` is authority-bearing: its presence in your user config requires
the verified read, `default_tools = []` included.

#### Declared tools grant their own `network_requests`

`tool:NAME` is not an egress reference; `set:NAME` is the only one. A declared
tool's own requests become this launch's exact `tcp://HOST:PORT` hostname
allowances, with no second declaration:

```toml
[[tools]]
name = "fetcher"
command = "fetcher"
network_requests = ["api.example.com", "git.example.com:8443"]
```

`agent-vm fetcher` then grants exactly `tcp://api.example.com:443` and
`tcp://git.example.com:8443`, and says so, naming the tool that supplied each
name:

```text
==> Egress policy: allowing TLS to api.example.com on ports 443 (tool fetcher)
==> Egress policy: allowing TLS to git.example.com on ports 8443 (tool fetcher)
==> list: agent-vm access egress
```

The whole `tools` closure folds, each request becomes a pinning grant, and only
a declaration grants: a direct launch of the same program gets none of a tool's
facets. A host HTTP proxy cannot enforce hostname allowances, so such a launch
is refused before launch.

### Merge order and defaults

Every `[[tools]]` declaration is a launch verb; there is no list to author over
them. Verbs appear in declaration order: the user config's, then the project
config's, then each source's in `[[sources]]` order. A project declaration wins
the bare name; otherwise the one user or sourced declaration does. Two files
declaring one name leave the bare name in conflict, and
`agent-vm <alias>:<name>` remains the way to launch either.

Order, resolution rules and worked conflicts:
[configuration](docs/operations/configuration.md#merge-order-and-defaults).

### Tool references are local to their file

A `tools` reference resolves in the file that declares the tool, not in the
merged verb list. This is what keeps a repository from activating a tool your
user config owns: naming a tool in a project config cannot pull in a tool your
user config declares. Declare it (and its own references) in the project file.

Worked before/after example:
[configuration](docs/operations/configuration.md#tool-references-are-local-to-their-file).

### The `shell` fallback

When no retained definition claims the **bare** `shell` route — only a project
entry can claim it — the shipped `shell` template is appended, so a config that
omits or mistypes `shell` never leaves you without a login shell. A user or
sourced `shell` stays reachable as `home:shell` / `repo:shell` and claims no bare
route. The fallback runs `bash -c` with your arguments joined; its credential
links are described in
[configuration](docs/operations/configuration.md#the-shell-fallback).

### Generating your tool config

`agent-vm tools print` writes this release's starter definitions to stdout as
user-config TOML; `agent-vm tools print NAME...` writes only those blocks, in
the order given. The output comes from the binary, never a config file, so it
works with a broken or absent config and always matches the installed release.

```bash
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml   # new file
agent-vm tools print pi >> ~/.config/agent-vm/config.toml  # add blocks
```

`agy` is printed only by name:
`agent-vm tools print agy >> ~/.config/agent-vm/config.toml` (it needs an image
that ships it, e.g. `agent-vm-standard:local`). If your config already has an
`agy` block, edit it in place; appending a second block is a load error.

Appending carries `[[tools]]` blocks only; a `default_tools` line belongs above
every header, so edit it yourself. The complete mount-aware starter is in
[Mounts](docs/operations/mounts.md#complete-copyable-catalog), and
[configuration](docs/operations/configuration.md#generating-your-tool-config)
has the remaining rules.

### Errors and recovery

A config parse or validation error fails any launch verb with *that* error —
never clap's "unrecognized subcommand". `agent-vm doctor` still exits nonzero
but renders the failure inside `==> tool configuration`, naming the file and,
for a tool declaration, its tier and index, so sections that do not depend on
the config still print. `agent-vm --help` still exits 0 and lists the built-ins
with a note pointing at `doctor`. Diagnostics never echo argument or command
values; control characters in paths and names are escaped as `\xNN`.
`doctor --reset-msb-db` never reads config.

### The credentials file

`$HOME/.config/agent-vm/credentials.yaml` authorizes values for the credential
names a tool requests. It holds no secrets: the value comes from the keychain,
an environment variable, or SecretSpec. Editing the file **is** the
authorization.

```yaml
credentials:
  - service: my-service      # the name `credentials = [...]` requests
    required: true           # refuse the launch if the value is missing (default false)
    source: keychain         # keychain (default) | env | secretspec
    apiKey:
      name: MY_SERVICE_KEY   # the guest environment variable this owns
      sentinelEnv: true      # publish the literal `proxy-managed` instead of the value
      inject:
        - domain: api.my-service.example   # bare host means HTTPS 443
          header: x-api-key                # the exact request header
          format: "%s"                     # exactly one %s
        - domain: api-2.my-service.example:8443
          scheme: bearer                   # shorthand for authorization + "Bearer %s"
```

| field | meaning |
|---|---|
| `service` | names the authorization; equals the name a tool requests |
| `required` | `true` refuses the launch before boot when the value is missing or unreadable |
| `source` | where the value comes from: `keychain` (default), `env`, or `secretspec` |
| `apiKey.name` | the guest environment variable the credential owns |
| `apiKey.sentinelEnv` | `true` publishes `proxy-managed` instead of the value (`proxyManaged` is the Docker-compatible alias) |
| `apiKey.inject[]` | the exact origin and header the real value may occupy: `domain`, `header`, `format` (one `%s`), or `scheme: bearer` |
| `secretspec.executable` | absolute path to a SecretSpec 0.21+ binary |
| `secretspec.manifest` | absolute path to your SecretSpec manifest |
| `secretspec.profile` | your SecretSpec profile |
| `secretspec.scope` | optional SecretSpec scope |
| `secretspec.name` | the secret's name in the manifest (default `apiKey.name`) |
| `secretspec.reason` | optional SecretSpec audit reason |

The file must be a regular file, owned by you, not group/other-writable; group
or other *readable* only warns. Unknown fields are refused, and `permissions`,
`oauth` and `basic` are refused by name. `domain` is HTTPS on port 443 unless
it names a port; each `inject` entry authorizes only its own origin. Egress
still has to allow that origin. Details, including background capture and the
SecretSpec contract: [Credentials](docs/operations/credentials.md).

## Boot images

One image per session, chosen independently of the tool you launch.

### Selecting the boot image

First present source wins:

| source | how |
|---|---|
| launch build | `--dockerfile FILE`, which builds and boots (cannot be combined with `--image`) |
| command line | `--image REF` |
| environment | `AGENT_VM_IMAGE_TAG=REF` (an empty value counts as unset) |
| project config | top-level `image = "REF"`, `image = "ALIAS:image"` naming a source, or `dockerfile = "PATH"` — a launch build of that approved file; never both |
| fallback source | the `image` of the first `allow = true` source in `[[sources]]` order that declares one — by default the user config |
| default | this project's own default, else the host's retained digest, else the initial recommendation |

`setup` acquires the selection and verifies it boots — or, for a project
`dockerfile`, [builds it](docs/operations/boot-images.md#the-project-config-dockerfile);
`image pull` acquires it without booting. No launch builds an image or runs
Docker except an explicit `--dockerfile` launch build and an approved project
config `dockerfile`. A missing program in the image fails the launch with a
contract diagnostic and exit 127; agent-vm never installs software.

### Project-scoped approval of OCI image content

Every selected OCI image is approved once per project and platform, storing the
resolved digest in `$HOME/.config/agent-vm/projects/<project-id>/image-pins.json`.
A launch boots exactly the approved digest; a mutable tag is re-resolved only by
`image pull` (which prints the replacement) or an explicit selection. A damaged
store is a hard error, never "no approvals yet". Full lifecycle:
[Boot images](docs/operations/boot-images.md#project-scoped-approval-of-oci-image-content).

#### Project default boot images

Each project keeps its own default boot image once it has one, recorded with
its approvals. The host's retained default is only the *starting choice* when no
higher-precedence image source wins.

### Setting this project's boot image

```sh
agent-vm image set-default --image ghcr.io/owner/standard:release-2
```

`--image REF` is required and accepts an OCI tag or digest, not a local path. It
writes `image = "REF"` to this project's host-managed config, seeding the
default `home` source when that file is absent and keeping every other setting
and comment. It writes no approval: a reference already approved at different
content is refused rather than promising a boot it cannot deliver. Overrides,
approvals, other projects and running sessions are unchanged. A project that
declares `dockerfile` is refused before anything is acquired: its selection is a
build, not a reference.

### The retained default

The host's starting choice is the **retained default**: a digest you acquired
once, stored in `$HOME/.config/agent-vm/default-image.json`. A project with its
own default never reads it. `image show` names the source it used.

### Inspecting images

`agent-vm image show` prints the reference a launch here would select and where
it came from, offline. `agent-vm image pins` lists this project's approvals
across platforms with their roles (offline; it may disclose private
references). When the selection is this project's `dockerfile`, `image show`
adds a `Pin:` row — `approved sha256:…`, `pending …`, `not checked`, or
`not checked (overridden)`.

Examples and column meanings:
[Boot images](docs/operations/boot-images.md#inspecting-the-selected-boot-image)
and [Approved images](docs/operations/image-pins.md#inspecting-approved-images).

### Customizing and building images

Build user-owned software with an ordinary Dockerfile and select the result:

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

`--tag`/`-t` is required: a mutable OCI reference, not a digest or local path.
Context defaults to `.`; Docker owns `FROM`, multistage semantics and caching.
`--platform`, `--output`, `--load` and `--push` are usage errors. To import an
image you already have:

```sh
agent-vm image import --docker my-image:dev --tag my-image:dev
agent-vm image import --input ./image.tar --tag my-image:dev
```

### Explicit builds and archive import

`agent-vm build` is not a verb: builds and imports go through `agent-vm image`.
A configured tool may be named `build`, and `agent-vm build …` then launches it;
`image` is a reserved tool name. Driver limitations, archive formats and the
full build contract: [Boot images](docs/operations/boot-images.md#explicit-builds-and-archive-import).

### Launch builds (`--dockerfile`)

A launch build builds the Dockerfile with the context set to its parent
directory, publishes the result under an internal cache name and boots it,
without an approval pin.

- **No build options.** No `--build-arg`, `--build-context`, `--target`,
  `--builder`, `--no-cache`, `--progress` or `--pull`; use
  `agent-vm image build` (which accepts them) plus `--image`, or an ordinary
  `docker buildx build` you run yourself. Docker still honours `BUILDX_BUILDER`
  and `DOCKER_HOST` from your environment, so a builder
  chosen that way applies to every launch build you run.
- **No reusable name.** Use `image build --tag` for content you want to keep or
  prune deliberately. A Dockerfile in `$HOME` makes your whole home directory
  the build context; keep it in a project directory.

### The project config `dockerfile`

A project can declare its own launch build in its host-managed config:

```toml
# ~/.config/agent-vm/projects/<project-id>/config.toml
dockerfile = "docker/Dockerfile"
```

No other tier may declare it: the user config, every config source and the
built-in catalog refuse the key. It occupies the project `image` slot, so
declaring both is refused, and no mount or egress set may be named `dockerfile`.

Unlike a typed `--dockerfile`, this one **is** pinned: the file's exact bytes are
approved through the [source pin](docs/operations/configuration.md#reviewing-a-source-whose-digest-needs-approval)
surfaces, under the alias `:dockerfile` — `config diff :dockerfile`,
`config approve --expect :dockerfile=sha256:HEX`, or the launch prompt. A changed
or never-approved file stops an unattended launch. The pin covers the
Dockerfile's bytes only: the build context, `.dockerignore` and the `FROM` images
are not approved. Every launch builds the approved bytes from a private staged
copy passed as `-f`, so a later rewrite of the path cannot change what is built;
Docker therefore finds no per-Dockerfile `<name>.dockerignore` — put the rules in
the context root's `.dockerignore`. `--image`, `AGENT_VM_IMAGE_TAG` and a typed
`--dockerfile` all win without reading or changing the pin. `setup` builds and
verifies it, a bare `image pull` reports `launch build: nothing to pull`,
`image show` and `doctor` add a `Pin:` row, and `image set-default` refuses the
project.

Path rules, the full per-command table, the v2 store's downgrade refusal and the
accepted limits: [Boot images](docs/operations/boot-images.md#the-project-config-dockerfile).

### Upgrading from host-wide approvals

A host-wide `image-pins.json` (version 1), with no project attribution, is
refused: while it exists, OCI launches, `setup`, `image pull`, `image
set-default`, `image build` and `image import` fail. Two copy-paste shell blocks
upgrade it in place and roll it back:
[Approved images](docs/operations/image-pins.md#upgrading-from-host-wide-approvals).

### Boot image contract

Any selected image must satisfy this contract. agent-vm never installs
software, substitutes another image, or runs the guest command on the host, so
a breach is a launch failure naming the image and the missing piece.

- A Linux image for the host architecture (amd64 or arm64), bootable by the
  bundled runtime, with `/bin/sh` and the usual core utilities.
- The tool's `command` on the guest `PATH` (or at the configured path). agent-vm
  does not install it.
- A writable guest `$HOME` for the launch user and the state/project binds.
- No requirement on image identity or lineage: labels, `/etc/os-release` and
  package managers are not consulted.
- Optional capabilities are advertised by files, not by name: the Chrome
  DevTools marker (`/etc/agent-vm-capabilities/chrome-devtools-mcp`) or the
  `/usr/local/bin/agent-vm-chrome-mcp` wrapper, and OCI labels under
  `org.agent-vm.network-requests.` declaring the hosts the image's own software
  contacts.

The exact contract, including the guest API surface, is
[Boot images](docs/operations/boot-images.md#boot-image-contract).

### Image release cadence

The independent [image repository](https://github.com/gregwebs/agent-vm-images)
publishes `ghcr.io/gregwebs/agent-vm-standard` with Debian facilities and all
six agents. Image versions are independent of launcher versions. Build a
derived image for your own tools; directory names never activate composition.
See [Boot images](docs/operations/boot-images.md#image-release-cadence).

## Mounts

A mount declaration is `HOST[:GUEST][:MODE]...`:

- `GUEST` defaults to `HOST`; when given it must be absolute.
- `HOST` must be absolute. The shell expands `~`, so a quoted `~/ref` is
  refused.
- A directory binds writable (`:rw`) by default; a **regular file needs an
  explicit `:ro`**, and cannot be `:fork`ed.
- Modes: `ro`, `rw`, `fork`, `follow-links`, and repeatable `:exclude=REL`
  (fork-only). Conflicting tokens (`ro`+`rw`, `rw`+`follow-links`) are errors.
- `set:NAME` selects a `[mount_sets]` entry; `set:ALIAS:NAME` selects another
  declared file's set. The lookup is exact; a bare word is refused. A set
  reference takes no mode.
- `./REL` is a project-relative host path, accepted in config files only.
- `:fork` copies a directory once into project-scoped state; later launches
  reuse the copy without synchronizing either direction. Reset a fork by
  removing the exact directory printed at launch.
- `:follow-links` walks the host tree and binds each resolved directory target
  at its real absolute path, so links leaving `HOST` resolve in the guest. It
  implies `:ro`; a target outside `$HOME` is a hard error.
- A live bind that would expose a host Pi credential file is refused.

`--mount`, config `mounts`, a tool's `mounts` and nested sets all add up:
identical declarations merge, and different ones at the same guest path are
refused. Capacity depends on the host and the runtime's device model.

### Config mounts (user config)

Verified user and project configs, and `allow = true` sources, may declare
mounts for **every launch**; `--no-config-mounts` skips them:

```toml
# at the top of the file, before any [table] header
mounts = ["~/reference:ro", "~/scratch:/work/scratch:rw", "set:agent"]
```

### Named mount sets

A set is a named list of declarations in any config file a launch reads.
Declaring one mounts nothing; the defaults list, a tool's `mounts`, a nested
set entry, or `--mount set:NAME` selects it.

```toml
mounts = ["set:agent"]

[mount_sets]
agent = ["~/.agents/skills:ro", "~/.agents"]
```

Grammar, nesting and attribution:
[Mounts](docs/operations/mounts.md#named-mount-sets).

### Tool-specific config mounts

A **full** user `[[tools]]` definition may declare `mounts`. That list is a
selection source for a launch of that tool and of every tool that transitively
references it through `tools` — the direction decides which launches gain
access. It is not a patch on a shipped definition: declaring a tool at all
replaces the catalog.

### Host Pi credential files are never mounted

`~/.pi/agent/auth.json` and `~/.pi/agent/models.json` are never reachable from a
guest, even through a broader directory bind; a mount that would expose them is
refused. When `~/.pi` does not exist, the same routes produce an advisory
instead. Known gaps: [ADR-0020](docs/adr/0020-protect-host-pi-credential-files.md).

### agent-vm's config directory is never writable from the guest

`~/.config/agent-vm` holds `credentials.yaml`, which authorizes launch secrets,
and `config.toml` `[network]`, which authorizes egress. Every launch refuses
writable project, state, guest-home and extra binds that contain or are
contained by that directory, or that could become it. A guest must not be able
to plant authority for a later launch. Recovery and the exact checks:
[Mounts](docs/operations/mounts.md#agent-vms-config-directory-is-never-writable-from-the-guest).

## Credentials

**Sign in on the host, never inside the VM.** The guest holds only placeholder
tokens; the proxy swaps in the real host token on the way out. So
`claude login`, `codex login` and `gh auth login` are host commands. Running
`/login` inside the guest cannot work — the OAuth hook accepts only a refresh
grant carrying the placeholder, so an authorization-code exchange is rejected
and Claude Code reports a bare `OAuth error: Request failed with status code 400`.
An Anthropic launch with no usable host credential fails before boot.

`agent-vm doctor` shows what was found on the host, when the Claude token
expires, and which credentials reached the current project.

### What each verb gets

A launch captures, injects and proxies exactly the credentials its verb
**provisions**: its own `credentials`, those of every tool it names in `tools`
transitively, and — for the bare `shell` route — the effective `default_tools`
closure. `agent-vm codex` never captures your Anthropic token. A direct command
provisions nothing (except the authored `default_tools` grant).

### Credential-free agents (`pi`, `dsh`) and optional injection (`agy`)

`pi` and `dsh` declare no `credentials` on purpose: both are multi-provider
agents that enroll or configure providers inside the guest, so neither inherits
a provider's pre-boot bail. Sign in (or paste an API key) in the guest; it
persists per project.

`agy` declares `credentials = ["antigravity"]` in its shipped template. With a
host Pi Google login the template writes the placeholder for agy
(`--gemini_dir` points at the persistent state home in both modes, with file
token storage forced); whether Google accepts the Pi-issued bearer for agy is
the open live acceptance gate AC1/AC2 until receipted. With no host login it
still launches and guest sign-in works. An unsupported guest layout opts out
launch-wide by replacing `antigravity` in `credentials.yaml`, or by removing
agy's `credentials` when no other tool in the launch closure still provisions
Antigravity (see [credentials](docs/operations/credentials.md)).

### Storing your own secret values

`agent-vm secret` manages values **you** give agent-vm directly, in the host OS
credential store (macOS Keychain, Linux Secret Service) under
`dev.agent-vm.credentials`, separate from other tools' items:

```bash
printf '%s' "$KEY" | agent-vm secret set my-service   # or omit stdin for a prompt
agent-vm secret ls                                   # names and status, never values
agent-vm secret rm my-service
```

Names are 1–64 characters from `[a-zA-Z0-9._-]`, folded to lowercase. The value
is never an argument. Storing authorizes nothing by itself: an entry in
`credentials.yaml` must also name the exact origin and header, above.

### Reading the value from a host environment variable (`source: env`)

```yaml
credentials:
  - service: openai
    source: env
    apiKey:
      name: OPENAI_API_KEY          # host and guest variable names match
      sentinelEnv: true
      inject: [{domain: api.openai.com, scheme: bearer}]
```

A requested, authorized env source's value is captured once before any child of
that launch starts and removed from agent-vm's environment. Set-but-empty means
unset; rotation applies at the next launch. There is no keychain fallback. Names
agent-vm reads as its own configuration (`AGENT_VM_*`, `XDG_STATE_HOME`,
`XDG_CACHE_HOME`) are refused. Egress must still allow the origin.

### Reading the value from SecretSpec (`source: secretspec`)

```yaml
credentials:
  - service: deepseek
    source: secretspec
    secretspec:
      executable: /opt/homebrew/bin/secretspec       # absolute
      manifest: /Users/me/.config/agent-vm/secretspec.toml  # absolute
      profile: default
      scope: agent-vm                                # optional
      name: DEEPSEEK_API_KEY                         # optional, default apiKey.name
      reason: agent-vm launch                        # optional audit reason
    required: true
    apiKey:
      name: DEEPSEEK_API_KEY
      sentinelEnv: true
      inject: [{domain: api.deepseek.com, scheme: bearer}]
```

Requires SecretSpec 0.21+. agent-vm **only reads** values: no set, generate or
prompt. `provider` is not a field — the provider comes from your manifest.
Details: [Credentials](docs/operations/credentials.md#reading-the-value-from-secretspec-source-secretspec).

## Ports & egress

Guest egress is **denied by default**. Grants come from the egress flags, the
persisted `[network]` table, a declared tool's `network_requests`, an image's
labels, and `set:NAME` references. The runtime enforces them per destination;
refused attempts are recorded and answerable (`agent-vm access`). Allowances you
accept for this project are kept in
`$HOME/.config/agent-vm/projects/<project-id>/allowances.json`, bound to this
project's path — another project, including a copy or a moved checkout, never
inherits them.

### Persisted grants (user config)

Only `~/.config/agent-vm/config.toml` can carry persisted grants:

```toml
[network]
allow_lan = true
allow_egress = ["10.0.0.5", "api.example.com", "set:corp"]
```

| Launch options | internet | LAN | host | allowances |
|---|---|---|---|---|
| none | false | true (persisted grant) | false | `10.0.0.5/32`, TLS `api.example.com` (persisted grants) |
| `--allow-lan=false` | false | false (CLI) | false | same persisted allowances |
| `--allow-internet-egress --allow-egress 10.0.0.5/32 --allow-egress 192.168.1.0/24` | true (CLI) | true (persisted grant) | false | one `10.0.0.5/32` (both sources), TLS `api.example.com` (persisted grants), `192.168.1.0/24` (CLI) |

Each boolean is CLI → persisted grant → false. Allowances are the
persisted-first canonical union; flags never subtract persisted entries.
Launches never write grants back. A CLI `--allow-egress set:[ALIAS:]NAME`
resolves through the load's scope, so every file it reaches must pass its own
read; a bare name that reaches no file is refused.

The config must be a regular file, **not a symlink**, with one hard link, owned
by you and not group/other-writable; its immediate directory must be owned by
you and not group/other-writable. The same check covers `mounts`,
`mount_sets`, `egress_sets` and `default_tools`, because presence of an
authority field is what requires the verified read. A tools/image-only symlink
still works. Persisted hostname grants with a selected host HTTP proxy refuse
every launch; unset the proxy variables or remove the grant. The threat model,
trusted boundary and accepted gaps are
[ADR-0040](docs/adr/0040-persisted-user-network-authority.md).

### Numeric allowance grammar

| form | example | scope |
|---|---|---|
| IP or CIDR | `192.0.2.7`, `10.0.0.0/8`, `2001:db8::/32` | any transport/port |
| `tcp://` or `udp://` + IP/CIDR | `tcp://10.0.0.0/8`, `udp://2001:db8::/32` | selected transport, any port |
| IPv4 + `:PORT` | `tcp://192.0.2.7:443` | selected port |
| bracketed IP/CIDR + `:PORT` | `[2001:db8::7]:22`, `udp://[10.0.0.0/8]:53` | selected port |
| bracketed IP/CIDR without port | `[2001:db8::/32]` | any port |

Schemes are case-insensitive; there is no implicit port 443. Ports are
canonical decimal 1–65535. Bare IPv6 is an address, never an address-plus-port.
CIDRs accept signed/zero-padded lengths and IPv4 netmasks, and are
canonicalized to network boundaries. Numeric grants are address-wide: any
service sharing an allowed IP is reachable within the grant's scope. A CIDR
covering the sandbox gateway or link-local metadata reaches host loopback
services and metadata endpoints — `0.0.0.0/0` grants both.

### Hostname allowance grammar

A hostname allowance covers **TLS on intercepted ports only**: it authorizes one
exact name, verified by the TLS SNI and by the DNS answer the runtime cached.
Bare names cover every intercepted port (443 by default); `tcp://HOST:PORT`
adds that port to the whole launch's intercepted set, which widens every bare
name too. Plain HTTP to a hostname is not supported. A hostname allowance
cannot be enforced through a host HTTP proxy, so such a launch is refused. Details:
[Egress](docs/operations/egress.md#hostname-allowance-grammar).

### Egress references

`set:NAME` is the only egress reference. It grants the compiled closure of an
`[egress_sets]` entry — see below. The verified-read requirement, entry-level
attribution, the closure budget and the "declaring grants nothing" rule all
apply to it.

### Egress sets

A set is a list of allowances you write once and select by name, in any config
file the launch reads:

```toml
[egress_sets]
corp = ["10.20.0.0/16", "registry.corp.example", "set:base"]
```

```toml
[network]
allow_egress = ["set:corp"]
```

A sourced file resolves `set:NAME` inside itself; the project config and the
command line may name another file's set as `set:ALIAS:NAME`. Cycles, unknown
names and over-budget closures are config errors. Grants are attributed to the
first entry that supplies each destination. Full rules and notice examples:
[Egress](docs/operations/egress.md#egress-sets).

### DNS and launch behavior

| grants | DNS queries |
|---|---|
| none, numeric only, or LAN only | denied |
| host (with or without LAN/numeric) | host resolver authorized |
| internet (with any other grants) | queries authorized |
| hostname only | only the allowed hostnames resolve (each `Domain` rule authorizes its own lookups) |

Denied queries get NXDOMAIN when the runtime's forwarder is available; if host
DNS configuration cannot be read, they time out instead. With
`--allow-internet-egress`, private answers still get NXDOMAIN (rebind
protection) unless `--allow-lan` or a port-less local numeric allowance covers
them. `--allow-host` includes host-resolver queries.

### Tool network requests

Shipped Claude/Codex/OpenCode/Pi declare a
[scoped baseline](docs/default-tool-network-requests.md) for provider and
account-refresh paths. Each declared name becomes an exact `tcp://HOST:PORT`
grant on a launch of that tool, folded through the same `tools` closure;
launch and `doctor` print them. Nothing compiled in grants egress on its own.
Copilot is deliberately incomplete pending
[#340](https://github.com/gregwebs/agent-vm/issues/340); `dsh` and `shell`
declare no provider destination. `agy` declares the hosts of its in-guest
sign-in and backend (four names); when provisioned it uses optional host
Antigravity injection, with `www.googleapis.com` added to the credential's
substitution hosts per launch only when the launch's declared requests include
it.

Details and the notice examples:
[Egress](docs/operations/egress.md#tool-network-requests).

### Image network requests

An image can declare the hosts its own software contacts at runtime, in OCI
config labels under `org.agent-vm.network-requests.`, reported once and then as
changes. Details: [Egress](docs/operations/egress.md#image-network-requests).

### TLS client requirements

TLS interception is per-port and global: port 443 is intercepted whenever a
launch has credentials, any hostname allowance, or published ports, and each
`tcp://HOST:PORT` allowance adds that port for the whole launch. Clients that
pin certificates or ignore the launch's CA fail. Details:
[Egress](docs/operations/egress.md#tls-client-requirements).

### Seeing what a session may reach

`agent-vm access egress [--session ID]` shows what one running session's guest
may reach right now: configured authority, applied project allowances and
session allowances, as of the runtime's last confirmed revision. `agent-vm
access allowances` lists the records. Details:
[Egress](docs/operations/egress.md#seeing-what-a-session-may-reach).

### Seeing what a session ignores

`agent-vm access ignores [--session ID]` lists the destinations a running
launch **adopted** from `ignore_egress`, the project ignore store
(`SOURCE=project`, `ADOPTION=adopted`) or `access ignore` (`SOURCE=session`,
`ADOPTION=session`): one row per session, source and name, with the ports an
applied grant already covers marked `moot`. The project join is exact by
`record_id`: a store row the session did not adopt is `not adopted (next launch)`,
a store row removed while a session still holds it is `adopted (forgotten in
store; still in force)`, an unreadable store is `adopted (store unknown)`, and
an unconfigured store is `not applicable`. `agent-vm access ignore <ID>
[--project]` adds a session mark and, with `--project`, records it in
`~/.config/agent-vm/ignores.json` for every next launch of the project after the
launcher validates the row. `agent-vm access unignore <DESTINATION>` removes
both the session mark and the project record; `--project` removes only the
project record and `--session-only` only the session mark. None changes
effective egress, the assembled network policy or `allowances.json`. A damaged
or unreadable store is named once, not applied, and never rewritten. Without
`--session` the report covers the sessions it can observe, and says so: a launch
with neither a control socket nor a retained heartbeat is invisible, and a
partial discovery exits 1 rather than claiming a complete answer. Details:
[Refusals](docs/operations/refusals.md#seeing-what-a-running-session-ignored).

## Environment variables

All opt-in. A row that lists an accepted-value set is a boolean switch: the
value is parsed (trimmed, ASCII-case-insensitive) and only a listed value turns
the knob on, so a typo leaves it off. A row that stands in for a flag taking an
argument uses its value as-is. Everything else is presence-only: any value,
including empty, enables it.

| var | what |
|---|---|
| `RUST_LOG` | tracing filter; default `warn`. e.g. `RUST_LOG=agent_vm=debug` |
| `AGENT_VM_PROFILE` | print per-phase wall-time (create/run/stop/remove) |
| `AGENT_VM_DEBUG_CONFIG` | dump the SandboxConfig JSON before boot |
| `AGENT_VM_NO_CHROME_MCP` | disable Chrome MCP auto-configuration for a Chrome-capable image |
| `AGENT_VM_NO_ACCESS_PROMPT` | don't ask about refusals in the terminal (accepted: `1`/`true`/`yes`/`on` turns it off; `0`/`false`/`no`/`off` leaves it on. Any other value leaves it on and prints one launch warning) |
| `AGENT_VM_NO_NOTIFICATIONS` | don't post macOS notifications for refusals (accepted: `1`/`true`/`yes`/`on` turns them off; `0`/`false`/`no`/`off` leaves them on. Any other value leaves them on and prints one launch warning) |
| `AGENT_VM_NOTIFY_TERMINAL` | terminal a notification click opens: `terminal` (default), `ghostty`, `wezterm` or `alacritty`; any other value opens Terminal with one warning |
| `AGENT_VM_IMAGE_TAG` | override the OCI image (same as `--image`; outranks any config `image`; empty counts as unset) |
| `AGENT_VM_MEMORY_GIB` / `AGENT_VM_CPUS` | same as `--memory` / `--cpus`; an invalid value is refused without being shown |
| `AGENT_VM_ROOT_DISK_GIB` | same as `--root-disk`; an invalid value is refused without being shown |
| `AGENT_VM_ROOT` | same as `--root` (accepted: `1`/`true`/`yes`/`on`) |
| `AGENT_VM_SHARE_MSB_CACHE` | share only the OCI image cache with other `msb` installs (accepted: `1`/`true`/`yes`/`on`). See [Troubleshooting](docs/operations/troubleshooting.md#shared-microsandbox-image-cache) |
| `AGENT_VM_MSB_CACHE_DIR` | point the image cache at another directory (with the shared-cache opt-in) |
| `AGENT_VM_STATE_DIR` | agent-vm's state root; must be absolute (`~/.local/state/agent-vm` by default) |

`AGENT_VM_BASE_IMAGE`, `AGENT_VM_LAYER` and `AGENT_VM_YES` are not read at all.

## Project hook

If the project root contains an executable `.agent-vm.runtime.sh`, the launcher
sources it inside the guest before exec'ing the agent or a
[direct command](#direct-commands). Use it for `npm install`, env exports or a
dev-server start. A non-zero exit aborts the launch and the program does not
run. Its exports affect the effective `PATH`, so a hook can add a project bin
directory that a direct command then resolves.

## Clipboard

```
agent-vm clipboard put "some text"    # or: ... | agent-vm clipboard put
agent-vm clipboard get
```

Run both from the project directory — the clipboard is per-project. It is a
plain file, `clipboard.txt` in the project's state dir, bind-mounted into the
guest at `/agent-vm-state/clipboard.txt`, so the in-guest agent can read and
write that path directly. `--sys` also exchanges with the host's system
clipboard (`xclip`, `wl-copy`/`wl-paste`, or `pbcopy`/`pbpaste`); without it the
command is pure stdin/stdout and works headless.

## Token usage across host and sandbox

`ccusage` only sees the session history under `~/.claude`, so it misses what an
agent did inside a sandbox. `bin/agent-vm-ccusage` unions the host history with
every per-project agent-vm session directory:

```
bin/agent-vm-ccusage            # extra args are forwarded to ccusage
```

It runs `npx -y ccusage@latest`, so it needs Node and network on first use. It
finds session directories under the same state root the launcher uses, and
skips a directory whose path contains a comma (with a warning), because
`CLAUDE_CONFIG_DIR` is comma-separated.

## Chrome DevTools MCP

The default boot image does not include Chromium. An image that provides the
**[Chrome DevTools capability](#boot-image-contract)** — Chromium plus the
`/etc/agent-vm-capabilities/chrome-devtools-mcp` marker or the
`/usr/local/bin/agent-vm-chrome-mcp` wrapper — gets the launcher's owned
`mcpServers.chrome-devtools` entry; any other image boots normally with the
entry removed. The
[`chrome-devtools` example](https://github.com/gregwebs/agent-vm-images/tree/main/examples/layers/chrome-devtools)
builds one `FROM` the default image. `AGENT_VM_NO_CHROME_MCP=1` removes the
automatic entry but leaves Chromium available for manual use.

## Refusals

When the runtime refuses a guest's egress attempt it records why: the site that
decided, the policy, the protocol, the destination and any name the guest
supplied. `agent-vm access` lists those refusals for the current project, live
and from the project log (`--session ID` narrows to one session; `--all`
includes entries older than 24 hours). `access allow <ID> [--project]` allows
one destination for that session, and for the project from then on with
`--project`; `access revoke <DESTINATION>` removes an allowance. `access ignores`
lists what running sessions ignore, before any refusal exists. `access ignore
<ID> [--project]` suppresses one refused destination's announcements for this
session and, with `--project`, records it in the project ignore store for every
next launch; `access unignore <DESTINATION> [--project|--session-only]` removes
the session mark and/or project record. Declared ignores report their config file
path; an ignore never changes effective egress, and an outcome that could not be
confirmed says so and advises a fresh re-run.

A direct command launched on a terminal is asked about each refusal in place;
elsewhere the launch prints the refusal and exits. On macOS a refusal can also
arrive as a Notification Center banner. Details:
[Refusals](docs/operations/refusals.md).

## Troubleshooting

- **`Request blocked by secret policy` / `secret_policy_denied` /
  `Failed to authenticate. API Error: 403`** — the sandbox refused a placeholder
  its secret cannot serve: the destination is not covered or verified, or the
  real value could not be read. Signing in inside the sandbox will not fix it.
  Run `agent-vm access` outside the sandbox: the `credential refusal` row names
  the credential, where it was sent, and why it could not be served.
- **Could not find its bundled `msb` binary after copying** — copy the whole
  bundle (`bin/agent-vm`, `bin/msb`, `lib/libkrunfw.5.dylib` on macOS), or build
  the opt-in single binary with `./script/build/macos.sh --single-binary`.
  Symlinking `agent-vm` to a complete bundle is supported.
- **Could not unpack its embedded `msb` runtime** — make the cache writable, or
  set `XDG_CACHE_HOME` to an absolute writable directory. The default is
  `~/.cache/agent-vm/runtime/<id>/`.
- **Does not match the runtime embedded** — remove only the runtime directory
  named by the diagnostic and retry; do not re-sign the extracted `msb`.
- **Config-directory exposure / "launch authority"** — run from a project, not
  `$HOME`; use `:ro` or a narrower mount. Move `AGENT_VM_STATE_DIR` outside the
  authority lookup route if a state bind exposes it.
- **"Moving the state root"** — when the state root sits inside the project (or a
  writable mount), the message names `<hash>.sessions`. Move it once; see
  [Moving the state root](docs/operations/troubleshooting.md#moving-the-state-root).
- **"reached through a symbolic link" / "group- or other-writable" / "has …
  hard links"** — the file that carries authority is not verifiably yours.
  Review its `[network]`, `mounts`, `mount_sets`, `egress_sets` and
  `network_requests` before replacing a link, `chmod go-w`-ing it, or removing
  the other hard links (`find "$HOME" -xdev -samefile <file>`).
- **`RegisterNetDevice(IrqsExhausted)` at boot** — device capacity is host and
  runtime dependent. Drop a `--mount` to recover; `--cpus 1` frees the CPU
  resizing device.
- **`handshake read id_offset: timed out`** — the VM needs more memory than is
  available. A fresh launch always boots with 512 MiB whatever `--memory` says,
  so raising it does not fix a startup shortage; free host memory.
- **GitHub 403 from the proxy** — the repo is not in the launch allow-list.
  Approve it with `agent-vm config repos approve --expect OWNER/REPO`, pass
  `--repo` for a single launch, or pass `--no-git`.
- **Undecided-repository refusal** — the repo has no approval or decline
  decision. Approve it with
  `agent-vm config repos approve --expect OWNER/REPO`, decline it with
  `agent-vm config repos decline --expect OWNER/REPO`, or pass `--no-git` to
  skip detection (optionally with `--repo OWNER/REPO`).

### Checking what agent-vm can see

`agent-vm doctor` prints the resolved tier paths and verb list, the image
selection, host credentials (including the Claude token's expiry), the
project's state and mount paths, and the microsandbox state. Every section
prints even when the config is broken; the failure appears in its own section
naming the file. Diagnostics never echo argument, command or env values. Exit
status is 0 when nothing is wrong and 1 when a section reports a problem;
`--reset-msb-db` is the one repair action. Full report reference:
[Troubleshooting](docs/operations/troubleshooting.md#checking-what-agent-vm-can-see).

Long form: [Troubleshooting and host integration](docs/operations/troubleshooting.md),
which covers `doctor`'s report, the microsandbox image cache, recovering a
forward-migrated `msb.db`, and `--root`.

## Where to read more

| page | contents |
|---|---|
| [Boot images](docs/operations/boot-images.md) | selection, approvals, defaults, inspection, builds, the full contract |
| [Approved images and the pin store](docs/operations/image-pins.md) | `image pins` output and the version-1 upgrade and rollback |
| [Writing the configuration](docs/operations/configuration.md) | sources, `config edit`, merge order |
| [Mounts](docs/operations/mounts.md) | every-launch mounts, sets, tool mounts, protected host paths |
| [Credentials and secrets](docs/operations/credentials.md) | provisioning, keychain values, SecretSpec |
| [Egress](docs/operations/egress.md) | allowance grammar, effective egress, interception |
| [Refusals](docs/operations/refusals.md) | `access`, answering in the terminal, notifications |
| [Direct commands](docs/operations/direct-commands.md) | a guest executable with no catalog entry |
| [Resource commitment](docs/operations/resources.md) | how memory and CPU follow the guest |
| [Troubleshooting and host integration](docs/operations/troubleshooting.md) | `doctor`, cache, database, guest user |
