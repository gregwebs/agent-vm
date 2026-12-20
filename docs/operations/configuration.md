# Configuration

`agent-vm` loads configuration from host-managed TOML files under `$HOME/.config/agent-vm/`. Repository files are never loaded automatically.

## Config files and tiers

| Tier | Path | Notes |
|---|---|---|
| User | `$HOME/.config/agent-vm/config.toml` | Implicitly sourced as `home` (`trust = true, allow = true`) when a project config omits `[[sources]]` |
| Project | `$HOME/.config/agent-vm/projects/<project-id>/config.toml` | Managed with `agent-vm config edit`; `<project-id>` is the SHA-256 hex digest of the canonical project path |
| Sources | Paths declared in project `[[sources]]` | May point to shared files or an in-repo `./config/agent-vm.toml` |

Files that grant authority (the project config, `trust = true` sources, and any user config declaring `[network]`, `mounts`, `mount_sets`, `egress_sets`, or `default_tools`) must be regular files with a single hard link, owned by you, not writable by group or others, and not reached through a symlink.

## Managing project config (`agent-vm config`)

All `agent-vm config` subcommands run offline without `msb` or a VM, and work even when the current config is broken or has unapproved pins.

| Command | Purpose |
|---|---|
| `agent-vm config show` | Print the effective configuration, sources, image, mounts, and egress |
| `agent-vm config diff [SOURCE...]` | Print unapproved changes in pinned sources, `:dockerfile`, or `:runtime-hook` (exit `0` unchanged, `1` changed, `2` error) |
| `agent-vm config approve` | Interactively review and approve pending sources, `:dockerfile`, or `:runtime-hook` |
| `agent-vm config approve --expect SOURCE=sha256:HEX ...` | Non-interactively approve exact digests printed by `config diff` (every declared pinned file must be named once) |
| `agent-vm config edit` | Edit this project's `config.toml` in `$VISUAL`, `$EDITOR`, or `vi`, validate, save, and review pending pins |
| `agent-vm config rm` | Delete this project's `config.toml` and revoke its content pins (leaves image approvals, `allowances.json`, and `github-repos.json` intact) |
| `agent-vm config repos [show \| approve \| decline \| revoke]` | Inspect, approve, decline, or revoke host GitHub repository decisions for this project |

### GitHub repository decisions

`config repos show` lists approved and declined repositories with timestamps and detected provenance, plus undecided candidates. `config repos approve --expect OWNER/REPO` records approvals and overrides a decline; `config repos decline --expect OWNER/REPO` records declines without a terminal; `config repos revoke OWNER/REPO` clears either decision so the repository is undecided again, and `revoke --all` unlinks `github-repos.json`.

When every detected repository is approved or declined, a launch proceeds with credentials only for approved repositories. If any repository is undecided, a foreground launch opens the shared selector: **Enter** approves the current row and advances, **Down** declines it and advances, **Up** returns to an earlier row, and `a`/`all` or `n`/`none` plus Enter decide every row. A summary asks for confirmation before writing both sets in one atomic write under `github-repos.lock`; declining the summary, EOF, Ctrl-C, or invalid input writes nothing and starts no VM. Later launches are silent about declined repositories. `github-repos.json` is store version 2; an older version is refused without migration (move the file aside to start over).

### Editing with `agent-vm config edit`

`config edit` opens a private temporary copy in `$VISUAL`, `$EDITOR`, or `vi` (split as arguments without a shell; wrap complex commands in a script). If the file has syntax or schema errors, nothing is saved and the temporary copy's path is printed so your edits are not lost. If the file saves cleanly but fails full resolution (for example a missing source), the saved config remains live and `config edit` exits 1 with the diagnostic.

## Sources and content pinning (`[[sources]]`)

Declare sources only in the project config, after all top-level keys:

```toml
image = "repo:image"

[[sources]]
name = "home"
path = "~/.config/agent-vm/config.toml"
trust = true
allow = true

[[sources]]
name = "repo"
path = "./config/agent-vm.toml"
trust = false
allow = false
```

- **`name`:** Alias used in qualified names (`repo:pi`, `repo:image`, `set:repo:NAME`).
- **`path`:** Absolute, `~/`, or project-relative path. Sourced files cannot declare their own `[[sources]]`.
- **`trust` (default `false`):**
  - `trust = false`: Content-pinned by SHA-256 before parsing. Any byte change stops launches until reviewed and approved with `agent-vm config diff` and `agent-vm config approve` (or interactively on a foreground launch). Keep secrets out of pinned sources because their text is shown in review diffs.
  - `trust = true`: Skips content pinning, requires strict ownership/permission verification, and must live outside the project repository.
- **`allow` (default `false`):**
  - `allow = true`: Adopts the source's top-level `image`, `mounts`, `[network]`, and `default_tools`.
  - `allow = false`: Leaves those top-level keys inert while still making its `[[tools]]` launchable and its `[mount_sets]`/`[egress_sets]` selectable by name.

### Using an in-repo `config/agent-vm.toml`

1. Review `./config/agent-vm.toml` before enabling it.
2. Run `agent-vm config edit` in the project directory and add a `[[sources]]` entry with `name = "repo"`, `path = "./config/agent-vm.toml"`, `trust = false`, `allow = false`.
3. Approve the review prompt (or run `agent-vm config approve`).
4. Run `agent-vm doctor` to confirm the verbs are available.

## Project runtime hook (`runtime_hook`)

The fixed repository file `<project>/.agent-vm.runtime.sh` is ignored unless the host-managed project config opts in with a root `runtime_hook = true` (default `false`). User configs, trusted/untrusted sources, built-in defaults, and inside-table placements refuse the key. Adding `runtime_hook` to the top-level fields also reserves it as a mount/egress set name.

- **Fixed path and read rules.** The hook is read through the confined untrusted route walker with the final symlink refused, bounded to 16 KiB (charged to the shared source-byte budget), valid UTF-8, no NUL byte, and never the same inode as the project config. When enabled, a lexical collision with any declared `[[sources]]` path or the project `dockerfile` is a config error.
- **Content pin `:runtime-hook`.** The exact bytes are approved per project in the source pin store under the purpose-qualified `:runtime-hook` alias; approvals never share with a same-path `[[sources]]` entry or `:dockerfile`. Review/approve uses the same UX as other pins: `agent-vm config diff :runtime-hook`, `agent-vm config approve`, `--expect :runtime-hook=sha256:HEX`, and the interactive foreground launch gate. `--expect` must name every present declared pinned file, including `:runtime-hook` when enabled and present. An enabled-but-absent file is not pinned or declared; naming `:runtime-hook` explicitly reports that the enabled file is absent.
- **Reviewed snapshots.** Like sources and the Dockerfile, runtime-hook approvals store the exact approved bytes in a pin snapshot for review, and changed hooks review against that baseline. Review prints the exact hook text on the terminal; do not put secrets in `.agent-vm.runtime.sh`.
- **Guest execution.** Approved bytes travel to the guest bootstrap and are written to a private `/tmp/.agent-vm-runtime-hook.<pid>` file (`umask 077`, noclobber, pre-existing/non-regular/unowned temp path refused before sourcing), sourced from the project directory, and removed afterward through a pre-captured `rm` path with an `EXIT` trap covering hook `exit`/early shell exit (bash 5 keeps pre-#804 `set -e`-in-`cd && .` behavior). Exports, `cd`, and `PATH` persist; a non-zero hook status aborts with `.agent-vm.runtime.sh failed (exit $RC)`. Because the repository path is never sourced, `BASH_SOURCE[0]` and source-line diagnostics name the temp file, and sibling repository files are not pinned. With opt-in absent/false, the bootstrap contains no hook block and the hook never runs.
- **Pin store schema v3.** New writes are schema v3; v1/v2 manifests remain readable (v2 cannot contain `runtime_hook` records). Older binaries report v3 as a newer store and refuse to read, replace, or remove it. `config rm` resets all pin records, including runtime-hook approvals and their snapshots.

## Verb resolution, merge order, and file-local references

Every `[[tools]]` block in every loaded file is a launch verb:

- **Bare name (`agent-vm <name>`):** A project declaration wins. Otherwise, if exactly one user or sourced file declares `<name>`, it wins the bare name. If two files declare `<name>`, bare `agent-vm <name>` fails and names both candidates.
- **Qualified name (`agent-vm <alias>:<name>`):** User and sourced tools are always launchable with their alias (for example `home:pi` or `repo:pi`), even when another file owns the bare name.
- **Bare `shell`:** Only a project `shell` claims the bare `agent-vm shell` route. Otherwise `agent-vm` supplies a built-in `bash -c` fallback that receives the effective `default_tools` closure. A user or sourced `shell` is reachable as `home:shell` or `<alias>:shell`.
- **File-local `tools = [...]` references:** A tool's `tools` list resolves only within the **same file** that declares it. This prevents a sourced repo config from pulling in tools defined in your user config. Declare any referenced tools in the same file.
- **Disambiguating defaults and sets:** Use `use_tools`, `use_mounts`, and `use_egress` in the project config (for example `use_tools = ["repo:pi"]`) to pick which source answers a bare name in `default_tools` or `set:NAME` when multiple files define it.

## Generating a starter config (`agent-vm tools print`)

`agent-vm tools print` outputs the built-in tool templates as TOML:

```bash
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml      # new file
agent-vm tools print pi >> ~/.config/agent-vm/config.toml  # append one tool
agent-vm tools print agy >> ~/.config/agent-vm/config.toml # opt-in tool
```

`tools print` reads only the compiled-in templates, so it works even when your current config is missing or broken. Remember that `default_tools = [...]` belongs at the top of the file before the first `[table]` or `[[tools]]` header, and duplicate tool names in one file are errors.
