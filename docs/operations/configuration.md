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
| `agent-vm config diff [SOURCE...]` | Print unapproved changes in pinned sources or `:dockerfile` (exit `0` unchanged, `1` changed, `2` error) |
| `agent-vm config approve` | Interactively review and approve pending sources or `:dockerfile` |
| `agent-vm config approve --expect SOURCE=sha256:HEX ...` | Non-interactively approve exact digests printed by `config diff` (every declared pinned file must be named once) |
| `agent-vm config edit` | Edit this project's `config.toml` in `$VISUAL`, `$EDITOR`, or `vi`, validate, save, and review pending pins |
| `agent-vm config rm` | Delete this project's `config.toml` and revoke its content pins (leaves image approvals, `allowances.json`, and `github-repos.json` intact) |
| `agent-vm config repos [show \| approve \| decline \| revoke]` | Inspect, approve, decline, or revoke host GitHub repository decisions for this project |

### GitHub repository decisions

`config repos show` lists approved and declined repositories with timestamps and detected provenance, plus undecided candidates. `config repos approve --expect OWNER/REPO` records approvals and overrides a decline; `config repos decline --expect OWNER/REPO` records declines without a terminal; `config repos revoke OWNER/REPO` clears either decision so the repository is undecided again, and `revoke --all` unlinks `github-repos.json`.

When every detected repository is approved or declined, a launch proceeds with credentials only for approved repositories. If any repository is undecided, a foreground launch opens the shared selector with pending repositories and a final `Done — confirm and finish` row redrawn in place. Long lists scroll to keep the cursor and Done visible; if the row count is unknown, the full list renders. **Up**/**Down** move the cursor, **Tab**/**Space**/**Enter** toggles the current mark, `a`/`A` marks all, `n`/`N` clears all, and **Enter** on Done approves marked repositories and declines unmarked ones immediately with no `[y/N]` summary confirmation. The summary prints both sets for the record and both are written in one atomic write under `github-repos.lock`; Esc, Ctrl-C, Ctrl-D/EOF, read errors, a narrow or unknown-width terminal, or a one-row terminal write nothing and start no VM; resizing the terminal width aborts the selector without redrawing. Unsupported keys are ignored. When the terminal supports bracketed paste, pasted content cannot mark or finish, and Enter on Done is refused when input was queued before the key read or remains queued after it. Untrusted provenance is ASCII-escaped and clipped to fit `cols - 1`. Later launches are silent about declined repositories. `github-repos.json` is store version 2; an older version is refused without migration (move the file aside to start over).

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
