# Host mounts and config sharing

`agent-vm` bind-mounts your project working directory at its host path and keeps per-project state under `/agent-vm-state`. You can add extra host paths via `--mount`, config files, or automatic linked Git worktree mounts.

## Linked Git worktree mounts (`--git-mount`)

When the launch directory is the root of a linked Git worktree (`git worktree add`), `agent-vm` automatically mounts the worktree's shared and per-worktree Git metadata so `git log`, `git diff`, and `git status` work inside the guest without exposing the main checkout's source tree.

| Mode | Behavior |
|---|---|
| `--git-mount=ro` (default) | Mounts Git metadata read-only; no prompt required |
| `--git-mount=rw` | Mounts Git metadata writable for this launch only (guest can commit and modify shared refs, config, and hooks) |
| `--git-mount=off` | Skips worktree discovery completely |

- Applies only when launching from the worktree root (not subdirectories, submodules, or `--separate-git-dir`).
- Independent of `--no-git` and `--no-config-mounts`; does not add repositories to the GitHub allow-list.
- Broken worktree metadata fails before boot with a `git worktree repair` hint; pass `--git-mount=off` to bypass discovery.
- `ro` protects only the automatic bind itself, not other writable routes to the same directory. If you already mount the metadata directory `:rw`, pass `--git-mount=rw` (or `--git-mount=off`) to avoid a mode conflict.

## Files in your project that run on the host

**A guest can write code that later runs on your host, outside the VM.** An ordinary checkout is mounted read-write, `.git` included:

- `.git/hooks/*` run when you commit, check out, merge, or push.
- `.git/config` keys such as `core.fsmonitor`, `core.hooksPath`, `core.pager`, aliases, and filters run commands. `core.fsmonitor` runs on `git status`, which many shell prompts and editors run for you.
- Other project files run when you use them: `Makefile`, `.envrc`, `package.json` scripts, `build.rs`, hook-manager directories such as `.husky/`, editor tasks.

```mermaid
flowchart LR
    guest[Guest session] -->|writes| project[Project directory]
    project -->|git, make, direnv, ...| host[Runs on the host as you]
```

When a session ends, `agent-vm` prints a warning that names each file added, changed, or removed under `.git/hooks`, and in `.git/config`, `.git/config.worktree`, and `.git/commondir`; it checks the same files of submodules (`.git/modules/`) and added worktrees (`.git/worktrees/`), and reports a replaced `.git`. **This detects a change; it does not prevent one, and it can come too late.** If Git ran in the project on the host during the session, it may already have run a planted command. Editors and shell prompts often run `git status` in the background.

- **During a session:** do not run Git on the host in that project, and close editors and shell prompts that do. To avoid the risk, give the agent a separate clone and bring its work back through your Git server.
- **After a warning:** review the named files with a pager, not in an editor that runs Git, before you use Git there again. If you did not make the change and Git may have run, treat it as code that ran as you.

Preventing the change is tracked in [#1010](https://github.com/gregwebs/agent-vm/issues/1010).

It also names a `HEAD` file added, changed, or removed at the project root. If `.git` is missing or broken, Git takes the project directory itself for a repository and runs commands from a `config` and `hooks/` there; that needs this `HEAD`. Delete a new one unless you expect it.

The warning covers only what is listed above:

- Not the other project files, including the targets of symlinked hooks, a directory that `.git/hooks` links to, a `core.hooksPath` directory, and files that `.git/config` includes or names as commands (`core.fsmonitor`, filters). Review those as you review any code from the guest.
- Not the Git directory behind a `.git` that is a file or was already a symlink; only a change of the file or target is reported. This includes a `.git` file that points to a directory inside the project.
- Not repositories below the project root or in a `--mount`, including a submodule's own `.git` file.
- Not the shared metadata of a linked worktree when it is writable (`--git-mount=rw`, or inside the project). Review its `hooks` and `config` yourself.
- Not before the session ends, and not if the launcher itself is killed.
- It does not say who made the change: your own `git remote add` during the session is reported too.

`not checked` means a file was unreadable, the watched files total more than 16 MiB, or the directories listed (hooks, submodules, worktrees) hold more than 1024 entries or go more than 8 levels deep.

If `agent-vm` cannot confirm that the sandbox stopped, it says that Git hooks and config could not be conclusively checked: the guest may still change them.

## Mount syntax and modes

Pass `--mount HOST[:GUEST][:MODE]...` or `--mount set:[ALIAS:]NAME` before the tool verb:

| Form | Behavior |
|---|---|
| `HOST[:GUEST]` or `:rw` | Writable live directory bind (default for directories) |
| `:ro` | Read-only live bind (directory or regular file) |
| `:follow-links` | Read-only walk that binds each resolved symlink target directory (must stay inside `$HOME`) |
| `:fork` | Copies a directory once into project state; later launches reuse the copy with no host sync |
| `:fork:follow-links` | Same as `:fork`, materializing symlink targets into the copy |
| `:exclude=REL` | Fork-only (repeatable); omits a relative path during the initial copy |
| `set:[ALIAS:]NAME` | Selects a `[mount_sets]` entry (takes no mode suffix) |

Rules:

- `HOST` and `GUEST` must be absolute on `--mount` (`GUEST` defaults to `HOST`). Config files also accept `~/` in both paths and project-relative `./` paths for `HOST`.
- Regular files must be `:ro` and cannot be `:fork`ed.
- Equivalent mounts merge automatically; conflicting mounts at the same guest path fail before boot.
- Forks omit sockets, FIFOs, and device nodes with a notice. To reset a fork, stop sessions using it, delete the fork directory printed at launch, and relaunch.

## Config mounts, sets, and tool mounts

Declare automatic mounts in the user config, project config, or an `allow = true` source:

```toml
# Top-level defaults apply to every launch (skip with --no-config-mounts)
mounts = ["~/reference:ro", "set:agent"]

[mount_sets]
agent = ["~/.agents:ro", "~/.agents/skills:ro"]

[[tools]]
name = "claude"
command = "claude"
mounts = ["set:agent"]
```

- Declaring a `[mount_sets]` entry mounts nothing until selected by `mounts`, a tool's `mounts`, another set, or `--mount set:NAME`.
- A tool's `mounts` apply when launching that tool or any tool that references it through `tools` (and bare `shell` inherits mounts from `default_tools`).
- Pass `--no-config-mounts` to skip all automatic config and tool mounts for one launch while keeping explicit `--mount` flags.

### Complete copyable catalog

This starter config keeps every shipped tool definition and adds an `agent` mount set plus a `~/.pi:fork` for Pi. Create the referenced paths (`~/.agents/skills`, `~/.pi`) or remove entries you do not use. Note that mounting a directory `:ro` exposes its contents to the guest; all host credential files are automatically omitted from any `:fork` copy (including `~/.pi:fork`).

<!-- tool-mount-catalog -->
```toml
# ~/.config/agent-vm/config.toml — complete starter tool catalog.
# Optional every-launch defaults go here, BEFORE any header:
default_tools = ["dsh", "pi", "codex", "opencode", "claude", "copilot"]
# mounts = ["~/reference:ro"]

[mount_sets]
agent = ["~/.agents:ro", "~/.agents/skills:ro"]

[[tools]]
name = "dsh"
command = "dsh"
args = ["web"]
persist = [".dsh"]
mounts = ["set:agent"]

[[tools]]
name = "pi"
network_requests = ["cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "daily-cloudcode-pa.sandbox.googleapis.com", "oauth2.googleapis.com", "pi.dev"]
herdr_agent = "pi"
command = "pi"
args = []
tools = ["claude", "codex"]
credentials = ["antigravity"]
persist = []
mounts = ["set:agent", "~/.pi:fork"]

[[tools]]
name = "codex"
network_requests = ["api.openai.com", "auth.openai.com", "chatgpt.com"]
herdr_agent = "codex"
command = "codex"
args = []
credentials = ["openai"]
persist = []
env = { CODEX_HOME = "/agent-vm-state/codex" }
mounts = ["set:agent"]

[[tools]]
name = "opencode"
network_requests = ["api.openai.com", "auth.openai.com", "chatgpt.com", "models.opencode.ai"]
herdr_agent = "opencode"
command = "opencode"
args = []
credentials = ["openai", "opencode-static"]
persist = []
mounts = ["set:agent"]

[[tools]]
name = "claude"
network_requests = ["api.anthropic.com", "mcp-proxy.anthropic.com", "platform.claude.com"]
herdr_agent = "claude"
command = "claude"
args = ["--dangerously-skip-permissions"]
credentials = ["anthropic"]
persist = []
mounts = ["set:agent"]

[[tools]]
name = "copilot"
herdr_agent = "copilot"
command = "copilot"
args = ["--allow-all-tools"]
credentials = ["copilot"]
persist = []
mounts = ["set:agent"]

[[tools]]
name = "shell"
command = "bash"
args = ["-O", "histappend"]
persist = []
interactive_shell = true
# tools omitted deliberately: `default_tools` above grants the agents' mounts.
```
<!-- /tool-mount-catalog -->

### Opt-in mounts

The examples above do not mount the GitHub App key, and `~/.agents` is read-only in the guest. You can change the `agent` set to get more. Each change applies to every tool that selects the set.

- **Writable `~/.agents`**: remove `:ro` from `"~/.agents:ro"`, so that guest tools can save files there. Risk: the guest can change files that later host agent sessions load. This includes `skills`. Guest root can unmount the nested `:ro` entry and write through the parent mount.
- **GitHub App key**: add `"~/.config/github-app:ro"`, so that the `github-app` skill works in the guest. Risk: `:ro` only stops writes. The guest can still read and copy the private key, and then act as the App until you revoke the key.

## Protected host paths

### `agent-vm` configuration and state directories

`~/.config/agent-vm` (including `projects/<project-id>/`), `MSB_HOME`, and `<state>/<hash>.sessions` hold launch authority and refusal records.

- Writable live binds that cover `~/.config/agent-vm`, `projects/`, or any project config directory are refused. Launching from `$HOME` is always refused; launch from a project directory instead.
- Any mount (`ro`, `rw`, or `fork`) targeting `<state>/<hash>.sessions` or files inside it is refused. See [Moving the state root](troubleshooting.md#moving-the-state-root).
- Authority files (`config.toml`, `allowances.json`, `pins.json`, `github-repos.json`) with more than one hard link are refused on launch.

### Host credential files

Eight host credential files are protected (`ADR-0020` amended by `ADR-0091`):

| Protected file | Credential directory |
|---|---|
| `~/.pi/agent/auth.json` | `~/.pi` |
| `~/.pi/agent/models.json` | `~/.pi` |
| `~/.pi/agent/antigravity-accounts.json` | `~/.pi` |
| `~/.claude/.credentials.json` | `~/.claude` |
| `~/.codex/auth.json` | `~/.codex` |
| `~/.local/share/opencode/auth.json` | `~/.local/share/opencode` |
| `~/.config/gh/hosts.yml` | `~/.config/gh` |
| `~/.cache/claude-vm/copilot-token.json` | `~/.cache/claude-vm` |

Live binds (`ro`, `rw`, `follow-links`, and discovered followed binds) that would expose any of them are refused, including launching from `$HOME`, mounting an ancestor such as `~/.config`, `~/.cache`, `~/.local`, or `~/.local/share`, or mounting a symlink alias/target. Use `:fork` of the relevant credential directory instead (for example `~/.claude:fork`): forks copy the directory while omitting the credential and copy harmless siblings. `:fork` is recommended only at or inside that file's credential directory; a root above it (`$HOME`, `~/.config`) gets the narrower-path remedy.

Severity is snapshot-wide: refusal applies whenever **any** protected credential directory exists. Thus `~/.config:ro`, `~/.cache:ro`, `~/.local:ro`, and `~/.local/share:ro` are refused even when `~/.config/gh`, `~/.cache/claude-vm`, or `~/.local/share/opencode` is absent, for example when only `~/.claude` exists; the refusal names the not-yet-existing file found through the ancestor route. With no protected credential directory present, a broad mount only emits an advisory that a host login could create a protected credential file. This is deliberately more protective than per-store severity (ADR-0091).

The measurement walks `~/.config`, `~/.cache`, `~/.local`, and `~/.local/share`; an ancestor without search permission (for example `EACCES`) or with a resolution error (for example a symlink loop) makes every launch fail closed with `cannot determine whether a mount would expose <path>`, including launches with no `--mount`. A path that cannot resolve through a regular-file ancestor (`ENOTDIR`), including a symlink whose target crosses one, is treated as absent because no protected file can exist under it. Accepted partial-symlink gap: static fork omission covers the fully named and fully resolved spellings only, so a file created after measurement through a partially resolved chain (for example `~/.config -> ~/dotfiles/config` with `gh -> /secure/gh` under a `:fork:follow-links` of `~/dotfiles/config`) is not statically named; this is the same class as the existing Pi model.

Fork identity is `v4` (ADR-0091): every existing v3/v2 fork reseeds once when a new v4 fork must be initialized, including `~/.pi:fork`. Forks from `v3` and `v2` are reported as orphaned (v3 before v2) and never deleted; the launch notice names the printed fork directory to remove, and guest edits stay in that orphan directory until you remove it. A missing or unresolvable source (for example a dangling source symlink or a source whose parent is a regular file) prevents initialization only when a new v4 fork must be seeded or reached: without a `READY` v4 fork the launch fails, but the preserved orphan paths are still reported. An existing `READY` v4 fork remains reusable without reading its source, so its launch succeeds and still reports any surviving v3/v2 orphans.
