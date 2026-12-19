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
agent = ["~/.agents", "~/.agents/skills:ro", "~/.config/github-app:ro"]

[[tools]]
name = "claude"
command = "claude"
mounts = ["set:agent"]
```

- Declaring a `[mount_sets]` entry mounts nothing until selected by `mounts`, a tool's `mounts`, another set, or `--mount set:NAME`.
- A tool's `mounts` apply when launching that tool or any tool that references it through `tools` (and bare `shell` inherits mounts from `default_tools`).
- Pass `--no-config-mounts` to skip all automatic config and tool mounts for one launch while keeping explicit `--mount` flags.

### Complete copyable catalog

This starter config keeps every shipped tool definition and adds an `agent` mount set plus a `~/.pi:fork` for Pi. Create the referenced paths (`~/.agents`, `~/.config/github-app`, `~/.pi`) or remove entries you do not use. Note that mounting a directory `:ro` exposes its contents to the guest; Pi's host credential files are automatically omitted from `~/.pi:fork`.

<!-- tool-mount-catalog -->
```toml
# ~/.config/agent-vm/config.toml — complete starter tool catalog.
# Optional every-launch defaults go here, BEFORE any header:
default_tools = ["dsh", "pi", "codex", "opencode", "claude", "copilot"]
# mounts = ["~/reference:ro"]

[mount_sets]
agent = ["~/.agents", "~/.agents/skills:ro", "~/.config/github-app:ro"]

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

## Protected host paths

### `agent-vm` configuration and state directories

`~/.config/agent-vm` (including `projects/<project-id>/`), `MSB_HOME`, and `<state>/<hash>.sessions` hold launch authority and refusal records.

- Writable live binds that cover `~/.config/agent-vm`, `projects/`, or any project config directory are refused. Launching from `$HOME` is always refused; launch from a project directory instead.
- Any mount (`ro`, `rw`, or `fork`) targeting `<state>/<hash>.sessions` or files inside it is refused. See [Moving the state root](troubleshooting.md#moving-the-state-root).
- Authority files (`config.toml`, `allowances.json`, `pins.json`, `github-repos.json`) with more than one hard link are refused on launch.

### Host Pi credential files

Live binds (`ro`, `rw`, `follow-links`) that would expose `~/.pi/agent/auth.json` or `~/.pi/agent/models.json` are refused, including launching from `$HOME` or `~/.pi`. Use `~/.pi:fork` instead: forks copy `~/.pi` while omitting `auth.json`, `models.json`, and `antigravity-accounts.json`.
