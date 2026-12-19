# Troubleshooting and host integration

Diagnostics, `herdr` integration, state management, shared image caches, and guest user mode.

## Checking what `agent-vm` can see (`agent-vm doctor`)

Run `agent-vm doctor` to inspect:

- Active `MSB_HOME`, bundled schema, and computed paths (runs without booting or initializing `msb`).
- Host credential availability, Claude token expiry, custom `credentials.yaml` authorizations, and any guest-managed Pi credentials in `<state>/pi/agent/{auth,models}.json`.
- Secret store status (read-only check when the secret inventory has tracked names).
- Resolved tool configuration, launch verbs, `credentials`, `provisions`, `persist`, and `ignore_egress`.
- Boot image selection and project active-image status.

`doctor` never prints secret bytes, command values, or environment variable values. It exits `0` when healthy and `1` when any check fails.

## Running under `herdr`

When `HERDR_ENV=1` and `HERDR_AGENT` is unset, launching a tool with `herdr_agent = "<kind>"` sets `HERDR_AGENT` on the launcher process so [herdr](https://herdr.dev/tui/docs/agents/) labels the pane. The starter templates label `pi`, `claude`, `codex`, `opencode`, `copilot`, and `agy`.

- **Opt out:** `HERDR_AGENT= agent-vm pi` (empty value counts as set).
- **Override:** `HERDR_AGENT=pi agent-vm run pi`.
- **No automatic hint:** Direct commands (`run`/`--`) and the bare `shell` route never auto-label.
- **Pi with Vim/editor extensions:** If an extension hides Pi's composer line and leaves `herdr` stuck in `idle`, copy the active Pi detection manifest to `~/.config/herdr/agent-detection/pi.toml`, add `{ line_regex = ['^\s*[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏] Working$'] }` to the `any` list of both `working` rules, and run `herdr server reload-agent-manifests`.

## Moving the state root

If your state root lies inside a project directory or a writable `--mount`, launches fail with a message naming `<hash>.sessions`. Relocate it outside your projects:

1. Stop all running `agent-vm` sessions for affected projects.
2. Move the directory and export the new absolute path:

   ```bash
   mv ~/.local/state/agent-vm ~/.avm
   export AGENT_VM_STATE_DIR="$HOME/.avm"
   ```

3. If `msb.db` rejects the moved paths, reset the runtime database with `agent-vm doctor --reset-msb-db`. Image approvals, secrets, and forks remain intact.

## Shared microsandbox image cache

By default `agent-vm` keeps its OCI image cache private under `MSB_HOME`. To share layers with a separately installed `msb` (Homebrew, distro package, or `cargo install`):

```bash
export AGENT_VM_SHARE_MSB_CACHE=1
# Optional non-default location:
export AGENT_VM_MSB_CACHE_DIR=/path/to/cache
```

Only the image cache is shared; `db/`, `tls/`, `secrets/`, and `sandboxes/` stay private. Use this only when the external `msb` version matches the vendored runtime closely.

**Reverting is manual.** Enabling `AGENT_VM_SHARE_MSB_CACHE` writes `paths.cache` into `MSB_HOME/config.json`. Unsetting the variable does not undo that file; delete `MSB_HOME/config.json` (or remove `paths.cache` from it) to return to the private cache.

## Recovering from a forward-migrated microsandbox db

Microsandbox database migrations are one-way. If a newer `msb` binary opens `agent-vm`'s private `MSB_HOME/db/msb.db`, the bundled `msb` refuses to open it. Recover with:

```bash
agent-vm doctor --reset-msb-db
```

This moves `MSB_HOME/db/` to a timestamped sibling (`db.reset-<epoch>`) and prints a safe restore command. The next launch creates a fresh database and re-pulls images as needed.

## Guest user and `--root`

By default, guest processes run as your host UID and GID so bind-mounted project and state directories have matching ownership, with `$HOME` mirrored to your host home path (backed by `<state>/home`).

Pass `--root` (or set `AGENT_VM_ROOT=1`) to run as UID 0 with `HOME=/root`. Use `--root` only when a guest workload requires root (such as Docker-in-VM).

## `No space left on device`

`--root-disk <GIB>` (default `16`, env `AGENT_VM_ROOT_DISK_GIB`) sets the ephemeral writable rootfs size (`/tmp`, `/var`, `/usr`), which is discarded when the sandbox exits. Host binds (`$HOME`, the project directory, and `--mount` paths) do not consume root-disk space, so point build caches (`CARGO_TARGET_DIR`, `npm_config_cache`) at the project or a writable `--mount`.
