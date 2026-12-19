# ADR-0073: Host-managed project config

## Status

Accepted.

## Context

The project configuration tier previously loaded `<cwd>/.agent-vm/config.toml`. Because anyone who controls a repository, branch, or vendored tree controls files in `<cwd>`, auto-loading that path let viewing untrusted code add tools, replace launch commands, select boot images, and configure mounts or network egress. Nothing inside a repository can serve as the root of project trust.

## Decision

1. **Host-managed store path.** Project configuration lives at `$HOME/.config/agent-vm/projects/<project-id>/config.toml`, where `<project-id>` is `ProjectDir::digest_hex()` (the 64-hex lowercase SHA-256 of the canonical captured project path's raw bytes). `project_config.rs` is the single seam spelling these paths.
2. **In-repo config is never read.** `<cwd>/.agent-vm/config.toml` is ignored on all launches. `doctor` runs a separate non-fatal `lstat` probe outside `config::load` and prints a note instructing the user to review the file and source it via `agent-vm config edit`.
3. **Unconditional route and file verification.** Every present project config is verified before decoding bytes, regardless of its contents.
   - `project_config_writer::route::inspect` walks `$HOME/.config/agent-vm/projects/<project-id>` by descriptor and refuses a symlinked `projects/` or `<project-id>` directory.
   - `project_config::check_store_alias` canonicalizes the store path and refuses any ancestor alias resolving inside the active checkout, even when invoked from `$HOME`, `$HOME/.config`, or `/`.
   - `config_authority::verify_project` opens `config.toml` with `O_NOFOLLOW` and checks descriptor facts through the Verus-proved `authority_refusal` kernel using `symlink_metadata(parent)` before reading bytes.
4. **Exposure guard covers `projects/` and every entry.** `protected_config_dir` blocks writable live binds that contain or target protected configuration routes:
   - Pass 1 scans `~/.config/agent-vm` across all homes (`config.toml` and `allowances.json` links).
   - Pass 2 scans `~/.config/agent-vm/projects` and every existing `projects/<e>` entry (sorted by raw filename) across all homes, checking routes and `config.toml` link counts.
   - Non-directory entries under `projects/` or directories exceeding 1024 entries fail closed. Strictly nested binds (`projects/<e>/sub`) remain allowed.
5. **One `ProjectDir` capture per command.** `main` calls `ProjectDir::capture` once (enforced by clippy `disallowed-methods`) and passes that capture plus the single loaded config in `Dispatch` so catalog, pins, and launch state always describe the same project.

## Alternatives

- **Auto-load in-repo config with a warning**: rejected because the warning arrives after hostile bytes have already shaped the catalog.
- **Guard only the active project's directory**: rejected because one guest could still plant authority for a different project.
- **Presence-triggered verification (like the user tier)**: rejected because a tools-only project file already declares launch authority and has no legacy dotfile-symlink layout to preserve.
- **Honor `XDG_CONFIG_HOME` overrides**: rejected because host authority must stay anchored at `$HOME`.

## Consequences

- Project configuration is per-project and per-host. Teams share configs via sourced files ([ADR-0076](0076-sources-tables-trust-and-allow.md)) reviewed through content pinning ([ADR-0077](0077-pinned-config-sources.md)) and `agent-vm config` ([ADR-0078](0078-project-config-writer.md), [ADR-0085](0085-config-diff-and-approve-consent.md)).
- Writable live binds over `~/.config/agent-vm/projects` or any project directory, as well as hard-linked project configs, refuse launches.

### Accepted limits

- **Descriptor-anchored fences**: `StoreDir::verify_store_anchored` re-measures held `projects/` and store descriptors and child names, not live parent names above `projects/`. `open_no_follow_dir` checks no-follow `statat` file type only on open errors. Concurrent host-side directory swaps between checks remain outside single-command atomicity.
- **Trusted outer ancestors**: `$HOME`, `.config`, and `agent-vm` are trusted unless aliased into the active checkout. POSIX owner/mode/link checks do not inspect ACLs or network filesystems.
- **Path-keyed identity**: deleting a repository and cloning another at the same canonical path inherits that path's project store (`config.toml`, `pins.json`, `github-repos.json`, `allowances.json`).
