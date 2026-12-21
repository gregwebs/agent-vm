# ADR-0086: Host-managed GitHub repository allow-list and pure-Rust git metadata parser

## Status

Accepted.

Amended by [ADR-0090](0090-selective-github-repo-approval.md): decision 2's all-or-nothing `[y/N]` prompt becomes a cursor-and-mark approve/decline selector with a visible Done row and immediate finish (marked approved, unmarked declined), and a launch proceeds with scope only for approved repositories.

## Context

`agent-vm` scopes GitHub `gh`/`git` credentials per launch using `allowed_repos`, enforced host-side by `credential_injection` and `intercept_hook`. Previously, `run::detect_github_repos` spawned host `git` on the writable project directory and immediately granted token scope to every `github.com/<owner>/<repo>` URL found in `.git/config` and `.gitmodules`. Because cloned repositories and writable project bind mounts are untrusted inputs, repository-controlled git metadata acted as unreviewed ambient credential authority and exposed host `git` to `[include]`/`[includeIf]` directives and unbounded parent directory walks.

## Decision

### 1. Split candidate discovery from host-managed authority

Repository metadata in `.git/config` and `.gitmodules` (within the project directory or mounted `repo_scan_roots`) is strictly **untrusted candidate discovery** (`D`). The project's approved repository set (`A`) lives solely in a host-managed, descriptor-verified JSON manifest at `~/.config/agent-vm/projects/<project-id>/github-repos.json` with permanent coordination lock `github-repos.lock` (`0600`, `nlink == 1`). It opens through the project config store's shared reader and creation walks, classifies refusals by typed error kind, and is protected from writable live binds via `protected_config_dir::project_store_file_links`.

### 2. Fail closed or prompt on `D` not in `A` before side effects

In `run::launch`, after `git_report.verify_prepared(&mount_plan)` and before `ensure_msb_home`, `launch_build`, `LiveSession::start`, credential provisioning, or launch banners:
- `--no-git` skips discovery and store checks (`allowed_repos = cli_repos`).
- If `D` is empty (and `!cap_exceeded`), no store directory or manifest is required or created.
- If every detected repository is approved or declined, `allowed_repos = deduplicated(approved D U cli_repos)` with zero store writes, preserving least privilege across branch switches without auto-pruning stored decisions.
- Otherwise, `agent-vm` never auto-approves. On an eligible foreground terminal (`StdTerminal::detect()`), it displays undecided repositories with provenance and opens the ADR-0090 approve/decline selector (`MAX_PROMPT_REPOS = 64`). Non-interactively, or on selector abort, EOF/read error, terminal-size refusal (narrow or unknown width, one-row height, or width change during the selector), or cap exceedance, it fails closed before VM creation with `agent-vm config repos approve --expect ...` / `decline --expect ...` and `--no-git` guidance.

### 3. Pure-Rust, symlink-safe, bounded git metadata parser

`github_repos::parse` replaces host `git` spawning:
- Opens `.git`, `.git/config`, `commondir`, `config.worktree`, and `.gitmodules` with `O_NOFOLLOW | O_NONBLOCK` and regular-file verification (`open_regular_no_follow_at_classified_checkpointed`).
- Walks `gitdir:` and `commondir` pointer components via `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` after lexical resolution (`git_metadata::resolve_lexically`), refusing symlinks and parent escapes above `/`.
- Bounds reads (`MAX_GIT_METADATA_FILE_BYTES = 1 MiB`, `MAX_POINTER_BYTES = 4160 B`), lines (`MAX_GIT_CONFIG_LINES = 16,384`), and distinct detected repos (`MAX_DETECTED_REPOS = 256`), ignores `[include]`/`[includeIf]`, and never walks above each scan root.

### 4. Management commands and Verus boundary contracts

`agent-vm config repos [show | approve --expect OWNER/REPO... | decline --expect OWNER/REPO... | revoke --all | OWNER/REPO...]` and `agent-vm doctor` (`==> project github repos`) manage decisions separately from `config.toml`. `RepoSlug` validation, `ascii_slugs_equal`, `repo_gate_decision`, `all_detected_decided`, `repo_store_within_limits`, and `git_config_lines_within_limit` carry `verus!` proofs ([ADR-0018](0018-machine-checked-boundary-contracts.md)).

## Alternatives

- **Store approved repositories in `config.toml`**: rejected to avoid rewriting user-edited TOML and to match `allowances.json` and `image-pins.json` when no `config.toml` exists.
- **Run `git` with hardened flags**: rejected because `[include]`/`[includeIf]` and parent walks cannot be bounded reliably without custom parsing.

## Consequences

- First launches with an undecided GitHub repository require an explicit decision through the ADR-0090 selector, `agent-vm config repos approve --expect ...` / `decline --expect ...`, or `--no-git`.
- Compromised guests can no longer silently widen GitHub token scope across sessions by editing `.git/config` or `.gitmodules`.
- `run::launch` spawns no `git` subprocess for repository discovery.
