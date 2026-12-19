# ADR-0086: Host-managed GitHub repository allow-list and pure-Rust git metadata parser

## Status

Accepted for [#801](https://github.com/gregwebs/agent-vm/issues/801).
Release: **0.8.17**.

**Amended in 0.8.26 by #863.** Decision 1's store opens through the project
config store's shared reader walk and creation walk; an approval walk's
refusal is classified by the typed kind the walk attaches, not by matching its
sentence, so a path spelling that matches a trigger phrase takes the actual
failure's classification.

**Amended by [ADR-0090](0090-selective-github-repo-approval.md).** Decision 2's
all-or-nothing prompt becomes a selector that records approved and declined
repositories; a launch proceeds with scope only for approved repositories.

## Context

`agent-vm` scopes GitHub `gh` / `git` credentials per launch using `allowed_repos`, enforced host-side by `credential_injection` and `intercept_hook`. Previously, `run::detect_github_repos` spawned `git -C <dir> remote -v` and `git config -f <dir>/.gitmodules --get-regexp` and immediately granted token scope to every discovered `github.com/<owner>/<repo>` URL.

Because the project directory is bind-mounted read-write into the guest (and cloned repositories are untrusted input), repository-controlled `.git/config` and `.gitmodules` acted as unreviewed ambient authority:

1. **Untrusted clone attack:** Cloning an untrusted repository whose `.git/config` or `.gitmodules` names a private GitHub repository (`org/private-infra`) immediately forwarded host `gh` credentials for that repository on the first launch.
2. **Cross-session privilege escalation:** A compromised guest in session 1 could edit `.git/config` or `.gitmodules` in the writable project bind, and session 2 would silently widen `allowed_repos` to those newly added repositories.
3. **Host `git` subprocess exposure:** Spawning host `git` on untrusted repository trees cannot disable `[include]`/`[includeIf]` directives inside repo config, walks parent directories up to `GIT_CEILING_DIRECTORIES`, and runs without a timeout.

## Decision

### 1. Split candidate discovery from host-managed authority

Repository metadata in `.git/config` and `.gitmodules` (in the project directory or mounted `repo_scan_roots`) is treated strictly as **untrusted candidate discovery** (`D`).

The project's approved repository set (`A`) lives solely in a host-managed, descriptor-verified JSON manifest at:

`~/.config/agent-vm/projects/<project-id>/github-repos.json`

with permanent coordination lock `github-repos.lock` (`0600`, `nlink == 1`, descriptor-anchored under `projects/<id>/`, protected from writable live binds via `protected_config_dir::project_store_file_links`).

### 2. Fail closed or prompt on `D ⊈ A` before any side effect

In `run::launch`, after `git_report.verify_prepared(&mount_plan)` and before `ensure_msb_home`, `launch_build`, `LiveSession::start`, `launch_credentials::provisioning::capture` (historically `secrets::refresh`), or launch banners:

- `--no-git` skips discovery and store checks (`allowed_repos = cli_repos`).
- If `D = ∅` (and `!cap_exceeded`), no store directory or manifest is required or created.
- If `D ⊆ A` (ASCII case-insensitive), `allowed_repos = deduplicated(D ∪ cli_repos)` with zero store writes — preserving least privilege across branch switches without auto-pruning stored approvals.
- If `D ⊈ A`, `agent-vm` never auto-approves. On an eligible foreground terminal (`StdTerminal::detect()`), it shows approved vs. newly detected repositories with provenance and prompts (`[y/N]` per ADR-0086, now the approve/decline selector of [ADR-0090](0090-selective-github-repo-approval.md); `MAX_PROMPT_REPOS = 64`). Non-interactively or on summary decline/abort/EOF/cap exceedance, it fails closed before VM creation with actionable `agent-vm config repos approve --expect ...` and `--no-git` guidance.

### 3. Pure-Rust, symlink-safe, bounded git metadata parser

`github_repos::parse` replaces host `git` spawning entirely:

- Opens `.git`, `.git/config`, `commondir`, `config.worktree`, and `.gitmodules` with `O_NOFOLLOW | O_NONBLOCK` and regular-file verification (`open_regular_no_follow_at_classified_checkpointed`).
- Walks intermediate components of `gitdir:` and `commondir` pointers with component-wise `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` after lexical resolution (`git_metadata::resolve_lexically`), refusing symlinks and parent escapes above `/`.
- Bounds reads (`MAX_GIT_METADATA_FILE_BYTES = 1 MiB`, `MAX_POINTER_BYTES = 4160 B`), lines (`MAX_GIT_CONFIG_LINES = 16,384`), and distinct detected repos (`MAX_DETECTED_REPOS = 256`), ignores `[include]`/`[includeIf]`, and never walks ancestor directories above each scan root.

### 4. Dedicated `agent-vm config repos` management UX

Operators inspect and manage approvals via `agent-vm config repos [show]`, `agent-vm config repos approve [--expect OWNER/REPO]...`, and `agent-vm config repos revoke [--all | OWNER/REPO...]`, plus `agent-vm doctor` (`==> project github repos`).

Persisting approvals in `github-repos.json` rather than `config.toml` avoids rewriting user-edited TOML, keeps `agent-vm config show` focused on TOML configuration, works when `projects/<id>/config.toml` does not exist, and matches `allowances.json` and `image-pins.json`.

### 5. Machine-checked Verus boundary contracts

`RepoSlug` byte validation (`repo_slug_bytes_valid`), `ascii_slugs_equal`, `repo_gate_decision`, `all_detected_decided`, `repo_store_within_limits`, and `git_config_lines_within_limit` carry `verus!` contracts per ADR-0018.

## Consequences

- First launch with an undecided GitHub repository requires an explicit operator decision (interactively through the ADR-0090 selector, formerly `[y/N]`, or `agent-vm config repos approve --expect ...` / `decline --expect ...` non-interactively) or `--no-git`.
- Compromised guests can no longer silently widen next-session GitHub token scope by editing `.git/config` or `.gitmodules`.
- `run::launch` no longer spawns `git` for repository discovery.
