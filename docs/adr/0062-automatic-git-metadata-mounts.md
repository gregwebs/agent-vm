# ADR-0062: Automatic Git metadata mounts for a linked worktree

## Status

Accepted.

## Context

In a linked Git worktree (`git worktree add`), `<worktree>/.git` is a `gitdir:` pointer file naming `<main>/.git/worktrees/<id>`, whose `commondir` names `<main>/.git`. Because only the worktree is bind-mounted, `git` inside the guest fails. Manual `--mount` flags are error-prone and can accidentally expose the main checkout's source, while blindly trusting `.git` would let a crafted pointer bind arbitrary host directories.

## Decision

### 1. Scope and pure metadata validation

Discovery inspects only `<launch dir>/.git` (never ancestors or subdirectories) and never executes `git` (which could run untrusted `core.fsmonitor` or hooks). Using `symlink_metadata`, bounded no-follow reads, `read_link`, and `canonicalize`, it requires all twelve conditions:

1. `.git` is a regular file.
2. Its content is a single `gitdir: ` line (<= `PATH_MAX` + 64 bytes, no control bytes).
3. The named worktree directory exists.
4. It has a regular `commondir` file (or fails as `MissingCommonDirFile` if linked marks are present).
5. `commondir` is a one-line path that resolves without escaping `/` above root.
6. The common directory exists.
7. The common directory has `objects/`, `refs/`, regular `config`, valid `HEAD` (<= 255 bytes), and no `.git` entry.
8. The per-worktree directory has a valid `HEAD`.
9. The per-worktree directory is `<common>/worktrees/<id>`.
10. Its `gitdir` back-pointer names `<launch dir>/.git`.
11. Lexical guest spelling resolves to the same canonical directory as the host path.
12. Canonically on host paths, the common directory contains neither the launch directory, any checkout registered under `worktrees/`, nor any core volume host source.

### 2. Access modes and composition

- **Read-only by default (`ro`).** Automatic binds require no prompt or approval store. `--git-mount=rw` enables write access for one launch only (no env var or config key, because writable `hooks` and `config` run on the host). `--git-mount=off` disables discovery.
- **Mount integration.** Automatic requests append after user declarations ([ADR-0046](0046-verified-user-config-mounts.md)) and enforce all existing protections ([ADR-0014](0014-narrow-fork-mounts-to-directories.md), [ADR-0020](0020-protect-host-pi-credential-files.md), [ADR-0038](0038-config-dir-exposure-guard.md)). Equivalent explicit declarations merge. Enclosing plain live binds pointing to the same canonical directory govern; incompatible enclosing declarations (`:fork`, `:follow-links`, or different sources) refuse before boot.
- **Unmountable topologies and scan exclusion.** Remapped projects (`/workspace`), guest tmpfs prefixes, core-mount collisions, symlink-only nesting in the project bind, or irreproducible nesting fail before boot (metadata already inside the project bind is skipped). Automatic binds are excluded from `repo_scan_roots` so they do not widen GitHub repo scans.

## Alternatives

- **Mount the main checkout or run `git rev-parse`.** Rejected: exposes sibling source trees or executes repository config during discovery.
- **Rewrite `.git` in the guest or silently skip unmountable topologies.** Rejected: mutates repository state or leaves `git` broken with no explanation.

## Consequences

- Linked worktrees get working `git` metadata automatically without exposing sibling checkouts.
- Accepted limits: `ro` protects the bind rather than confidentiality across shared history or refs. Forged Git-valid registrations created by an actor with write access inside the target Git directory are accepted, and unregistered checkouts inside a bare repo are undetected. `verify_prepared` narrows the discovery-to-prepare race rather than making bind time atomic, and Linux worktrees under `/tmp` require `--git-mount=off`.
