# ADR-0095: Shadow Git directory for guest Git isolation

## Status

Accepted. Extends [ADR-0062](0062-automatic-git-metadata-mounts.md).

## Context

An ordinary checkout binds the project directory live into the guest, so a
writable `.git` lets guest processes change host hooks, host configuration, and
host history. [#1010](https://github.com/gregwebs/agent-vm/issues/1010) requires
isolation of `.git` while allowing normal guest Git use. Linked worktrees add
a second target: the `gitdir:` pointer file `<worktree>/.git` must also stay
protected.

The design must work for ordinary checkouts and linked worktrees, including
projects remapped to `/workspace`. It must discard guest configuration changes
at exit without writing them to host `.git/config`. It must also export useful
guest work as refs without trusting guest-written configuration, hooks, or
symlinks during host Git execution.

Rejected alternatives include a microsandbox fork patch for `0444` file mounts
([ADR-0093](0093-prefer-upstream-mechanisms-over-fork-patches.md)) and a
persistent fork copy ([ADR-0013](0013-add-forked-mounts.md),
[ADR-0014](0014-narrow-fork-mounts-to-directories.md)). A fork copy would lose
live access to host objects and would not return refs to the host repository.

## Decision

### 1. Unified launch modes

`--git-mount=shadow|ro|rw|off` applies to ordinary checkouts and linked
worktrees.

- **`shadow` (default):** Use a per-session **Shadow Git directory** for an
  ordinary checkout or a linked worktree.
- **`ro`:** Mount `.git` read-only for an ordinary checkout. For a linked
  worktree, keep the ADR-0062 read-only metadata mounts and add a read-only
  bind over `<worktree>/.git`.
- **`rw` and `off`:** Opt out of shadow mode and print a launch warning. These
  modes retain their prior behavior.

### 2. Per-session shadow and read-only host objects

The host stores each shadow only under
`<state>/<hash>.git-shadows/<sid>/`. The host `.git/objects` directory, or
`paths.common/objects` for a linked worktree, mounts read-only at a fixed
internal guest mount point. The shadow `objects/info/alternates` file points to
that mount. Host `.git/modules/` also mounts read-only inside the shadow when
it exists. This layout supports projects remapped to `/workspace`.

The guest receives a writable `.git` directory. Host `.git` stays outside the
writable guest mount set.

### 3. Seeding and guest configuration mutations

Before boot, the host copies these entries into the shadow:

- `HEAD`, `index`, `refs/`, `packed-refs`, `info/exclude`, and `shallow` when
  present;
- `config`, copied verbatim, except that `core.worktree` and
  `extensions.worktreeconfig` are removed for a linked worktree;
- `hooks/`, using no-follow reads and omitting special nodes and symlinks.

Guest Git writes to the shadow `.git/config` succeed during the session. This
includes `git push -u`, `git remote add`, `git branch --set-upstream-to`, and
`git config`. The host discards these writes at exit and never writes them into
host `.git/config`
([#1010](https://github.com/gregwebs/agent-vm/issues/1010) AC #3).

### 4. Host-sanitized exit harvest

At exit, the host builds a sanitized view for host Git. That view has a minimal
host-written `config`, no `hooks/`, host-resolved `alternates`, rejected
symlinks, and `transfer.fsckObjects=true`.

Host Git imports only changed or new `refs/heads/*`, a detached `HEAD`,
`refs/stash`, and `refs/tags/*` into `refs/agent-vm/<name>`. A fast-forward
updates `refs/agent-vm/<name>` in place. A non-fast-forward conflict creates the
atomic ref `refs/agent-vm/<name>-<sid>`. Harvest never moves host `HEAD` and
prints each imported ref name.

A clean exit deletes the shadow. Harvest failure, missing host `git`, or a
crashed launcher retains the shadow and prints warnings.

### 5. Fail-closed launch guards

The launch fails closed for these cases:

- `--root` in a Git checkout with `shadow`; the message directs the user to
  `--git-mount=rw|off`;
- a symlinked `.git`;
- host `objects/info/alternates`;
- an active host Git operation: `MERGE_HEAD`, `REBASE_HEAD`, `rebase-merge/`,
  `rebase-apply/`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`, or `BISECT_START`;
- a `0444` linked-worktree `.git` pointer file.

The `0444` guard does not add a microsandbox fork patch. It follows
[ADR-0093](0093-prefer-upstream-mechanisms-over-fork-patches.md).

### 6. Relationship to prior decisions

- **ADR-0062:** ADR-0095 changes the linked-worktree default from `ro` to
  `shadow`. Mode `ro` also protects the `<worktree>/.git` pointer file with a
  read-only bind. ADR-0062 discovery and metadata mounts remain.
- **ADR-0013 and ADR-0014:** A **Forked mount** (`:fork`) persists a
  project-scoped copy initialized from a host directory and never syncs with the
  host. A shadow Git directory is per-session, derives from host `.git`, keeps
  live read-only host objects, and harvests refs into the host repository. A
  shadow Git directory is not a Git fork or a forked `.git`.
- **#1009 and #1017:** The `git_exec_watch` warning remains active alongside
  shadow mode. It warns on host-observed hook or config changes for `rw` and
  `off`, on root `HEAD` changes that plant bare repositories, and on cases
  outside shadow coverage.

## Verification

Real-VM boundary tests from
[#1024](https://github.com/gregwebs/agent-vm/issues/1024) passed 8 of 8 rows on
macOS arm64 with `agent-vm 0.8.27`, `msb 0.8.7`, and image
`ghcr.io/gregwebs/agent-vm-standard@sha256:04701db70ef6c2c75078ca39a85ce4b4c15b04cacfea47836c2e5d113c4d42de`:

- Non-root directory mount over `<project>/.git`: shadow write succeeds; mount
  `rename`, removal, and `umount` fail.
- Non-root read-only file mount over `<worktree>/.git`: mount writes,
  replacement renames, unlink, and `umount` fail. Host `.git` keeps mode `0444`
  and its digest.
- `--root` mounts allow `umount`, rename, and restore, and reveal the
  underlying mount. This confirms the fail-closed `--root` guard.
- Host `.git` trees stay unchanged and `.git.bak` is absent in all rows.

The full live config-mounts suite was blocked on the build host by a concurrent
`agent-vm`/`msb` session. The focused #1024 rows are the verified VM evidence.

## Alternatives

- **Keep the ADR-0062 default `ro`:** Rejected: Guests cannot commit, change
  branches, or configure a remote, and ordinary checkouts remain exposed.
- **Use `:fork` for `.git`:** Rejected: Seeds a stale persistent object store
  and has no supported harvest path to host refs.
- **Patch microsandbox to accept a `0444` file bind:** Rejected by ADR-0093.
- **Harvest from the guest-writable shadow directly:** Rejected: Guest
  configuration, hooks, alternates, and symlinks could affect host Git.

## Consequences

- Guests can use normal Git commands, and host `.git/config` and hooks stay
  untouched.
- Guest commits return as `refs/agent-vm/*`; hosts must merge or cherry-pick
  them. Host `HEAD` and checked-out branches never move automatically.
- Clean exits delete shadows; failed harvests keep recoverable state with
  warnings.
- Accepted limits: shadow mode does not cover nested repositories, submodule
  `.git` pointer files, concurrent host `git gc --prune=now`, or other
  host-executed project files such as `Makefile` and `.envrc`.
