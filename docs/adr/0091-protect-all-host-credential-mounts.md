# ADR-0091: Protect all host credential mounts

## Status

Accepted. Amends [ADR-0020](0020-protect-host-pi-credential-files.md).

## Context

Issue #802 found that `protected_host_files` guarded only three Pi credential
files and downgraded from `Refuse` to `Advise` when `~/.pi` did not exist.
Agent-vm also shields Claude, Codex, OpenCode, GitHub CLI, and Copilot host
credentials by capturing them host-side and giving the guest placeholders, but
users could mount those stores live (or launch from `$HOME`) on a machine
without `~/.pi`, and `:fork` copies retained them.

## Decision

1. **Eight-file table.** `ProtectedFile` covers
   `~/.pi/agent/{auth,models,antigravity-accounts}.json`,
   `~/.claude/.credentials.json`, `~/.codex/auth.json`,
   `~/.local/share/opencode/auth.json`, `~/.config/gh/hosts.yml`, and
   `~/.cache/claude-vm/copilot-token.json`. Pi path literals stay independent
   of the provider-specific `ANTIGRAVITY_HOST_CREDENTIAL_FILE` constant; the
   four non-Pi `host_credential` constants are reused to prevent path drift.
   Each file maps to a closed `CredentialStore` and credential directory
   (`~/.pi` for Pi, preserving a bare `~/.pi` refusal).
2. **Snapshot-wide severity.** `Severity::Refuse` is selected when **any**
   protected credential directory exists; `Severity::Advise` only when every
   credential directory is absent. A metadata or resolution error other than
   absence (`ENOENT`/`ENOTDIR`) still fails closed; `ENOTDIR` is treated as
   absent because a protected file cannot exist under a non-directory ancestor,
   including when a symlink target cannot resolve through a regular file.
   Per-store severity was rejected (see Alternatives).
3. **Generalized routes, static paths, and fork identity.** Live binds, core
   binds, ancestors, and symlinks are judged from per-file routes and identity.
   Static fork omission uses per-file named and resolved spellings, and the
   copier unions launch and copy-point identities. Exposure ordering ranks
   routes whose protected file exists first, then the deepest resolved route
   canonical path, then `ALL` order as a stable tie-break, so an existing
   non-Pi credential outranks an empty deeper store directory and a missing Pi
   route.
4. **Store-scoped remedies.** `:fork` is recommended only at or inside the
   exposed file's credential directory (or its resolved target); roots above it
   get the narrower-path remedy and regular files get the cannot-mount remedy.
   Core-bind remedies name the actually exposed resolved path — the credential
   directory (or its resolved symlink target) when the file sits under it,
   otherwise the resolved exposed file for a credential file symlinked outside
   — and compare containment against the canonical exposure root, or the
   matched route's physical path when canonicalization does not fold a
   firmlink or bind-mount alias, while the refusal keeps the supplied source
   spelling for display (so a symlinked or aliased `AGENT_VM_STATE_DIR` gets
   the ancestor or outside remedy for its physical bind). Store containment
   also matches the credential directory's `(dev, ino)` against the route
   chain, so a credential-file symlink whose target crossed such an alias
   still gets the store-scoped `:fork` and core-bind remedy while an external
   file-symlink target names only the exposed file. The project bind is
   compared against `$HOME` by physical identity as well as canonical path
   (nested stores such as `~/.local/share/opencode`, `~/.config/gh`, and
   `~/.cache/claude-vm` still say "instead of `$HOME`", including when `$HOME`
   and the cwd are disjoint aliases).
5. **Fork identity `v4`.** `IDENTITY_VERSION` becomes
   `agent-vm-fork-identity-v4`. A `READY` v3 fork seeded from `$HOME`, a store
   directory, or an ancestor may already contain a live credential and is
   reused without reading its source, so **every** existing v3/v2 fork reseeds
   once when a new v4 fork must be initialized, including the starter catalog's
   `~/.pi:fork`. v3 and v2 forks are reported as orphaned (v3 before v2) and
   never deleted. An existing `READY` v4 fork is reused without reading its
   source, so it remains launchable after the source disappears. A source that
   is missing or unresolvable (for example a dangling source symlink or a
   parent regular file) prevents initialization only when a new v4 fork must be
   seeded or reached at preflight or preparation; without a `READY` v4 fork,
   the launch fails while still reporting the preserved orphan paths.

## Alternatives

- **Per-store severity.** Rejected: the issue says to refuse whenever any
  protected file's parent directory exists. A per-store matrix adds states
  keyed by hit and still leaves broad live windows where a host login can
  create a credential during boot. Snapshot-wide is deliberately more
  protective.
- **Keep the Pi-only table.** Rejected: it leaves the other four host
  credential stores mountable and is the reported leak.
- **Leave v3 forks in place.** Rejected: a v3 fork may retain copied
  credentials and is reused without checking its source.
- **Targeted per-mount identity bump.** Rejected: fork identity would then
  depend on host state, and a `READY` fork's source may be gone, so no
  source-side check can decide.

## Consequences

- Read-only `~/.config:ro`, `~/.cache:ro`, `~/.local:ro`, and
  `~/.local/share:ro` refuse whenever any protected credential directory exists
  (for example `~/.claude`), even when the mount's own credential directory is
  absent; the refusal names the not-yet-existing file found through the
  ancestor route.
- The measurement walks `~/.config`, `~/.cache`, `~/.local`, and
  `~/.local/share`, so an ancestor without search permission (for example
  `EACCES`) or with a resolution error (for example a symlink loop) fails
  closed on every launch, including launches with no `--mount`. A path that
  cannot resolve through a regular-file ancestor (`ENOTDIR`), including a
  symlink whose target crosses one, is treated as absent because no protected
  file can exist under it.
- All existing v3/v2 forks reseed once under v4 when their source is available
  (including `~/.pi:fork`). A missing or unresolvable source prevents
  initialization only when a new v4 fork must be seeded or reached; the launch
  then fails but reports the preserved v3/v2 orphan paths. An existing `READY`
  v4 fork remains reusable without reading its source, so its launch succeeds
  and still reports any surviving v3/v2 orphans. Orphan directories are
  reported and preserved until the user removes them.

## Accepted gaps

- Pre-existing partial-symlink static gap: static spellings cover the fully
  named and fully resolved paths only. With `~/.config -> ~/dotfiles/config`
  and `gh -> /secure/gh`, a file created after measurement at
  `~/dotfiles/config/gh/hosts.yml` under `:fork:follow-links` of
  `~/dotfiles/config` has no static signal. Same class as the existing Pi
  model; not fixed here.
- Existing hardlink-in-unrelated-live-bind and aliases-created-after-copy-point
  gaps from ADR-0020 remain.
