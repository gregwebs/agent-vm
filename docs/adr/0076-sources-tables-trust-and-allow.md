# ADR-0076: `[[sources]]` tables with independent `trust` and `allow`

## Status

Accepted.

## Context

Sharing configuration across projects or teams requires reading external TOML files while separating two distinct questions: **how a file's bytes are trusted** (`trust`) and **whether its top-level policy keys apply to this project** (`allow`). Overloading a single flag or mixing string-encoded qualifiers prevented TOML validation and forced shared files to strip `mounts`, `[network]`, or `default_tools` before a project could adopt a single tool.

## Decision

### 1. Flat sourcing via `[[sources]]` tables

Only the host-managed project config ([ADR-0073](0073-host-managed-project-config.md)) may declare `[[sources]]`. Sourced files cannot source further files (flat sourcing), and string entries in `sources` are refused.

```toml
# Top-level keys must precede [[sources]] or [table] headers.
image = "repo:image"
default_tools = ["lint"]
mounts = ["~/notes:/notes:ro"]

[[sources]]
name = "home"
path = "~/.config/agent-vm/config.toml"
trust = true
allow = true

[[sources]]
name = "repo"
path = "./conf/agent-vm.toml"
```

- `name` (`[a-z][a-z0-9_-]{0,31}`, unique) and `path` are required. `trust` and `allow` are optional booleans defaulting to `false`.
- Unknown keys, duplicate keys, non-table entries, duplicate names, duplicate lexical paths, and lexical self-sources fail with value-free diagnostics. Top-level keys placed after `[[sources]]` trigger a TOML scoping hint.
- Omitting `sources` yields the single implicit entry `{ name = "home", path = "~/.config/agent-vm/config.toml", trust = true, allow = true }`. `sources = []` sources nothing.
- Loads are capped at 32 entries (`MAX_DECLARED_SOURCES`) and 4 MiB total bytes across all sources (`MAX_SOURCE_BYTES_TOTAL`).

### 2. Independent `trust` and `allow`

| `trust` | `allow` | Read and verification | Top-level `image`, `mounts`, `[network]`, `default_tools` |
|---|---|---|---|
| `true` | `true` | Route walk + verified read | Adopted |
| `true` | `false` | Route walk + verified read | Inert |
| `false` | `true` | Bounded read + content pin | Adopted after approval |
| `false` | `false` | Bounded read + content pin | Inert after approval |

- **`trust = true` (route-verified, unpinned)**: eligible for any path outside the active checkout and every enclosing `.git` worktree up to `/`. The loader walks every path component with `O_DIRECTORY | O_NOFOLLOW` and `fstat`, then verifies owner, mode, link count, and parent directory unconditionally via `verify_trusted_source_at` (`authority_refusal`) before decoding. Lexically spelled `~/.config/agent-vm/config.toml` keeps its [ADR-0040](0040-persisted-user-network-authority.md) presence-triggered branch and dotfile symlink compatibility.
- **`trust = false` (content-pinned)**: descriptor-anchored read (in-repo paths allowed) whose exact bytes are SHA-256 content-pinned before UTF-8 or TOML decoding ([ADR-0077](0077-pinned-config-sources.md)), regardless of `allow`.
- **`allow = false` keeps top-level keys inert**: `mounts`, `[network]`, and `default_tools` are recorded by presence for `doctor` and dropped before typed validation. Explicit `NAME:image` references still work, `[[tools]]` declarations remain active launch verbs ([ADR-0079](0079-declaration-is-the-launch-authority.md)), and `[mount_sets]`/`[egress_sets]` remain selectable inert declarations ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)). No `allow_tools` key exists.

### 3. Adoption order and self-source check

The project config outranks all sources. Among sources, `[[sources]]` declaration order determines priority:
- **`image`**: project root `image` (or `dockerfile`, [ADR-0087](0087-project-config-dockerfile-pin.md)) wins, otherwise the first `allow = true` source declaring `image` becomes the fallback. `NAME:image` selects any source's image explicitly.
- **`mounts`**: merged in order from each `allow = true` source then the project config using `--mount` claim rules.
- **`[network]`**: `allow_egress` unions in order, group booleans OR-union across `allow = true` sources, and explicit project booleans override them.
- **`default_tools`**: project list first, then each `allow = true` source's list in order.

Every source read compares the opened descriptor's `(dev, ino)` against the verified project config before pinning or parsing and refuses self-sourcing (`the project config cannot source itself`). The project config adopts its own top-level `mounts` and `[network]`.

### 4. Exposure guard

The [ADR-0038](0038-config-dir-exposure-guard.md) writable-bind guard covers every `trust = true` source route across all registered projects, walking symlink targets so binds overlapping a resolved target are refused.

## Alternatives

- **Overloaded string syntax (`"<alias>[:trust] <path>"`)**: rejected because TOML cannot schema-check embedded flags and conflating trust with adoption prevents safe sharing.
- **Refusing `allow = false` keys by presence**: rejected because shared configs cannot safely carry defaults when projects only want one tool or set.

## Consequences

- Shared files outside repositories can be trusted and adopted without stripping top-level policy keys, while in-repo files require content approval.
- Multi-file merges follow deterministic `[[sources]]` order and render source status (`trust`, `allow`, pin digest, inert keys) in `doctor`.

### Accepted limits

- `CheckoutBoundary` enforces no `$HOME/.git` exception for non-default `trust = true` sources.
- Operators must stop running guests holding writable binds over a route before registering it with `trust = true`.
- Two distinct spellings (such as a symlink and its target) of the same non-project file remain distinct sources.
