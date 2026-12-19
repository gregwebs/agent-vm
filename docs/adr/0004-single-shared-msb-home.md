# ADR-0004: Keep one shared MSB_HOME with detect-and-recover

## Status

Accepted.

## Context

Sharing one mutable microsandbox database (`msb.db`) across `agent-vm` builds
that vendor different microsandbox schemas can break when an older build opens
a database forward-migrated by a newer build, because sea-orm rejects applied
migrations missing from the older binary.

Namespacing `MSB_HOME` by schema ID pushes the derived relay socket path
(`<MSB_HOME>/run/agent/<hash>.sock`) close to or past macOS's 104-byte
`sockaddr_un.sun_path` limit and adds fork patches, naming schemes, and
migration complexity. Cross-build schema collisions happen mainly during local
development across branches or worktrees, or on rare user rollbacks.

## Decision

Keep a single un-namespaced `MSB_HOME` per state root (`~/.agent-vm-msb` on
macOS, `~/.local/state/agent-vm/msb-home` on Linux, or under
`AGENT_VM_STATE_DIR`), with a preflight check that fails closed if the derived
relay socket path would overflow `sun_path`.

Rely on fail-fast detection and non-destructive recovery instead of directory
namespacing:

- **`msb_preflight` guard.** Before handing the database to the SDK or `msb`,
  inspect applied rows in `seaql_migrations` with a plain `SELECT` and compare
  against `msb_schema::bundled_schema_version()`. If the database is ahead of
  this build, fail immediately with a self-diagnosing error naming the ahead
  migrations, this build's schema version, `agent-vm doctor --reset-msb-db`,
  and `AGENT_VM_STATE_DIR`.
- **Non-destructive reset.** `agent-vm doctor --reset-msb-db` moves the stale
  database aside so the next command recreates it at the bundled schema without
  touching project state.
- **Developer isolation.** Contributors running schema-divergent builds side by
  side isolate state by setting a per-worktree `AGENT_VM_STATE_DIR`.

## Alternatives

- **Namespace `MSB_HOME` with a hashed schema ID and fork patch.** Rejected
  because of macOS `sun_path` budget constraints and ongoing fork maintenance
  for a rare or developer-local collision.

## Consequences

- Cross-build and rollback collisions fail fast with an actionable error instead
  of opaque sea-orm errors or silent corruption.
- Developers switching between schema-divergent builds against the default
  state root must run `agent-vm doctor --reset-msb-db` (re-pulling cached
  images without losing project data) or isolate builds with
  `AGENT_VM_STATE_DIR`.
