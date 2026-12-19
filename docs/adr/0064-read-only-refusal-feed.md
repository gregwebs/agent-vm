# ADR-0064: Read-only refusal feed on a session control socket

## Status

Accepted.

## Context

Amends [ADR-0038](0038-config-dir-exposure-guard.md). The `msb` runtime logs every refused egress decision or secret violation to `<MSB_HOME>/sandboxes/<name>/logs/network.log`, which rotates and is deleted when the sandbox ends. Users need a persistent post-run record and live session inspection without relying on `pid_alive` (broken on macOS) or the runtime's private database, while preventing guests from tampering with `MSB_HOME` or refusal logs.

## Decision

### 1. Host-only project refusal log

The launcher maintains `<state_root>/<hash>.sessions/refusals.json` (`0600`, atomic write under `refusals.lock`, inside a `0700` euid-owned directory). Bounds: 512 entries per session, 2,048 entries and 2 MiB total, 30-day inactivity pruning, and deterministic whole-session eviction (ended, then socketless, then live, oldest first). Because `refusals.json` carries no authority, damaged files self-heal by renaming to `refusals.json.damaged` and rewriting (newer schema `v` files are read-only with a warning).

### 2. Session identity, coalescing, and feed lifecycle

Under `refusals.lock`, each session draws a unique 8-hex CSPRNG ID (`sid`) and binds `<sid>.sock` (`0600`, euid peer check, no TCP listener) at `SessionEgress::boot` before `Sandbox::create`, using a staged `SocketPath` RAII guard with `CLOEXEC`/`NONBLOCK` checks. Records coalesce by `(kind, destination)` (or `(kind, destination, credential)` for credential refusals), storing `last_revision` and counters.

One async task tails `LogSource::Network` and publishes absolute `Update` snapshots to a dedicated persistence thread (never running file I/O on the runtime). Missed rotations reopen from the start and mark an unknown-size gap. Teardown hooks `before_remove` (`stop -> drain -> persist -> remove`, bounded at ~3 s), while `LiveSession::Drop` cleans up nonblockingly on early failures.

### 3. Protocol v1 and non-fatal degradation

The control socket serves `list` and `subscribe` (with race-free snapshot+subscribe under the ingest lock, a 16-connection semaphore reserving 4 slots for `list`, and lag-resync). `agent-vm access` discovers `[0-9a-f]{8}.sock` via `lstat` (ignoring symlinks), unlinks refused stale sockets, and marks timed-out peers `not responding`. Failures in `.sessions`, locks, sockets, or disk writes degrade to notices or dropped subscribers and never fail a launch.

### 4. Guest isolation and once-per-session hint

[ADR-0038](0038-config-dir-exposure-guard.md) adds `<hash>.sessions` and `MSB_HOME` to its guarded stores, refusing binds in any mode rooted inside `.sessions`.

On the first non-ignored refusal ([ADR-0088](0088-ignored-destinations.md)), emit one detached stderr hint (routed through the relay writer on PTY launches, and suppressed if answered via [ADR-0069](0069-in-terminal-access-prompt.md)). A live `access ignore` cancels an uncommitted hint before its first byte is accepted under the live lock, leaving the hint budget unspent. Include a validated LDH DNS name (<= 253 bytes) or address when safe, falling back to the bare sentence otherwise.

## Alternatives

- **Read `msb`'s `network.log` or database directly.** Rejected because `network.log` disappears with the sandbox and `pid_alive` returns false on macOS.
- **TCP control socket or fail-closed refusal store.** Rejected because `--allow-host` exposes loopback TCP to guests, and a broken display log must not block launches.

## Consequences

- `agent-vm access` inspects both live and ended session refusals with at most ~3 s teardown overhead.
- State roots inside the project or under a writable `--mount` are refused, `_intercept-hook` 403s and `agent-vm msb` passthrough sandboxes do not appear, and `:ro`/`:fork` ancestor binds (such as `~:ro`) can still read `.sessions` (integrity-only protection).
