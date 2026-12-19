# ADR-0066: Live egress allowances, serialized revoke, and refuse-on-damage writer

## Status

Accepted.

## Context

Amends [ADR-0018](0018-machine-checked-boundary-contracts.md) and completes [ADR-0065](0065-project-allowance-record.md). Completing [ADR-0065](0065-project-allowance-record.md) requires safe writes to `allowances.json`, live sandbox policy swaps without changing launch-fixed TLS interception ports ([ADR-0037](0037-hostname-egress-allowances.md)), serialized durable revocations that cannot race concurrent live grants, and graceful fallback when a runtime lacks policy replacement.

## Decision

### 1. Refuse-on-damage writer

`ProjectRecord::record` and `ProjectRecord::forget` perform one whole-file read-modify-write under never-unlinked `allowances.lock`, checking directory trust via proved `config_authority::authority_dir_refusal` ([ADR-0018](0018-machine-checked-boundary-contracts.md)) before and under the lock, and replacing atomically at `0600`.

Writers refuse every state other than `Absent` and `Current` (`v == 1`) with zero reset or `.damaged` archival. Resetting a damaged file containing a hostname record would turn off next-launch TLS interception and UDP dropping on that port, widening plain-TCP and UDP reachability for remaining grants. Writes are idempotent by bytes, inode, and mtime, enforce `MAX_RECORDS` and `MAX_BYTES`, and preserve other records' decoded values.

### 2. Single policy derivation and fixed interception ports

Every live change computes `session union project` through `LivePolicyPlan::derive_for` using `EgressAuthority::policy()`, requiring `candidate.intercepted_ports() <= launch_intercepted_ports` and no hostname under a host HTTP proxy. Adding a new intercepted port is refused for session grants and persisted for the next launch under `--project`. Removing hostnames keeps the launch's TLS listener and UDP drop intact.

### 3. Grant ordering, boot queue, and demotion

Controller mutations serialize under `op_lock` (shared with `attach_and_flush`, `end_mutations_and_settle`, and prompt `grant_unless_answered` per [ADR-0069](0069-in-terminal-access-prompt.md)).

- **Before attachment.** Derivable grants queue (`QueuedForBoot`), writing `--project` records eagerly. A failed boot-time flush restores the boot baseline and warns per dropped destination.
- **After attachment.** Live `--project` grants execute `derive_for -> update_network_policy -> store.record`. If `store.record` fails after runtime `Ok(rev)`, the allowance is demoted in memory to session scope with its error attached. If `update_network_policy` returns `Unsupported`, the allowance writes as a next-launch project record and exits `0`.
- **Applied coverage.** A refusal row reports `Applied` only when a confirmed revision satisfies `revision > entry.last_revision`.

### 4. Control protocol and serialized durable revoke (v5)

The session socket supports protocol versions `1..=5`. Protocol `v2` adds `grant`, `--session-only` `revoke`, and `allowances`, while `v5` adds private `revoke-record` for default and `--project` revokes, binding the 8-hex `session` ID and raw store-directory SHA-256 fingerprint. Client timeouts (`40 s` for v2, `75 s` for v5) outlive the runtime's control deadline.

- **Reachable v5 session.** Executes `ProjectRecord::forget` and `revoke_locked` inside one controller-owned `op_lock` task and returns a `Completed` receipt (`removed`/`absent` plus live result). Ending or abandoned sessions still forget the durable record and return `Unconfirmed(SessionEnding)`.
- **Offline fallback.** Direct CLI deletion is allowed only when `PreparedDurable::direct_delete_allowed` observes a healthy directory and log, zero unresolved sockets, and zero live writers. Pre-v5 launchers, `ConnectionRefused`, `Ambiguous` targets, or indeterminate replies never direct-delete.

### 5. Session scope

`SessionAllowance` lives in launcher memory only. Every live change targets one session and lists sibling session states.

## Alternatives

- **Auto-reset damaged `allowances.json` or persist project records before runtime confirmation.** Rejected because reset can widen plain-TCP/UDP egress on next launch and eager writes leave durable grants for rejected swaps.
- **CLI-side delete before live revoke or `--all-sessions` broadcast.** Rejected because CLI delete races concurrent `op_lock` grants and broadcasts blur per-session outcomes.

## Consequences

- Confirmed revocations block new matching connections only if no other launch, session, or host rule admits them. Open connections keep running, and every swap rebuilds the full tenant policy.
- Accepted limits:
  - An aborted pre-v5/v2 grant handler whose blocking store write entered `spawn_blocking` drops its `op_lock` guard and can finish after a later v5 revoke.
  - Offline `direct_delete_allowed` is an observation rather than a cross-process lock.
  - Teardown cancellation or `Drop` before settlement drops queued session entries while preserving durable project records, and `finish` stderr notices remain best-effort.
