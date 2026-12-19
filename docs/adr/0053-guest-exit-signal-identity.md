# ADR-0053: Guest exit-signal identity

## Status

Accepted.

## Context

Direct-launch supervision reports exit status `128 + N` when the launcher forces shutdown after a grace period or a second interrupt. Previously, `agentd` collapsed every non-normal `waitpid` status to `-1`, so the launcher exited `255` and could not tell whether a guest killed itself or died from a forwarded `SIGINT`/`SIGTERM`.

Two constraints shaped the fix:
- The wire change must be additive in both directions across SDK and runtime versions.
- The Rust SDK's `ExecEvent::Exited { code }` variant must keep its exact shape so existing pattern matches do not break.

## Decision

### 1. Decode `waitpid` once in `agentd`

`ProcessExit { code, signal }` in `agentd` is the only place guest wait statuses are interpreted. `code` keeps its contract (the exit status for normal exits, `-1` otherwise) and `signal` is `WIFSIGNALED(status).then(|| WTERMSIG(status))`. Stopped or continued statuses decode as `{ code: -1, signal: None }`. No later layer re-derives the signal.

### 2. Additive wire metadata

```rust
pub struct ExecExited {
    pub code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
}
```

Omitting `None` keeps old-format frames byte-identical. Older readers ignore the new key, and no new message type or capability negotiation is required.

### 3. Matcher-preserving SDK accessor

`ExecEvent::Exited { code }` stays unchanged. Before sending `Exited`, the event mapper stores the signal on a per-`ExecHandle` `Arc<AtomicI32>` (`0` means none), read via `ExecHandle::termination_signal(&self) -> Option<i32>`. `None` means a normal exit or a producer that reported no identity, never a host-signal fallback. Non-Rust bindings stay code-only.

### 4. Launcher policy in `SessionEnd`

`SessionEnd::Guest { code, signal }` parses the guest-supplied `i32` once into `Option<GuestSignal>` (`NonZeroU8` restricted to `1..=127`). Out-of-range values (`<= 0` or `> 127`) become `None` before status arithmetic.

Only direct launches read `signal` (gated by `ExecContext.direct`). Catalog launches and `attach()` treat `signal` as `None`. `exit_status()` maps a reported signal to `128 + N`, a normal code to itself, and a forced shutdown to `128 + host signal`. Cleanup failures still take precedence at `125`.

## Alternatives

- **Add `signal` to `ExecEvent::Exited`.** Rejected because it breaks exhaustive pattern matches and constructors across the launcher, CLI, SSH, and language bindings.

## Consequences

- Guests that kill themselves or die of an unhandled forwarded signal report `128 + N` instead of `255`.
- A normal `exit 143` stays `143` without falsely claiming signal death.
- An older runtime omits `signal`, so signal deaths still report `255`.
- A guest signal exit triggers ordinary teardown (`stop`, `remove`) rather than forced `kill`/`reap`/`remove`.
