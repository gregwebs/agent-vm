# ADR-0069: In-terminal access prompt for direct PTY launches

## Status

Accepted.

## Context

On interactive `DirectIo::Pty` launches, users previously saw only a once-per-session hint ([ADR-0064](0064-read-only-refusal-feed.md)) and had to inspect or allow refusals out-of-band. Adding an in-terminal prompt requires single-writer terminal ownership, confirmed prompt visibility, safe guest VT state preservation across xterm and tmux, and protection against accidental approvals from mid-typing bursts or pastes.

## Decision

### 1. Reach and eligibility

Prompt only for `DirectIo::Pty` when `AGENT_VM_NO_ACCESS_PROMPT` does not disable it (read once per launch, with unrecognized values warning and keeping it enabled), `TERM` is set and not `dumb`, stdout and stdin share a terminal (`st_rdev`), and the session has a live refusal feed. Catalog tools and `attach` launches do not prompt.

### 2. Single-writer ledger and relay lifecycle

One writer thread owns the terminal descriptor and tracks `owed = Some(g)` from `Enter(g)` admission until all bytes of `Leave(g)` are written via proved `ledger::admit` ([ADR-0018](0018-machine-checked-boundary-contracts.md)). On abnormal exit while `owed` is set, the writer emits an idempotent host restore (without erasing the main screen) within a 250 ms epilogue wait.

The relay (`Idle -> Cutting -> Entering -> Confirming -> Asking -> Granting -> Lingering -> Restoring -> Idle`) waits up to 0.5 s for a safe ground boundary in a proved DEC/ECMA-48 subset (`vt.rs`) before queueing `CAN` and the frame, declining takeover if tracked modes are unknown or left/right margins are active. Main-screen guests use `?1049h`/`?1049l` (re-setting origin and charsets for tmux), and alternate-screen guests use `ESC 7`/`ESC 8` plus a one-column resize nudge. Guest output buffers up to 256 KiB, and at most 8 questions queue with at least 2 s of guest time between them. Ignored destinations ([ADR-0088](0088-ignored-destinations.md)) never prompt, and a live `access ignore` cancels a queued question before the first `Enter` byte commits under the live lock.

### 3. Visibility and Enter-submitted line guard

The enter frame disables bracketed paste, positions the cursor at the input row, and waits up to 1 s for a matching cursor-position reply to confirm visibility (disabling further prompts on timeout). Minimum terminal size is 40 columns by 19 rows.

After visibility, input is ignored during a 500 ms settle window (`SETTLE_MS`). Thereafter, proved `guard::line_step` and `answer_of` accept only single-byte post-flush reads (not paste or escape-sequence tails) to build `s`/`session`, `p`/`project`, `d`/`deny`/empty, or `n`/`never` (max 8 chars, submitted on Enter, while `Esc` and `Ctrl-C` deny at once). Multi-byte reads or non-letter bytes clear the line.

### 4. Granting and hint suppression

Answers call `LiveAllowances::grant_unless_answered` under `op_lock` ([ADR-0066](0066-live-egress-allowances-and-writer.md), 40 s wait, never cancelled), preventing a queued `p` from promoting a CLI `s` and persisting `--project` only on ended sessions. Answering claims [ADR-0064](0064-read-only-refusal-feed.md)'s once-per-session hint via `HintRelay::claim` so no duplicate hint prints beneath the answer. The relay also publishes `PromptSignal` transitions for [ADR-0082](0082-macos-notification-helper.md).

## Alternatives

- **Pause the VM, use a second restore descriptor, or accept single-keystroke answers.** Rejected because pausing disrupts guests, a second descriptor races emergency restores, and single-keystroke answers risk accidental approvals.
- **Store the prompt toggle in config files.** Rejected because prompt suitability depends on the terminal/tmux/SSH environment.

## Consequences

- Direct PTY launches prompt in-terminal within ~1 s (relying on the vendored `msb` kqueue/recursive `network.log` watch fix) and restore guest screens cleanly across xterm and tmux.
- Accepted limits:
  - `last_safe_cut` is a plain loop verified by brute-force tests rather than Verus.
  - Alternate-screen guests lose their own saved cursor slot, and terminals without an alternate screen clear on the main screen.
  - Forced exits during hold discard buffered guest output, and an aborted pre-v5/v2 grant handler can race a later v5 revoke ([ADR-0066](0066-live-egress-allowances-and-writer.md)).
