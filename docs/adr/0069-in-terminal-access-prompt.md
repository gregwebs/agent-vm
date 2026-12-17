# ADR-0069: An in-terminal access prompt for a direct launch

## Status

Accepted and implemented in **0.7.57**
([#501](https://github.com/gregwebs/agent-vm/issues/501) slice 3, reach A). AC1's
latency was re-measured in **0.7.62** after the runtime stopped polling its
refusal log; see *The latency AC1 measures*.

Amends [ADR-0018](0018-machine-checked-boundary-contracts.md) (four kernels added
to its tables). Annotates [ADR-0064](0064-read-only-refusal-feed.md) (the hint is
unchanged in text and still fires once; on a prompt-eligible PTY launch it is
written through the relay's writer) and
[ADR-0066](0066-live-egress-allowances-and-writer.md) (a second in-process caller
of the grant path, `grant_unless_answered`, and the answers wakeup).

> **Annotated by [ADR-0082](0082-macos-notification-helper.md) (#501 slice 4).** The
> relay's transitions also publish sequenced `PromptSignal`s, and a macOS banner's
> 5 s grace runs from the question becoming visible — so this prompt's submitted-line
> rule is what decides whether a banner is owed at all. Nothing in this ADR's own
> behaviour changes.

> **Annotated by [ADR-0088](0088-ignored-destinations.md) (#895, #916).** An
> **ignored destination**'s refusal never becomes a question, and a question's
> count is the announced attempts only. An all-ignored entry is never even
> baselined, so nothing about it reaches the notifier through this prompt's
> signals. A session-only ignore cancels a queued or pre-Enter solely-named
> question before its Enter frame is accepted by the writer: covered attempts
> become `Excluded{Ignore}` (never `Withdrawn`/`Owed`), held bytes are released in
> order, no `Declined`/`Shown` signal is emitted and the hint is not claimed. A
> mixed-coverage question stays alive and recomposes to unnamed attempts. Once the
> writer accepts the Enter frame the question is past the commit boundary and
> stays visible/answerable; a later close without an answer maps ignored attempts
> to `Excluded{Ignore}`. No new answer key is added.

> **Annotated by #875 (ADR-0066 protocol v5 amendment).** Live project/all revoke
> now serializes the durable delete and live revoke under the controller's
> `op_lock`; a competing prompt grant is ordered by that same lock. The
> cancelled-predecessor v2 grant-writer exception stated under *Consequences*
> still applies.

## Context

#494 settled the shape of the answer ("hold, don't pause the VM"), #317 the keys
and the typing guard, #301 first-answer-wins, and the operator chose "A then B":
the prompt reaches only the launches the launcher already relays —
`LaunchTarget::Direct` resolved to `DirectIo::Pty`. `agent-vm claude`,
`agent-vm pi`, other catalog tools and `agent-vm shell` keep `attach_with` and get
today's behaviour byte for byte; moving them is slice 3b.

Three constraints shaped the design:

1. **One writer.** Guest output, the hint, prompt frames and any emergency restore
   all reach one descriptor. A second descriptor for the emergency restore raced a
   blocked writer and could replay a leave (the plan's revision 1). So the writer
   thread owns a *ledger*: what reached the descriptor, and whether a prompt may be
   on screen now.
2. **The terminal is the only witness.** A raw read does not prove a human pressed
   a key, and "the bytes were written" does not prove the terminal drew them. So
   visibility is the terminal's own reply to a cursor-position request, and an
   answer needs a single-byte read that started after the prompt's input flush.
3. **The guest's state must come back.** The tracker follows the parse state and
   the mode fields the prompt changes, and *declines* the takeover wherever
   emulators disagree rather than restoring a guess.

## Decision

### Reach and eligibility

Prompt only for `DirectIo::Pty`, and only when `AGENT_VM_NO_ACCESS_PROMPT` does not
turn it off, `TERM` is set and not `dumb`, stdout is a terminal **and the same
terminal as stdin** (`st_rdev`), and the session has a live refusal feed.
`AGENT_VM_NO_ACCESS_PROMPT` is read once per launch through
`env_flag::read`; an unrecognised value keeps the documented default (on) and
prints one launch warning.

### One writer and its ledger (`direct_pty/ledger.rs`)

`owed = Some(g)` from the moment `Enter(g)` is **admitted** until every byte of
`Leave(g)` is written. While it is set, an abnormal end owes the host restore, and
the writer itself writes it — only the writer knows what reached the descriptor.
The admission table is proved (`ledger::admit`): `Data` always while running,
`Enter` only when nothing owns the terminal, `Redraw`/`Leave` only for the
generation that owns it, nothing after the writer stops. The host restore is
correct from every byte prefix of an enter or a leave, so no progress state is
needed; it contains no erase, so a second copy keeps the main screen. The epilogue
waits at most 250 ms for it, after which the writer starts no write it had not
already passed its check for (at most one more `syscall`, as after today's abort).

### The relay lifecycle (`access_prompt/relay.rs`)

`Idle → Cutting(g) → Entering(g) → Confirming(g) → Asking(g) → Granting(g) →
Lingering(g) → Restoring(g) → Idle`. A takeover starts only at a safe boundary; if
none is reached within 0.5 s the launcher queues `CAN` and the prompt. Host input
is consumed from `Entering` to the confirmation of `Leave`; guest output is held
(up to 256 KiB, one more SDK event may take it past) and forwarded only behind the
leave. One question per takeover, at least 2 s of guest time between questions, at
most 8 waiting.

### The safe-boundary parser (`access_prompt/vt.rs`)

A subset of the DEC/ECMA-48 parser (Williams' VT500 model), proved total, with
`CAN`/`SUB` returning to ground from every state. A *safe boundary* is a point at
ground. The modes the prompt changes are tracked as `Known`/`Unknown`; a takeover
is declined while any is unknown or left/right margin mode is on. The rules and
their evidence:

| rule | evidence |
|---|---|
| any mouse-mode reset clears tracking; any set selects that mode | xterm's `set_mousemode`; tmux 3.8 `r3` probes T7, and the oracle's mixed-mouse case |
| `RIS` on the alternate screen returns to main in xterm, stays in tmux | tmux 3.8 probe (`alternate_on` after `ESC c`), oracle `the_states_the_tracker_cannot_know_decline_rather_than_guess` |
| `DECSTR` resets origin mode and charsets in xterm, nothing in tmux | both behaviours leave a field already at its default there, so only non-default fields become unknown |
| a guest cursor restore (`ESC 8`, `CSI u`, `?1048l`, `?1049l`) restores origin and charsets, but which slot differs | the sticky `saved_nondefault` bit: unknown unless no save could have stored a non-default value |
| a CSI with more than 16 parameters may act on the dropped ones | tmux acts on a 17th parameter (`CSI_17th_parameter` probe) |
| `?1049l` restores neither origin mode nor the character set | tmux 3.8 probes (`T13`–`T16`), hence origin re-set before the restore and the designations re-emitted after it |

### The frames

Main-screen guest: `?1049h` … `?1049l` (the terminal saves and restores cursor and
SGR). Alternate-screen guest: `ESC 7` … `ESC 8` (xterm and tmux restore cursor, SGR,
charset and origin mode; `?1049h` would clear the guest's screen and `?1049l` would
drop it to the main one), then a one-column resize nudge so the guest redraws.
During the prompt: mouse tracking off, a synchronized update ended, origin mode off,
kitty keyboard flags pushed to 0, ASCII character set, SGR reset, bracketed paste
**off** (#494; operator decision D4 proposes on). Autowrap, insert mode, cursor
visibility, focus reporting, mouse encodings, scroll margins and keypad modes are
left alone. Every row is absolute, erased first, printable ASCII, at most
`cols − 1` wide; there is no clipping path — a question that does not fit is
declined.

### Visibility and the typing guard

The enter frame ends by placing the cursor at a fixed position and asking for it.
The first reply naming exactly that position, after the writer confirmed the frame,
makes the prompt visible; with no reply within 1 s visibility is the write plus
1 s and the session stops asking. At visibility the terminal's pending input is
flushed and the reader's read-start counter is snapshotted. A key answers only if
its `read(2)` started after that snapshot, returned exactly one byte, was read at
least 0.7 s after the later of visibility and the previous input, and is not inside
a bracketed paste. The decision is a proved kernel (`guard::answer_of`).

### Granting

The prompt calls `LiveAllowances::grant_unless_answered`: the same handler the
control socket uses, under the same operation lock, with one extra precondition —
a destination this session already holds or has recorded for the next launch is
reported as answered elsewhere instead of granted again. That is what stops a
queued `p` from promoting a CLI `s`. Attachment and boot-queue flushing share
that same operation lock, serialized with grants/revokes and socket requests. The
grant is spawned and waited for at most 40 s; it is never cancelled, so an
authorised project record can appear late, and if it does the prompt says the
change was not confirmed (R29). A late authorized prompt grant after ended
attachment writes its project record for the next launch without requeueing a
session entry (session scope is refused with `SessionEnding`).

### The setting

An environment variable, not a config key (operator decision D2 proposes the
variable only): the right answer differs per terminal — a tmux pane, an SSH session,
GNU screen — which an environment variable scopes naturally.

The hint is routed through the relay when stderr is the *same terminal as stdout*.
That is not stricter than R26: eligibility (R2) already requires stdout to be
stdin's terminal, so "stderr is stdout's terminal" is exactly what the specification
calls "the same terminal".

## Consequences

### Not guaranteed (stated, per the specification's *Restore limits*)

- An alternate-screen guest's own saved cursor is overwritten by the prompt's save.
- A terminal without the alternate screen shows, and clears, the main screen;
  after a forced end the prompt's text stays on it.
- A forced end in the instant before the prompt's screen save moves a main-screen
  guest's cursor to its last screen save; the host restore pops one kitty keyboard
  entry, which can only remove an enhancement.
- A panic restores `termios`; the host restore is written only if the writer thread
  runs before the process exits.
- Terminal replies and focus reports that arrive during a takeover are consumed;
  a paste or reply split across a takeover's start or end is split the same way.
- Read times are sampled just after `read(2)` returns, so a descheduled reader
  makes a key look quieter by that delay.
- Inside tmux, visibility is tmux's confirmation, not the outer terminal's; a
  terminal that never answers cursor-position requests gets a 1 s margin, which a
  slow link can exceed.
- With bracketed paste off, a one-character paste is indistinguishable from a key.
- A guest exit queued behind a full hold is observed when the takeover ends.
- The v5 serialized revoke orders a live `--project` CLI revoke and a prompt grant
  under the same controller `op_lock`: a grant admitted before the locked forget
  finishes before it, and a grant admitted after is a later grant. An explicitly
  excluded case remains: a v2 grant whose connection handler was cancelled while its
  blocking record write was already outstanding can survive a later v5 revoke
  (the handler's `op_lock` guard drops while the write continues). Durable deletion
  after ending/abandonment is an intentional exception, and connection-cancellation
  ownership is limited to a live runtime (runtime shutdown may drop the async task
  and guard while the store flock still orders individual writes).
- Backpressure during the hold needs a guest agent that supports output credit.
- The question can arrive before the guest has printed its own report of the failed
  connect, and a takeover that ends without a leave (a forced end, a runtime loss)
  discards what the guest wrote during the hold, including that report.

### The latency AC1 measures

AC1's "within 1 s of the refused connect" spans four steps: the guest's
`connect(2)`, the runtime's refusal record, this launcher's feed, and the
takeover. Only the last two are this slice's, and before
[microsandbox #126](https://github.com/gregwebs/microsandbox/pull/126) the third
was not: the runtime woke its `network.log` follower from a 2 s fallback poll,
because the watch it had registered reported neither appends to an existing file
nor, on macOS, anything at all. Launches were bimodal — 80 of 126 measured
launches exceeded 1 s, in two populations of about 0.0–0.5 s and 1.7–2.5 s, while
the launcher's own share (refusal seen → prompt drawn) was 13–470 ms — and which
side a launch landed on was random for the same case (#634).

The vendored runtime now wakes that follower on the append itself: a recursive
watch, kqueue on macOS, with the 2 s interval kept only as a net for a
notification that never arrives. Re-measured over five rounds of the prompt row
(160 launches, 130 of which drew a question): the question appears a median of
16 ms after the probe's readiness marker and at most 19 ms, except the ten
stall-row launches, which wait for a safe boundary and land in 507–516 ms;
measured from the guest's own report of its failed connect, where that report
survives the takeover, ingestion to prompt is 0–16 ms. No launch exceeded AC1's
second, and no row failed the bound. The question now often arrives *before* the
guest prints its own `CONNECT rc=`: the refusal is recorded when the runtime
refuses, and the guest's shell still has to unwind.

AC1 therefore stands as written: it now measures the path this slice owns. A
notification the watcher misses still costs up to the 2 s net, and that shows up
as a failed row rather than as a redefined bound. The guarantee needs a runtime
built from the pin this release carries, and the pin is the only thing that
carries it: `msb_install` compares the vendored `Cargo.toml` version, which stays
0.7.13 across this change, so a separately installed 0.7.13 built before the fix
would satisfy the check and reintroduce the poll.

### Deliberately rejected

- Pausing the VM (#494's measurements).
- Option C: prompting on stderr for `attach` launches without holding output.
- A socket client inside the launcher.
- A second descriptor for the emergency restore (revision 1: it raced the writer).
- Tracking SGR and the cursor ourselves instead of using the terminal's save.
- Holding until a safe boundary forever (no `CAN`).
- A config-file setting.

### Deviation recorded for the plan's §10.2

`access_prompt::last_safe_cut` is a plain loop transcribing the proved spec
function `last_ground`, not a proved loop. Three proof attempts (an `Option`
invariant; a ghost `int` plus an exec mirror; a branch-assigned ghost) did not
discharge the loop invariant's ghost/exec relation within a reasonable time. The
kernel (`next`, `run`, `last_ground`) is proved, and the loop is checked against a
brute-force scan at every carried-in state in `access_prompt/vt/tests.rs`.

The tmux oracle **does not** cover this loop: its byte-prefix sweep writes prefixes
of the enter and leave frames followed by the host restore, and never cuts a guest
stream at a `last_safe_cut` boundary.

## References

- The specification and plan: `#501` slice 3, revision 5 (`spec.md`,
  `implementation-plan.md` in the work artefacts).
- tmux 3.8 probes: `r3/vt-probe-r3*.py`, `rereview/vt-independent.py`, and the
  automated oracle `script/test/access-prompt-tmux-oracle.sh`.
- ADR-0018 for the kernels, ADR-0064 for the feed and the hint, ADR-0066 for the
  live grant path.
- `gregwebs/microsandbox#126` for the log-follow wakeup the latency now depends
  on, and `agent-vm#634` for the measurement that found it.
- The measurement itself: `script/test/e2e.sh`'s
  `custom-image-direct-terminal-prompt` row, whose per-case receipts carry
  `appeared_seconds`, `refused_seconds` and `after_refusal_seconds`.

## Amendment: Enter submits the answer line (#501 slice 3 follow-up)

**Status.** Accepted and implemented in **0.7.75**. Supersedes *Visibility and the
typing guard* above; amends the frames and the minimum size. The grant path, the
hold, the writer, the leave and the reach are unchanged.

### Why

A keystroke was the answer, so the guard had to decide whether a given `read(2)`
was a human's decision or an accident: a 0.7 s quiet window, a single-byte rule, a
paste check, a sequence-tail check, and a `stop typing…`/`ready for your answer`
status pair to tell the operator which state the guard was in. Every one of those
rules exists to make a *single byte* safe. Requiring **Enter** removes the class
instead: nothing but Enter submits, so a stray key, a terminal's reply, or a split
escape sequence cannot allow anything, and the quiet-window machinery is gone.

### The answer line

The input row shows what has been typed and a `_` for the cursor. Letters are
echoed (folded to lower case), Backspace erases, and Enter submits:

| line | answer |
|---|---|
| `s` or `session` | allow for this session |
| `p` or `project` | allow for this project |
| `d` or `deny`, or an empty line | keep refusing |
| `n` or `never` | keep refusing, and stop asking about this destination |
| anything else | nothing: the question stays up, the line is kept |

Esc and Ctrl-C keep refusing at once. `s`/`session` are not answers when the
session grant is not on offer (the #491 next-launch offer). The line holds at most
8 characters, so the input row cannot grow past the narrowest terminal.

### The line's own guard (`guard::line_step`)

Only a single-byte read that started after the prompt's input flush and is neither
inside a bracketed paste nor the tail of an escape sequence may type, erase, submit
or deny; **anything else clears the line** and does nothing else. A paste must never
answer, and the prompt turns bracketed paste off (#494), so the read boundary is the
only evidence a paste leaves: a pasted line arrives as one multi-byte read. A byte
that is not a letter also clears, so a line can never hold anything an answer is
spelled around (`s` then `1` does not submit `s`). The cost, stated: typing fast
enough that two letters arrive in one read costs a retype, not a decision.

**The settle window.** For `SETTLE_MS` (500 ms) after the question becomes readable
its input is ignored entirely — not typed, not submitted, not denying. The operator
may have been typing at the guest when the question appeared, and the tail of that
typing (`git add -p⏎`, say) must not arrive as a line and an Enter: without the
window, `p` + Enter would record a permanent project allowance. Reading the question
always takes longer than 500 ms, so a deliberate answer never notices.

### The frames

The question now reads, with the counts above the input row and the failure note
below the keys:

```text
agent-vm: the sandbox refused a network request from the guest

  dns www.google.com (DNS query, guest-supplied)
  Refused 2 time(s), session 6580c298.

How should this request be treated?
Type one of the below letters and press enter:
s_

  s session  allow for this session
  p project  allow for this project, now and at every launch
  d deny     keep refusing (also Enter or Esc)
  n never    keep refusing, and stop asking about it in this session

The request has already failed; retry it after allowing.
refuses in 60 s if unanswered
```

The visibility position is the input row, at the column just past the typed line
(1 for a fresh question), so the cursor-position reply is read off the frame rather
than assumed. The waiting counts and `allowing...` share the row under the input
row, which is always drawn, so a status change can no longer add a row. The
provenance line ("The name was supplied by the guest…" / "The guest chose this
address.") is dropped: the destination cell already says `guest-supplied`, and
`agent-vm access` is the place for the rest. The status texts `stop typing to
answer...` and `ready for your answer` no longer exist.

The question is shorter than revision 1 of this amendment first made it: the status
row doubles as the blank line under the input row, and there is no blank row above
the header, so the drawn rows are the operator's exactly. The tallest form is the
project-only offer at 40 columns, which wraps its one key over three rows:
`MIN_COLS` stays 40 and `MIN_ROWS` becomes **19**. A terminal below that still keeps
the hint and `agent-vm access`.

### The hint the question replaces

ADR-0064's once-per-session line is fired when the first refusal is logged and
routed to the relay, which writes it when the terminal is free — so on an answered
question it used to arrive *after* the answer:

```text
allowed www.google.com for session c9837650 (policy revision 2)
Undo: agent-vm access revoke www.google.com --session-only
==> The sandbox refused a guest network request; run `agent-vm access` to see refusals (shown once per session)
```

A notice about a request just allowed. The question says the same thing, better, so
**answering** it claims the hint (`HintRelay::claim`): the route is marked delivered,
nothing is queued at the leave, the facade's wait parks, and the epilogue does not
print what it would otherwise owe. Claiming is unconditional and order-independent,
so a hint fired *after* the answer stays quiet too — the refusal-feed watcher and
the hint route race, and one notice is all either order may produce.

Answering, not visibility. A question drawn and withdrawn within milliseconds (a
one-shot guest that exits straight after its refusal) was never readable, and the
hint is then the only notice the operator ever gets; claiming at visibility once
left them with neither. Alongside that, the relay queues the hint only when no
question is in flight: a hint written while a takeover is being prepared lands on
the main screen, which the leave restores, so it would read as a second notice under
the answer.

### Consequences

- **Safer.** No single byte can answer; a paste cannot answer; an unrecognised line
  does nothing.
- **One notice.** An answered question is not followed by the once-per-session hint
  line.
- **One more keystroke per answer**, and a fast typist whose letters coalesce into
  one read must retype the line.
- `answer_of`'s contract is now over the submitted line rather than one byte, and
  `guard::line_step` is the per-read half; both are proved (`verus`), replacing the
  old single `answer_of` kernel in ADR-0018.
