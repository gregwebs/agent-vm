# ADR-0090: Selective GitHub repository approval with declined repositories

## Status

Accepted. Amends [ADR-0086](0086-host-managed-github-repo-allowlist.md) decision 2.

History: #981 replaced the row walk and summary confirmation because
unmarked-by-default plus an explicit Done row made the second confirmation
redundant. #982 replaced the interim pending-rows-plus-Done height guard with
a scrolling terminal-height viewport.

## Context

ADR-0086 treats GitHub repository approval as all-or-nothing: the foreground
prompt asks `[y/N]` for every pending repository, and any unapproved detected
repository refuses the launch. An operator who detects four repositories but
trusts only three cannot proceed with the three: approving them with
`--expect` leaves the fourth pending, so the next launch asks again or fails
closed.

## Decision

1. **Narrowed launch.** Approving a subset starts the launch with token scope
   only for the approved repositories. Unapproved detected repositories are
   not granted scope; detection alone no longer refuses a launch once every
   detected repository has a decision.
2. **Two decisions: approved and declined.** A **declined repository** is
   recorded in `github-repos.json` beside approved ones. It grants nothing and
   stops prompting. An undecided candidate still prompts interactively or
   fails closed non-interactively. The term is "declined"; "ignored" stays
   reserved for ignored destinations (ADR-0088).
3. **Interactive selector.** The shared prompt (launch and
   `config repos approve`) renders pending repositories and a final
   `Done — confirm and finish` row inline under the header, redrawing in place
   with ANSI cursor-up/erase-line sequences. Long lists scroll in a
   terminal-height viewport that keeps the cursor and Done visible (#982); an
   unknown row count (`rows == 0`) falls back to the full list. Up/Down move a
   cursor clamped at the first repository and Done; Tab, Space, or Enter on a
   repository row toggles its mark; `a`/`A` marks all and `n`/`N` clears all.
   Enter on Done finishes immediately: marked repositories are approved,
   unmarked repositories are declined, and the summary prints for the record
   with no `[y/N]` confirmation. Esc, Ctrl-C, Ctrl-D/EOF, and read errors
   abort; unsupported keys and sequences are ignored; bracketed paste is
   enabled in raw mode and, when the terminal supports it, its bytes cannot
   mark or finish. Enter on Done is refused when input was queued before the
   key read or remains queued after it. Every row is width-safe (`cols - 1`),
   untrusted provenance is ASCII-escaped and clipped. A terminal that is too
   narrow or whose width is unknown for a row's fixed prefix or the Done row,
   or that has only one row, fails closed before raw mode; a failing size query
   or unknown width stays fail-closed rather than using the row-count fallback.
   Terminal geometry is re-checked before every key/redraw; any width change
   after the first frame aborts the selector without redrawing, and height-only
   changes are adopted on the next redraw, except a change to one row, which
   fails closed before the key is handled. Abort, EOF, read error,
   terminal-size refusal, or cap exceedance writes nothing and launches
   nothing.
4. **Non-interactive symmetry.** `agent-vm config repos decline --expect
   OWNER/REPO...` records declines without a terminal.
5. **Lifecycle.** `config repos approve --expect X` overrides a decline and
   records X as approved. `config repos revoke X` clears either decision, so X
   is undecided and prompts again. `config repos show` and `doctor` list
   declined repositories with provenance.
6. **Store version bump, no migration.** The manifest version increases; an
   older store is refused as damaged and the operator deletes it. Existing
   approval data is not migrated.
7. **Announcement.** At decision time the prompt prints one line per outcome
   (`approved` / `declined`). Later narrowed launches are silent about
   declines.
8. **Explicit `--repo` wins.** `--repo X` still grants single-launch scope for
   a declined repository without writing the store.

### Residual paste risk

Bracketed-paste suppression holds only when the terminal honours
`CSI ?2004 h` and strips `ESC [ 201 ~` from pasted content. Terminals without
the mode (for example the Linux VT console or some multiplexer/serial setups)
deliver a paste as ordinary keys, and a paste carrying a forged close marker
escapes the bracket on terminals that do not filter it. Input arriving between
the input flush and the enable write is also unbracketed. The selector checks
for queued input before and after the Enter read, so a pasted burst ending in
Enter cannot finish while its bytes are already queued. A large bracketed paste
split across PTY writes right after the `\r` that precedes a forged close
marker can leave nothing queued before or after the Enter read and still finish;
a terminal without bracketed paste remains a residual risk if an operator pastes
content that drains before a deliberate Enter.

## Consequences

- An operator can approve three of four detected repositories and launch with
  scope for exactly those three; the fourth stays declined until approved or
  revoked.
- Existing project stores must be recreated after the version bump.
