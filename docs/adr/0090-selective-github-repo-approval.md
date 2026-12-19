# ADR-0090: Selective GitHub repository approval with declined repositories

## Status

Accepted. Amends [ADR-0086](0086-host-managed-github-repo-allowlist.md) decision 2.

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
   `config repos approve`) walks each pending repository: Enter approves the
   current row and advances, Down skips (declines) and advances, Up returns
   to an earlier row to toggle it. `a`/`all` approves all, `n`/`none` declines
   all. A final summary shows the picked set and asks for confirmation before
   anything is written. Abort, EOF, or decline of the summary writes nothing
   and launches nothing.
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

## Consequences

- An operator can approve three of four detected repositories and launch with
  scope for exactly those three; the fourth stays declined until approved or
  revoked.
- Existing project stores must be recreated after the version bump.
