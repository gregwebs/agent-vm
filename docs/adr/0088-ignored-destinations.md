# ADR-0088: Ignored destinations: refused, recorded, never announced

## Status

Accepted for [#895](https://github.com/gregwebs/agent-vm/issues/895) (decisions 1–3
and 6). Release: **0.8.23**. Annotates
[ADR-0064](0064-read-only-refusal-feed.md) (the hint),
[ADR-0069](0069-in-terminal-access-prompt.md) (the access prompt) and
[ADR-0082](0082-macos-notification-helper.md) (the notification): each surface
skips an ignored refusal. Sits beside [ADR-0065](0065-project-allowance-record.md)
and [ADR-0066](0066-live-egress-allowances-and-writer.md) without changing them.

Decisions 4 and 5 are deferred to
[#904](https://github.com/gregwebs/agent-vm/issues/904): mutation from a refusal
row, and the project ignore store. Live mutation races announcements already
queued — the question, the banner and the coalescer's replay all hold counts from
before the change — and nearly all the correctness risk sits there. This ADR stays
the design source for both halves.

### What shipped, and what is still deferred

Release **0.8.24** ships the first, **read-only** part of #904: `agent-vm access
ignores [--session ID]`, over a new `v: 4` control-socket operation. It lists the
destinations each observable running launcher **adopted** — per session, per
source, first declaring tool in fold order, before any refusal exists — and marks
the names and TLS ports an applied grant already covers. The page is bounded,
validated and read-only; it advertises no capability and the client infers none
from the version.

That release deliberately does **not** read or create `ignores.json`, expose
either mutation, or change the log, hint, prompt, banner, `doctor` or the
declaration fold. Decisions 4 and 5 above — in-memory session mutation, the
project store, `ignore`/`unignore`, and the delivery fences a live change owes
already-queued output — remain deferred, and the deferred notes below still
apply.

### Prerequisite: bounded announcement obligations (#915)

[#915](https://github.com/gregwebs/agent-vm/issues/915) makes the three
announcement surfaces consume only what a session still owes. It is the
prerequisite for the deferred live mutation: a mutation must not announce an
obligation already cancelled, excluded or discharged on that surface. #915 adds
no verb, option, ignore store, `--project`, authority, socket operation, protocol
field, log field or CLI output. #916 (withdrawing bytes a writer already owns)
and #917 (mutable-mark acknowledgement) remain separate fences. Allow still wins;
the refusal table, refusal IDs, marks, attempt counts and grant resolution do
not change.

**Locked ingest to handoff.** One live owner admits an attempt and materializes
its presentation under the same live lock that bumps the raw revision and
assigns `Epoch`, `ViewGen`, `PubSeq` and the cut boundary. Cuts capture the last
already-ingested position inclusive per surface and lane; later attempts survive.
Timestamp, runtime revision and future record order never order attempts.

**Narrowed single-supplier rule.** Affected rows (declared ignores, cuts, or
settlement) present only attempts selected for that surface: count is the
selected postable debt, witness facts come from the latest selected attempt, and
`first_ms` from the earliest. Rows with no exclusion or cut keep the legacy raw
representation byte-for-byte, including a mixed HTTP/SNI row that combines one
attempt's name with another's site/IP. The single-supplier guarantee is narrowed
to affected rows.

**Typed carrier, bounded evidence and sparse overlay.** Announcement types live
in the private `refusal/announcement.rs` and are never serialized. Admitted
Host/DnsName rows retain at most 64 exact attempt records (ordinal, closed facts,
evidence, ignored flag) appended only after raw commit; rejected keys and bound
failures allocate no history or ordinal. The 65th admitted attempt latches an
incomplete presentation, never evicts or approximates. A typed snapshot is one
raw carrier plus sparse per-surface rows (Legacy follows raw; affected rows carry
Presented, Quiet or Incomplete with `ViewGen`, `cuts_epoch`, coverage and witness
provenance). Consumers do O(1) point lookups and never run an all-row selection
pass on read, fold, lag or flush.

**Ring and replacement ordering.** The shared 256-slot ring stays the legacy raw
update ring: cold sessions publish the same raw items in the same order and
readiness, with sparse affected changes riding on them. Only an active
projection's cut or withdrawal publishes a raw-less item. Every item gets a
monotone `PubSeq` under the live lock. Controlled receiver replacement drains the
old receiver into a bounded ordered inbox, replays items in `PubSeq` order
through the consumer's normal arbitration, reconciles a snapshot at its
`pub_seq` cutoff, then consumes live events with `pub_seq > cutoff`; it never
filters by raw revision. A controlled replacement reports `Incomplete` with a
typed reason on lag, missing/wrong-owner progress, a future cursor, an
unverifiable row, a source gap or an ambiguous handoff. Normal lag resnapshot is
repaired and silent.

**Discharge state machine.** Per-surface attempt states are explicit:
`Excluded{Cut|Ignore|Baseline}`, `Owed{wait}`, `Staged{op, frame}`,
`InFlight{op, cut_pending}`, `Delivered{op, cut_pending}`, `Answered{op, scope,
kind}`, `Declined{reason}` and `Withdrawn{op}`. `Baseline` is subscription scope,
not discharge. A Prompt frame reservation (`Queued`, `Reserved(fg)`, `Visible`)
is separate from handed-off question coverage: first-frame acceptance transitions
`Reserved` to `Visible`; `release_frame` returns only that reservation; answer
commit uses the visible handed-off coverage. `release_op` returns remaining
staged survivors after a cut, spawn failure or partial cancel. A matching Post
receipt settles only covered `InFlight(op)` attempts; an unknown outcome
(failure, timeout, `auth: notDetermined`, deny, child loss) releases surviving
attempts without settling.

**Authoritative-answer fence; offer gate; unchanged submit.** A completed grant
updates allowances state; an affected Prompt answer commit or Desktop pre-handoff
takes the allowances state lock, checks authoritative answers, then takes the
live lock and commits `try_begin_handoff` plus settlement atomically. Raw/offer
agreement is gated only at first-frame handoff (`Reserved` to `Visible`): a
witness/raw mismatch declines the question or discloses the Desktop limitation,
never promises a grant the raw row cannot resolve. After a valid handoff, submit
runs the unchanged raw-ID grant resolution and renders its existing refusal
result if raw authority drifted; reverse raw resolution still succeeds.

**Exact cold ledger and activation.** Each surface keeps a bounded `ColdLedger`
with exact admitted-ordinal interval receipts for answers, post acks, declines
and withdrawals (with answer kind and `OpGen`), completed Post ack coverage
(seq/kind/banner/op), deduped destination receipts (`never`, `AlreadyAnswered`,
Prompt settling), and the full Prompt shown+waiting question queue plus Desktop
pending/notified/acked/pending-op state. Lossless union compacts repeated
receipts; caps latch typed incomplete, never approximate. The immutable
subscription snapshot installs `baselines` that seed `Excluded{Baseline}` only;
`observed` progress is separate and never discharge. Activation (first mutable
mark or cut) imports under the live lock the exact baseline, observed debt,
terminal receipts, shown+waiting Prompt questions, and Desktop
pending/notified/acked/deadline dispositions before any affected handoff.

**Fixed-declaration affected rows without `Book`.** Fixed declarations never
construct or enter the mutable obligation `Book`. Their sparse overlay derives
Presented/Quiet/Incomplete at admission and exact receipt/disposition seams
(never on read, fold, lag or flush), using retained attempt history plus exact
cold ledger state. A completed Post ack settles only its exact coverage, so a
later mixed HTTP retry counts and witnesses only the new owed attempt. Cold
metrics keep projection and selection entry at zero.

**Final capture, journal and wait filter.** At `ended`, the owner freezes the
affected carrier with explicit per-lane cut floors, rejects later cut/ingest, and
starts a bounded ordered `FinalJournal` (64 entries) of every affected Driver
transition from capture through `Finish`, including ack, release, disposition and
auth abandonment. Finish applies the journal to a frozen copy, then composes
final affected debt only from reconciled `Owed` attempts whose retained wait is
postable at finish. An unexpired or queued Prompt question is not promoted;
expired or immediate debt posts once on persisted write, with no final Remove.
Legacy unaffected rows keep the existing final fold and an unread `Declined`
still creates no post. Overflow is typed `FinalJournalOverflow`, with no guessed
post.

**Hint phases, ticket, wake and limits.** The hint fence holds `Available`,
`Owed(ticket)`, `Committed(gen)` or `Claimed`, never conflating available with
spent. A ticket carries generation, epoch, admission position, exact target and
covered ordinal; a replacement generation re-arms the Prompt wait with no
further ingest and rejects stale fire or permit bytes. The cold path retains only
the single pending ticket and latches later announced/lost/gap observations; on
first activation an unknown suffix or gap reports
`Incomplete{SomeRefusalsNotRetained}` and does not guess. The active queue retains
64 candidates; the 65th latches the same incomplete notice. Normal suppression is
not incomplete.

**Fast-path boundary.** No announcement `Book` entry, selection pass or
unmarked-row authority derivation runs on a cold ingest, read, retry, lag or
flush. Only the first mutable mark or cut activates the projection and imports
cold state; fixed-declaration affected rows use bounded per-row derivation
instead. Test counters separate prohibited projection/selection/snapshot-pass
work from measured attempt-history, `by_id`, fixed derivation and cold import
cost.

**Existing log and recovery boundary.** The refusal log remains a display-only
v1 store with no live checkpoint. A log-only recovery request is always typed
`Incomplete{NoLiveCheckpoint}` and never replays the log as debt; a valid live
owner with retained progress recovers exactly even when disk is absent, stale or
damaged. There is no production restart path or recovery notice route in #915.
The fixed notice form is:

```text
==> Session <sid>: refusal announcements incomplete: <reason>; run `agent-vm access --session <sid>` to inspect retained refusals.
```

## Context

Some tools dial hosts they do not need. Signed in and working against
`agent-vm-standard:local`, `agy` had four names refused —
`play.googleapis.com`, `aicode.googleapis.com`, `lh3.googleusercontent.com`,
`www.gstatic.com` — with no functional loss; one minute of an unauthenticated run
logged 34 DNS refusals of the first. Every refusal is announced: a hint line once
per session, the access prompt on a relayed terminal, a macOS notification. The
only way to stop the announcements was to allow the names, which widens what
the guest can reach in order to get a quieter terminal.

## Decision

An **ignored destination** is an exact hostname whose network denials are
recorded but never announced. It grants nothing.

1. **Quiet, not hidden.** No hint, prompt or notification for an ignored
   refusal, and it uses none of them up: the once-per-session hint still goes to
   the first refusal that is not ignored. The project refusal log still records
   it, and `agent-vm access` lists it marked `ignored (<source>)`, still offering
   the allow command.
2. **Exact names, network denials only.** The hostname-allowance grammar
   ([ADR-0037](0037-hostname-egress-allowances.md)), matched per attempt by the
   same predicate `access allow` uses: an eligible DNS query or TLS name of that
   hostname is ignored, and an attempt no allowance can name — plain HTTP `Host`
   evidence included — is still announced. Addresses, policy locks, credential
   refusals and GitHub repository refusals cannot be ignored: those mean the agent
   tried to use something you have not approved.
3. **Declared on the tool.** `[[tools]] ignore_egress = [...]`, legal wherever
   `[[tools]]` is, under the existing whole-definition merge. It applies to a
   launch through the same closure that unions available tools' `network_requests`,
   so `agy`'s ignores travel with `agy`, including into a `shell` that provisions it.
4. **Or from a refusal row.** `agent-vm access ignore <ID>` ignores for this
   session, in memory and at once; `--project` also records it for every launch in
   this project. `access ignores` lists ignores with their source;
   `access unignore <DESTINATION> [--project|--session-only]` removes one. A
   declared ignore is owned by its config file and is removed there.

   > **Deferred to [#904](https://github.com/gregwebs/agent-vm/issues/904).** This
   > release declares ignores only: a session's ignore set is fixed when it
   > launches, and no command changes it. Mutating it would race announcements
   > already queued, which is where the correctness risk is.
5. **A separate, fail-loud store.** Project ignores live in
   `~/.config/agent-vm/ignores.json`, keyed like `allowances.json` by the project
   path's SHA-256. A damaged file is not applied, is named once, and is never
   rewritten, so announcements come back and nothing is lost.

   > **Deferred to [#904](https://github.com/gregwebs/agent-vm/issues/904).** There
   > is no ignore store yet, and a damaged one cannot be un-applied because nothing
   > is applied: every ignore in this release is declared in a `[[tools]]` block.
6. **Allow wins.** An ignore never refuses. When a launch's authority grants a
   name something also ignores, the granted traffic is allowed and the ignore is
   moot there — normal under composition, so silent at launch. Both decisions are
   per attempt: a grant is port-scoped and a plain HTTP attempt is never ignorable,
   so another port of that name can still be refused and quiet (an eligible TLS
   refusal matching the ignore) or refused and announced (a plain HTTP `Host`
   attempt, which no allowance can name). `doctor` marks a name its tool's
   own launch requests `moot: requested on port N`; the rest — a grant from a
   persisted `[network]` entry, a recorded project allowance, a flag or a live
   grant — is for `access ignores`
   ([#904](https://github.com/gregwebs/agent-vm/issues/904)) to report, because
   `doctor` has no set-scope input and cannot resolve them. One declaration that
   both requests and ignores a name contradicts itself and is refused at load.

   > **Reported, unchanged, in 0.8.24.** `agent-vm access ignores` now reports
   > exactly this join for running sessions: the adopted names from every applied
   > tier, with the TLS ports a grant already covers. It adds no rule to this
   > decision; it only makes the decision visible before a refusal exists.

## Considered options

- **Allow the noisy names.** Rejected: it trades a quieter terminal for a wider
  sandbox, and the tool works without them.
- **Suffix matching** (`*.googleapis.com`). Rejected for now: an ignore hides
  attempts, and a suffix over a shared CDN would hide a guest probing
  attacker-chosen subdomains — the signal the announcements exist for.
- **User-wide `[network]` ignores.** Deferred until asked for: the broadest blind
  spot, and the noise observed so far belongs to one tool.
- **Records inside `allowances.json`.** Rejected: that file is an authority store
  that refuses rather than heals, and a non-authority record there blurs the line
  between what is granted and what is merely displayed.
- **An "ignore" answer in the access prompt or the notification.** Deferred:
  catalog tools such as `agy` do not get the prompt yet (ADR-0069's slice 3b).
