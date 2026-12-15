# ADR-0085: `config diff` and `config approve` bind consent to reviewed bytes

## Status

Accepted for [#739](https://github.com/gregwebs/agent-vm/issues/739) parts B and C.
Release: **0.8.15** (`diff`, `approve`), **0.8.19** (`edit`). Amends
[ADR-0077](0077-pinned-config-sources.md) Decision 3 (the review entry points and
the non-interactive approval) and
[ADR-0078](0078-project-config-writer.md)'s follow-on work (the project-config
revision fence). Part A of #739 shipped `config show` and `config rm` in 0.8.9;
part C shipped `config edit` in 0.8.19 (Decision 6).

**Amended in 0.8.26 by #863.** Decision 3's fence re-reads the reviewed
revision through the store descriptor its locks were taken in
(`ProjectConfigStore::commit_fenced_pins`), not by pathname. A store renamed
aside and replaced by a same-bytes copy after the first revision check and
before the final store-name check now refuses as a displaced pin store
(`Displaced`) rather than as a replaced config (`ConfigReplaced`), provided
the commit reaches that final check; an unchanged batch can return success
earlier (for example when another commit already recorded the reviewed digest)
without writing `pins.json`. An earlier swap can return `IncarnationChanged`,
and a later swap is not covered. A refusal records no approval (`pins.json` is
not written), though the commit may already have taken `config.lock` and
staged snapshots in the held store. Decision 5 is not enforced by type across
the whole decision: `ProjectConfigStore::refuse_live_removal` returns a
point-in-time `NoLiveRemoval` witness that carries no lock and checks tier
association only in debug builds. `config diff` and `config approve` require
it for pinned-source inspection; `config edit` requires it for its initial
base snapshot, for the post-save advisory snapshot and the validation that
consumes that same witness, and for the reload validation after an approval,
but its retries take a plain snapshot; `config show` loads without it. The
type does not require a fresh check for each gated read, and does not exclude
a concurrent `config rm`.

## Context

ADR-0077 made approval a bounded foreground review reached only from a launch.
#739 adds `agent-vm config`, a pre-runtime built-in that must work when the config
will not load, so two commands now reach the same commit without a launch:
`config diff` to review, and `config approve` to record.

Three gaps had to close with them.

- The prompt filtered candidates a peer had approved since inspection, but the
  commit took the inspection's whole pending list. An eviction between the answer
  and the commit could re-insert an approval the operator never saw.
- `PinStore::update` fences the pin store's generation, not `config.toml`. A
  project config replaced between the answer and the commit would record
  approvals for a config nobody reviewed.
- A non-interactive flag set that approved only the sources the caller named let
  a script approve one of two pinned sources and leave the other.

## Decision 1: `diff` is a review, and its status is `diff(1)`'s

`config diff [SOURCE]...` inspects through the loader's verified project read,
reads the baseline from the manifest under `pins.lock`'s shared lock, renders the
same escaped transcript the prompt shows, and writes it to stdout. It never
creates a store or a lock, never prompts and never approves.

Exit status is the data, not an error: **0** when every `trust = false` source
matches an approved digest and nothing is printed, **1** when a diff was printed,
**2** for a read, size or output failure. A final stderr line names the changed
aliases, so the stdout transcript stays pipeable. A review that crosses a render
cap refuses as a whole with the `--expect` advice instead of printing a prefix.

## Decision 2: the prompt returns the exact reviewed set

`prompt::run` returns a `Reviewed` value: the `(key, digest)` pairs it showed and
was answered for, plus **witnesses**, the candidates the locked read already
found approved and therefore did not ask about. `commit_reviewed` inserts
`reviewed.approved` and nothing else — never the inspection's pending list, which
may name a candidate the operator never saw.

Witnesses are not approvals: they go into `CommitBatch::activate`, whose existing
state machine re-verifies each digest as still approved under the write lock. A
peer that evicts a witness between the answer and the commit makes the whole batch
`BatchStale`; nothing is inserted and the manifest is left byte-identical. So the
commit can insert only what was shown, and it cannot succeed over a review whose
already-answered half has been withdrawn.

## Decision 3: the commit fences on the project config revision it reviewed

The verified project read records a `ProjectRevision`: the opened file's
`(device, inode)` and the digest of the bytes it decoded. Inspections and pin
refusals carry it into the review batch; `PinStore::update_fenced` re-reads
`config.toml` and refuses with `ConfigReplaced` if the file is absent, symlinked,
a different inode or different bytes.

**What that guarantees, precisely:** no config writer that goes through
agent-vm can replace the file from the commit's first verification through the
`pins.json` rename, because the commit holds that writer's own lock across both
(measured: `image set-default` and `config rm` started inside the window block
and finish after the rename). A same-user write that takes no lock is **not**
excluded; it lands if it starts after the final check has read the file. That
interval measures 0.3–2.4 ms in practice, and the commit's own staging temporary
advertises its opening, so a watched store is entered on almost every attempt
(11 of 12 measured) rather than by luck. Microseconds would have been the wrong
word for it: this is aimable, not merely hittable.

The pin key is only the normalized source path, so an approval recorded under a
replacement would be **inherited** by that replacement — the same path and
digest with `allow = true` would make that source's image, mounts, network,
defaults and tools live authority the operator never reviewed. That is why the
fence is a lock protocol and not one read.

**What it does not bound.** The fence bounds the *record*, not the authority. The
project config is never itself part of a review, so the same out-of-band
`allow = true` reaches the same inheritance after any approval, with no window
and no crashed removal needed; closing that would take binding approvals to the
config's declarations, which this design does not do (ADR-0077 pins source
content). A future round should not try to close "R' inherits" with another
lock.

**How it is enforced.** A commit that records a review takes `config.lock`
first, then `pins.lock`, and holds both across the final revision verification
and the manifest rename, releasing `config.lock` only after the commit point.
The verification runs twice: once when the commit starts, so a refusal there
precedes every staged byte, and once immediately before the rename, under the
held pair. A refusal at the *final* check does not precede every staged byte: it
has already taken `config.lock` (creating it when absent) and written the
refused digest's snapshot. Neither is authority — a snapshot records bytes the
operator was shown, and `pins.json` is what grants them — but the earlier claim
was true only of the early refusal. The second check is load-bearing: 9 writes
that had passed the first check were refused by it.
The shared `pins_cmd::commit_reviewed` is the only commit, so the launch gate,
interactive `config approve` and `--expect` cannot grow a weaker path. This is
the order ADR-0078 Decision 7 establishes for `config rm`, and the only order any
commit needing both locks may use: a save takes `config.lock` alone and never
`pins.lock`, so no pair of commits can wait on each other. Prompts stay outside
both locks.

The residual is ADR-0078's accepted one, quantified above: a same-user write that
takes neither lock can land after the final check, aimably, and no lock can
exclude a process that takes none.

## Decision 4: `--expect` is a consent model, not a filter

Without a terminal, `config approve` requires
`--expect SOURCE=sha256:HEX` for every declared `trust = false` source. The
decision is a Verus kernel over one row per **declared** alias: the row holds
`inspected` and `digest_equal`, and the batch commits only when every row holds.
A missing source has no true row, so a subset of the caller's flags can never
satisfy it; an undeclared or `trust = true` alias is refused by inspection before
any source is read; a repeated alias is a usage error (status 2) before any store
work. A mismatch names the alias, the digest on disk and the expected one, and
advises `config diff`.

An already-approved digest the operator names is a witness: `commit_reviewed`
activates it under the lock and re-checks that it is still approved. It is never
inserted again as a fresh approval, so a named digest that a peer evicted refuses
the batch rather than gaining a new approval timestamp.

## Decision 5: a live removal marker refuses every command that reads or writes the config

`config rm`'s marker makes the pin store `InterruptedRotation`. `diff`,
`approve` and `edit` check it before inspecting, so a config already unlinked by
a paused or crashed removal is reported as an unfinished removal that `config rm`
can finish, not as "nothing is pinned" or "nothing to approve". The write side is
already fenced by the store's generation check and by Decision 3's revision.

`edit` checks it at every point it looks: before the first editor, after the save
and before the reload that follows an approval. That holds for a config that pins
no sources too, which never reads the pin store and so has only those checks. The
message names what that run wrote as well as the removal, because the file is
live. [USAGE](../../USAGE.md#managing-the-project-config-agent-vm-config) states
the operator's account of when the marker is visible.

## Decision 6: `config edit` is not a new publication or consent path

`config edit` is a surface over `ProjectConfigStore::save` and
`commit_reviewed`. It adds no writer and no consent kernel, so the properties of
Decision 3 apply to it unchanged: the approval commit inserts exactly what the
prompt showed, and it re-verifies the project-config revision it reviewed while
holding `config.lock` then `pins.lock`.

What it does add is a **published revision** receipt: `save`'s success variants
carry the route levels and `config.lock` identity it verified while holding that
lock, plus the revision — the `(device, inode)` of the staged descriptor and the
digest of the bytes it wrote. Validation, the advisory re-check, the approval
decision and the single reload all compare the file against that revision at the
verified read, before any decoding — so a peer's replacement is reported as `the
config changed after it was saved` and never as "your config does not load", and
a pending batch from any other revision may not start a review. A configuration
is therefore never approved, reported or blamed for bytes the operator was not
shown.

`edit` also splits its checks in two, deliberately:

- a **static** check before publishing, over the buffer only: TOML, retired and
  misplaced keys, the `[[sources]]` entry shape. It needs no store, so a buffer
  that cannot even parse is refused without publishing it.
- the **post-save** checks, which need the route, the authority token and the
  pins: the typed decode, `ALIAS:*` resolution, set tables, trust and approval.
  These run on the saved file, so their failure is "saved, but it does not load"
  — a live config that refuses launches — never "nothing was written".

The no-op branch is explicit: an unchanged existing file is validated against the
revision of the original snapshot and never reaches the writer, because `save`
can bootstrap `config.lock` on its way to `Unchanged`; an absent file whose
buffer still equals the seed does call `save`, because creating the config is the
acceptance criterion. A re-edit after a save takes a fresh snapshot and refuses
one that is not the base the save reported — its route levels, its `config.lock`
and its revision — rather than one compared against a snapshot of its own, which
would be taken after the writer released that lock and could already name a
different coordination epoch.

The editor is an argv, not text for a shell: `$VISUAL`/`$EDITOR` are tokenized by
an explicit grammar (no expansion, no pipeline) and the buffer is appended once,
as the last argument. The measured alternative — a `sh -c` splice — omitted the
buffer for `editor --wait # comment`, passed it twice for `"$@"` and `$1`, and
merged it into a preceding backslash.

## Rejected alternatives

- **Commit the inspection's pending list.** That is the defect: a candidate the
  prompt filtered can be re-inserted by an answer that never showed it.
- **Fence on the config path.** The writer replaces by rename and a recreated path
  is a different file; identity plus digest is the reviewed revision.
- **Verify the revision once, under `pins.lock` only.** That leaves the window the
  correctness review found: a writer could publish a replacement between the one
  check and the manifest rename, and the approval would be published under it.
  The pair and the second check are the fix, not a caveat to document.
- **A blind `--all`, or a conjunction over the flags supplied.** Both approve
  filesystem state or a subset rather than the exact set the operator read.
- **Validate semantic references before publishing.** Resolving `ALIAS:tool`, an
  `ALIAS:image`, a set table or a source's trust needs the store, the pins and
  the route; putting those before the save would either hold the store open
  across an editor or make an unloadable file look unwritten. The split stands:
  syntax before the save, semantics after it, and the message says which.
- **Edit the store file directly.** The operator's editor would then write the
  published file with no snapshot, no revision and no chance to refuse a stale
  base — and a crash inside the editor would leave a half-written config where
  `save`'s rename is atomic.
- **Truncate a large diff.** A partial transcript is not a review; both commands
  refuse as a whole and point at the digest-bound form.
- **A second commit path for `config approve`.** Every entry point calls
  `review_and_commit`/`commit_reviewed`, so `retained_keys` and the revision fence
  cannot be forgotten by one verb.

## Consequences

- `diff` and `approve` are the first non-launch entry points that commit pin
  state. `pins_cmd::gate` still owns the launch route; the built-ins never prompt
  before dispatch.
- Four mutation rows guard the new boundaries: an unreviewed candidate recorded,
  a skipped revision fence, a dropped `config.lock` pair, and a `--expect` subset
  accepted. Each is hand-killed with `--only`.
- The exit-status contract moves help, USAGE and every status assertion together:
  `diff` prints a diff and exits 1, and exits 2 on trouble.
