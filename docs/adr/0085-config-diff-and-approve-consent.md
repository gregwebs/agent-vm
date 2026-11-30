# ADR-0085: `config diff` and `config approve` bind consent to reviewed bytes

## Status

Accepted for [#739](https://github.com/gregwebs/agent-vm/issues/739) part B.
Release: **0.8.15**. Amends
[ADR-0077](0077-pinned-config-sources.md) Decision 3 (the review entry points and
the non-interactive approval) and
[ADR-0078](0078-project-config-writer.md)'s follow-on work (the project-config
revision fence). Part A of #739 shipped `config show` and `config rm` in 0.8.9;
part C (`config edit`) follows.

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
`config.toml` **while `pins.lock` is held** and refuses with `ConfigReplaced` if
the file is absent, symlinked, a different inode or different bytes. Verification
runs before any snapshot or manifest byte is written.

This takes no `config.lock` and adds no lock edge. ADR-0078 Decision 7 keeps
`config.lock` → `pins.lock` for `config rm` alone; an ordinary approval still
takes only `pins.lock`. The fence is a read of the config under the pin lock, not
a second writer, so it cannot deadlock with a save that holds `config.lock` and
never takes `pins.lock`.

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

## Decision 5: a live removal marker refuses both commands

`config rm`'s marker makes the pin store `InterruptedRotation`. `diff` and
`approve` check it before inspecting, so a config already unlinked by a paused or
crashed removal is reported as an unfinished removal that `config rm` can finish,
not as "nothing is pinned" or "nothing to approve". The write side is already
fenced by the store's generation check and by Decision 3's revision.

## Rejected alternatives

- **Commit the inspection's pending list.** That is the defect: a candidate the
  prompt filtered can be re-inserted by an answer that never showed it.
- **Fence on the config path.** The writer replaces by rename and a recreated path
  is a different file; identity plus digest is the reviewed revision.
- **Hold `config.lock` across the pin commit.** It would close a race Decision 3
  already narrows under the pin lock, at the cost of a second nesting edge for
  every approval. ADR-0078 already names `rm`'s single joint protocol.
- **A blind `--all`, or a conjunction over the flags supplied.** Both approve
  filesystem state or a subset rather than the exact set the operator read.
- **Truncate a large diff.** A partial transcript is not a review; both commands
  refuse as a whole and point at the digest-bound form.
- **A second commit path for `config approve`.** Every entry point calls
  `review_and_commit`/`commit_reviewed`, so `retained_keys` and the revision fence
  cannot be forgotten by one verb.

## Consequences

- `diff` and `approve` are the first non-launch entry points that commit pin
  state. `pins_cmd::gate` still owns the launch route; the built-ins never prompt
  before dispatch.
- Three mutation rows guard the new boundaries: an unreviewed candidate recorded,
  a skipped revision fence, and a `--expect` subset accepted. Each is hand-killed
  with `--only`.
- The exit-status contract moves help, USAGE and every status assertion together:
  `diff` prints a diff and exits 1, and exits 2 on trouble.
