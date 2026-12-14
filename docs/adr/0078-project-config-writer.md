# ADR-0078: Project-config writer

## Status

Accepted for [#737](https://github.com/gregwebs/agent-vm/issues/737). Release:
**0.8.5**. Amends [ADR-0040](0040-persisted-user-network-authority.md),
[ADR-0067](0067-project-default-boot-image.md) and
[ADR-0073](0073-host-managed-project-config.md); complements
[ADR-0076](0076-sources-tables-trust-and-allow.md) and
[ADR-0077](0077-pinned-config-sources.md).

**Amended in 0.8.9 by #739 part A.** Decision 7 adds `config rm`'s
compare-and-unlink, the removal protocol's lock edge, and its announce-then-destroy
order.

**Amended in 0.8.15 by #739 part B (ADR-0085).** Decision 7's order is the rule for
every commit that needs both locks, not an exception for `rm`: `config rm` and the
approval commit both take `config.lock` then `pins.lock`, and neither holds
`pins.lock` across an editor or a prompt.

**Amended in 0.8.20 by #789 (F3, F4) and #829.** Decision 7's cleanup is a
bounded pass that a rerun retries rather than one that finishes, and a completed
removal no longer reports an unfinished cleanup as a failure; `image set-default`
reads the removal marker before it acquires anything (Decision 6); and `config
edit` re-asks its admission predicate at hand-off and hand-back, before the edited
copy is read.

**Amended in 0.8.26 by #863.** Decisions 1, 2 and 7 are owned by
`ProjectConfigStore` alone: `config.lock` is opened only in that module
(existing-lock reads such as `existing_bytes`, `snapshot` and `snapshot_raw`,
the shared `save`/`save_with` path, removal, and the reviewed pin commit's
`ReviewFence::acquire`); a refusal from the writer's walk carries its typed
kind, and callers classify it by that kind, not by matching its sentence; and
`config rm` is one call, `remove_config_and_pins`, whose typed outcome `rm`
renders after every lock is released. The pin store's marker and finish steps
require the proof that `config.lock` is held, and refuse a proof taken in a
different store directory, so a removal never unlinks `config.toml` without a
marker in the same store; removal either stages that marker or adopts a
`Rotating` header already present (left by a crashed `config rm`, or by an
interrupted reviewed pin commit that staged one with no manifest), deciding by
the header and manifest state rather than by who wrote it, the marker half
refuses `NotStaged`, and the finish half, which runs after the unlink, becomes
`RemovedWithPinCleanupWarning`.
Existing non-crash test interleavings through `AGENT_VM_TEST_CONFIG_GATE` are
kept.

## Context

`image set-default --image REF` saves the invoking project's explicit boot-image
reference in the host-managed project config. It must not reformat a user file
merely to change root `image`, and it must not approve OCI content.

The project store is authority-bearing state. A path check followed by a later
write walk could measure one route and publish through another. A writer held in
a directory after its name moves could publish into a detached tree. Acquisition
and approval remain separate authorities.

## Decision

1. **Observe without mutation; bootstrap only to publish.** `snapshot()` is a
   read: it creates no directory, lock, or file. Its route identity contains only
   the directory levels that existed, its lock identity is optional, and its file
   state is either identity-plus-bytes or explicit absence. `save()` alone may
   create the verified absent store, its first lock, or the first lock in an
   existing store. Its locked publication state always has a lock identity.

2. **Bind publication to the live route.** The descriptor walk opens and checks
   `$HOME`, `.config`, `agent-vm`, `projects/`, and the project store in order.
   `.config` and `agent-vm` may follow an admitted alias; `projects/` and the
   store never do. An admitted alias has fully controlled ancestry, its canonical
   spelling must name the opened descriptor, and it must not resolve inside the
   active project. “Inside” is tested against the captured project `(dev, ino)`;
   each level also checks that the captured project root still has that identity.

   Under `config.lock`, and immediately before `renameat`, the fence re-states
   every admitted name from its descriptor above it. Thus a moved `projects/`, a
   retargeted `.config` or `agent-vm` alias, a changed lock, or changed route
   authority is a typed displaced conflict. The final fence also re-measures the
   current destination boundary: regular-file type, owner, mode, link count,
   identity, size and owner-write permission, plus the current authority of every
   directory used to publish. Authority can change without changing identity,
   size, or link count.

   `ENOENT` means either an absent name or an existing link with a missing target.
   Only the former is created. A dangling alias is refused rather than created
   over. A newly created directory is `chmod`ed by name through its verified
   parent before it is opened: ownership, not access to the new entry, permits
   that repair, so a masking umask cannot make the walk fail after creation.

3. **Compare and publish every plan.** The planner's `Unchanged` means only that
   the measured bytes need no edit. It still enters compare-and-publish with the
   snapshot bytes. `ConfigSave::Unchanged` is only the writer's post-lock answer
   after the snapshot, route, lock, and live bytes compare. Absent-to-present,
   present-to-absent, identity or byte changes, and displaced route or lock are
   typed conflicts. #737 neither renames nor replaces a project directory.

4. **Splice one token or one root boundary.** A root string `image` value is
   replaced in place. If absent, one root assignment is inserted before the first
   real table or array-of-tables header; an absent file receives an explicit
   `[[sources]]` `home` seed. No serializer is a fallback. The insertion scan is
   bounded by the end of the last root value, so a multiline root string whose
   last line begins with `#` remains content, while a genuine table note stays
   with its table. Existing bytes retain their spelling, BOM, comments, tabs,
   mixed or CRLF line endings, and final-newline state. An existing zero-byte
   file receives an assignment with no final newline; an absent file is a separate
   seeded case. The inserted line uses an adjacent line ending, or LF when none
   exists.

5. **Refuse outside the narrow edit boundary.** Invalid UTF-8, invalid TOML,
   duplicate keys, a non-string root `image`, an unambiguously mis-scoped
   `image`, an unreadable or oversized file, an unsafe file, and an unsafe route
   refuse without repair, reseed, ownership repair, or chmod of an existing entry.
   A non-string root `image` includes the parser's line and column when available.
   A read whose descriptor size changes — growth or shrinkage, including growth
   below the cap — refuses: `the project config changed while it was being read,
   so nothing was written; read it again and repeat`. Valid TOML with an unrelated
   schema, source, or approval error may receive this narrow edit; its unrelated
   bytes and source declarations remain unchanged. The finite policy for tables
   that own an `image` is beside `RawConfig`, which owns those schema field names.

6. **Keep acquisition, approval, and config publication separate.**
   `image set-default` runs four stages in this order: **preflight** (a read-only
   look at the project config, the removal marker and the approval authority, which
   creates nothing and contacts no registry), **acquisition** of the typed target,
   **the approval comparison** for the same project, canonical reference and host
   platform, and **publication** under `config.lock` with the marker read again
   there (#789 F4). It writes no approval, retained default, or source
   pin. The acquisition's cache publication barrier remains held during
   publication (and until the success notice is attempted); `config.lock` is then
   acquired beneath that barrier. No cache, OCI, pin, or source lock is acquired
   from inside `config.lock`.

   Its success notice is: `Project boot image reference saved to the project
   config at <path>. Overrides and approvals are unchanged.`

7. **Removal is one protocol with one lock edge (#739).**
   [`ProjectConfigStore::remove`] compare-and-unlinks `config.toml` exactly as
   `save` compares and renames: `WalkMode::Open` only, the snapshot's route and
   lock identities, the under-lock raw-byte and identity comparison, the
   anchored fence, and a final destination check immediately before
   `unlinkat`. A read-only file is still removable (unlink needs the directory's
   write bit, not the file's); non-UTF-8 bytes are removable because the
   comparison is byte-wise. An absent store is `Absent` and creates no directory
   or lock.

   While `config.lock` is still held, the pin store's half of the protocol runs in
   two steps. **Before** the unlink it stages the marker: a `rotating` record whose
   manifest still names the previous generation, written under `pins.lock`. That
   state is `InterruptedRotation` to every reader that opens the pin store, so from
   the marker on no approval in the store can be read, compared or extended —
   including one a `config approve` had already reviewed, and including one that a
   reader would have found in the manifest bytes, which are still on disk. A read
   opens the pin store only when a source is pinned, so the marker is visible to
   reads while `config.toml` exists; with the config already unlinked, `config
   show` and `doctor` report a healthy configuration (no project config, nothing
   pinned) and exit 0, and the retry still completes the marker it finds. `show`
   does not open the store for its own sake: a damaged manifest must not block a
   project that declares no pinned source. After the unlink it unlinks `pins.json`
   through the verified store descriptor, attempts to finalize a new generation, and
   then attempts the bounded cleanup of the snapshot bytes; a header write that
   fails is reported and does not skip that cleanup. `pins.lock` keeps its inode
   and no directory is removed.

   The cleanup is one bounded pass — 2,048 entries scanned and 2,048 unlink
   attempts, where an attempt is charged before it is made — because the
   directory's population is not bounded by this protocol: a same-user peer or a
   hostile project can add names, and a removal may not do unbounded work while
   holding `config.lock` and `pins.lock`. By the time it runs, the revocation is
   already complete — no `pins.json` names an approval, whether or not the header
   write that finalizes the marker succeeded — so the leftovers are bytes nothing
   names, and a pass that stops short does not fail the removal: it
   exits 0. What it reports is what it did: the snapshots it removed (successful
   unlinks only, temporaries counted apart), the names it could not remove, and —
   for a pass that did not finish — why it stopped short. A rerun is another bounded pass from the directory's first entry, not a
   cursor: it can make no progress at all against a directory padded with names
   this cleanup does not own, and **byte reclamation is therefore not guaranteed
   by a completed removal** — only the revocation is. The residue is tracked
   separately (#834's reclamation ticket).

   That rerun is `sweep_leftovers`: with no config and no marker (the state a crash
   *inside* the cleanup leaves, since the marker is already finalized), `rm` takes
   `pins.lock`, requires `pins.json` to be absent — only `ENOENT` counts, and any
   other probe error refuses rather than admitting a sweep on the destructive path
   — requires an `init` or `live` header (snapshots are written before the
   `pins.json` rename, so a write that died before its rename leaves staged bytes
   under whichever header was current, and the lock is held, so nothing is
   mid-flight), and runs one more pass. It creates nothing (`pins.lock` must
   already exist), so a project that never committed or removed anything keeps its
   `nothing was removed` exit 0 and no new inode (#789 F3).

   Announcement precedes destruction because the reverse order is not a revocation:
   a marker written after the unlink leaves the crash window in which approvals are
   readable with no config to justify them, and a retried `rm` that finds no config
   would report `Absent` and exit 0 while the approvals stayed. With the marker
   first, a crash at any point leaves no usable approval, and the retry finishes the
   removal: with `config.toml` still present it repeats both steps, and with the
   config already gone it completes the marker it finds. An absent manifest is
   marked too, so a first-use review that observed the empty store cannot record
   approvals after the removal, and an observed store whose generation moved
   refuses the removal. A corrupt lock header is marked rather than refused —
   nothing can commit across a header this build cannot read — so `rm` remains the
   way out of a store whose pins are the reason it is being removed.

   A live marker also refuses a **replacement publication**: `save` reads it before
   its rename and answers `ConfigConflict::RemovalPending`, naming `agent-vm config
   rm`. A config published over a half-finished removal could never be approved
   against, so the peer is told the removal is pending instead of being handed a
   file that fails closed at its next read. `image set-default` reads the same
   marker **before** it acquires anything — one `WalkMode::Open` walk, so it
   creates nothing — and keeps the under-lock check above as the fence for a marker
   staged during acquisition. Without that order an unresolvable reference reports
   a registry failure and never mentions the removal that makes every approval in
   the store unreadable (#789 F4). The fence bounds **publication**, not the
   acquisition: preflight gives precedence only to a marker it observes, so a
   marker staged later does not undo an acquisition that already ran or reorder its
   diagnostic — the acquired content may already be in the cache, and an approval
   or stale-base refusal can still be reported first.

   The order is therefore `config.lock` → `pins.lock`, and `pins.lock` is never
   held across an editor or a prompt. `rm` is the first protocol to need both
   locks, not the only one: **any commit that needs both takes `config.lock`
   first, then `pins.lock`, and holds both across the work that must not be
   interleaved.** ADR-0085's approval commit is the second — it records a review
   under one project-config revision, so it holds the same pair from the final
   revision verification through the `pins.json` rename. One order, so two such
   commits can never wait on each other; a save takes `config.lock` alone and
   never `pins.lock`, so it is never part of a cycle. Without `rm`'s edge a peer
   could publish a replacement config and approve it between the unlink and the
   pin reset, and `rm` would erase approvals for a config it did not remove.

## Consequences

- `image set-default --image REF` saves `REF` as root `image` in this project's
  `config.toml`. It does not write `default-image.json`; the retained default is
  a lower-precedence fallback.
- A typed conflict reports `the project config changed after it was read, so
  nothing was written; read it again and repeat`, `the project config store or its
  config.lock changed after it was read, so nothing was written`, or — when a
  removal marker is live — `a source pin removal is pending in this project, so
  nothing was written; run `agent-vm config rm` to finish it, which also deletes
  this project's config file if one is still there`. Review the current project config and repeat the
  command against the intended root `image`, or finish the removal; the refused
  save changed nothing.
- A resulting file can be valid TOML yet fail the configuration loader for an
  unrelated schema, source, or approval problem. A successful narrow write does
  not claim that the catalog loads.
- `image show` reports the project-config reference when it wins. `doctor`
  diagnoses the configuration independently and can report a project selection
  while exiting non-zero for another problem.
- A newly supplied `ALIAS:image` is a parser refusal (status 2), before
  acquisition or a write. Its value-free advice is `set-default saves image =
  "REF" in the project config, where <alias>:image selects a sourced file's image
  instead of naming one; spell an OCI image tagged "image" with its registry (for
  example docker.io/library/NAME:image)`. Runtime refusals, including acquisition,
  approval mismatch, and typed save conflict, exit 1. Runtime errors redact
  stored/default references; `image show` and `image pins` are the explicit
  disclosure surfaces.
- If an existing approval names a different child, the command writes nothing.
  For an in-use held reference, the advice is `Re-resolve and approve the held
  reference with `agent-vm image pull --image REF` (it replaces that reference's
  approval with what it acquires now), or re-run image set-default with the
  immutable digest reference (repo@sha256:...) of the content you intend.` For
  any target, reacquire the intended immutable digest and run `image set-default`
  with that digest to roll back. A digest does not bypass OCI authority.
- The editor UX belongs to #739. This record supplies snapshot and
  compare-and-publish, not an editor, retained temporary buffer, full edited-config
  validation, `show`, `diff` or `approve`. `rm` is Decision 7: it removes
  `config.toml`, not the store directory or either lock.

## Rejected alternatives

- **A path classifier followed by a second walk:** the classifier and the write
  could describe different routes. The descriptor walk is the measured route.
- **Re-serialising with `toml_edit`:** the pinned `DocumentMut::to_string`
  normalises CRLF to LF, adds a missing final newline, and moves a leading comment
  below an inserted root key.
- **Replacing the project directory:** a concurrent or stale writer could publish
  into a detached directory; the permanent directory and lock preserve the
  coordination identity.
- **Leaving approval outside `config.lock`:** config publication writes no
  approval, so approval needed no config lock while it verified nothing. It does
  verify: the commit is bound to one project-config revision, and the pin key is
  only the source path, so a replacement published after the check would inherit
  the approval (ADR-0085). One specified order covers every such protocol —
  config first, then pins, config's lock held across both (Decision 7) — so the
  pair needs no second rule. A best-effort baseline recording still approves
  nothing and keeps taking only `pins.lock`.

## Accepted limits

- The final fence and `renameat` are separate operations. A same-user `chmod` or
  rename can land in that gap. ADR-0085's approval commit narrows the gap
  further by holding `config.lock` across it, which excludes every writer that
  goes through agent-vm, but a same-user write that takes no lock still lands if
  it starts after the final check: a measured 0.3–2.4 ms, signalled by the
  staging temporary, so an aiming process enters it almost every time. The
  approval fence therefore bounds the record, not who may edit a project config.
- Alias ancestry is verified during the walk. If a parent is replaced later, the
  replacement is caught only when that level's own canonical-identity tie is
  checked.
- The captured project-root identity is not part of the publish fence. It cannot
  redirect the store, because publication is descriptor-bound.
- A completed `config rm` does not guarantee that every snapshot file is gone. Its
  cleanup is a bounded pass, and a rerun walks the directory from its first entry
  again rather than continuing where the last one stopped, so a directory padded
  with names the cleanup does not own can keep snapshot bytes indefinitely. Those
  bytes are not authority: no `pins.json` names them and no marker is unfinalized.
  Reclaiming them is tracked as its own ticket (#834).
- There is no power-loss durability promise: the writer calls `File::flush`, not
  `fsync`, and `TempEntry` cleanup only attempts unlink.
- POSIX mode checks do not predict ACLs, filesystem flags, or read-only mounts;
  the measurable result is a commit syscall failure.
- A moved tag can acquire B while a contemporaneous approval of A for the same
  canonical reference wins the next launch. The command saves a reference, not a
  digest. When that saved project-config selection wins, the launch banner prints
  its reference, not the digest, which is where this accepted window can mislead
  a user.

## Follow-on work

#739 inherits the verified writer's snapshot and compare-and-publish seam. Config
publication writes no approval and ordinary approval writes no config; `config rm`
and the review commit are joint protocols, and both use Decision 7's order.
**Amended in 0.8.15 by
[ADR-0085](0085-config-diff-and-approve-consent.md):** `config diff` and
`config approve` read the project config's revision and the commit re-verifies it,
holding `config.lock` then `pins.lock` from the final verification through the
`pins.json` rename, so an approval cannot be recorded for a config that a writer
replaced — the pair stops the writer, and the second check catches a same-user
write that has completed before it reads. Decision 7's order is therefore the order every commit that needs both locks
uses, not `rm`'s alone. **Amended in 0.8.19:** `config edit` (ADR-0085
Decision 6) uses the same pair and the same order, and it is the first caller to
bind its validation and its approval to the revision `save` returned. #749 owns
`default_tools`, `use_tools`, and `RawConfig`; the writer preserves those keys
byte-for-byte and adds neither fields nor a schema registry.

## References

- [ADR-0073](0073-host-managed-project-config.md) — project-config route and
  read authority.
- [ADR-0076](0076-sources-tables-trust-and-allow.md) and
  [ADR-0077](0077-pinned-config-sources.md) — source semantics and pins.
- `crates/agent-vm/src/project_config_writer.rs` — verified writer and exact
  byte-edit planner.
- `crates/agent-vm/src/boot_image/upgrade.rs` — command ordering and notices.
