# ADR-0088: Ignored destinations: refused, recorded, never announced

## Status

Accepted for [#895](https://github.com/gregwebs/agent-vm/issues/895) (decisions 1–3
and 6). Release: **0.8.23**. Annotates
[ADR-0064](0064-read-only-refusal-feed.md) (the hint),
[ADR-0069](0069-in-terminal-access-prompt.md) (the access prompt) and
[ADR-0082](0082-macos-notification-helper.md) (the notification): each surface
skips an ignored refusal. Sits beside [ADR-0065](0065-project-allowance-record.md)
and [ADR-0066](0066-live-egress-allowances-and-writer.md) without changing them.

Decisions 4 and 5 were deferred to
[#904](https://github.com/gregwebs/agent-vm/issues/904): mutation from a refusal
row, and the project ignore store. Both shipped in #956: session and project
ignores use ingest-ordered attempt facts, monotonic cutoffs, and one shared
first-write fence on the hint, prompt and desktop surfaces.

### What shipped, and what is still deferred

Release **0.8.24** ships the first, **read-only** part of #904: `agent-vm access
ignores [--session ID]`, over a new `v: 4` control-socket operation. It lists the
destinations each observable running launcher **adopted** — per session, per
source, first declaring tool in fold order, before any refusal exists — and marks
the names and TLS ports an applied grant already covers. The page is bounded,
validated and read-only; it advertises no capability and the client infers none
from the version.

That release was read-only. Issue #956 now ships the session mutation, the
project store, `ignore`/`unignore`, `access ignores` session/project sources, and
the pre-visibility fences those live changes owe queued output. Declared ignores
stay config-owned and report their declaring tool and source path.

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

   > **Implemented in #956.** `access ignore <ID>` adds an in-memory session
   > mark under the live lock and `access unignore <DESTINATION>` removes one;
   > `--project` also writes the project store after the launcher accepts the
   > row. Every refusal attempt has a session-global `ingest_seq`; an ignore
   > records a monotonic cutoff so an older `Update` cannot replay a cancelled
   > attempt after ignore + unignore. Each surface commits only on its first
   > accepted byte under the live lock: ignored queued work before that byte
   > writes nothing; after it, output is past visibility and never retracted or
   > duplicated. Visible prompts keep their validated allowance and stay
   > answerable.
5. **A separate, fail-loud store.** Project ignores live in
   `~/.config/agent-vm/ignores.json`, keyed like `allowances.json` by the project
   path's SHA-256. A damaged file is not applied, is named once, and is never
   rewritten, so announcements come back and nothing is lost.

   > **Implemented in #956.** Project ignores live in
   > `~/.config/agent-vm/ignores.json` under a separate `ignores.lock` and the
   > shared `manifest_store` kernel. Launches adopt this project's records beside
   > declared ignores and mark eligible refusals `ignored (project)`.
   > `access ignore --project` writes only after launcher acceptance; a partial
   > store failure preserves the session mark, names the concrete path once and
   > exits 1. A damaged, newer, untrusted, unreadable or unsettled store is not
   > applied, is never rewritten, and leaves refusals announced.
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

## Amendment: live and project ignores (#956)

- **Row model.** A `RefusalEntry` keeps one unignorable and one ignorable
  `AttemptFacts` slot, each tagged with the global `ingest_seq`; ignored and
  cut attempts bump history counts but never overwrite either slot. The
  announced view selects the surviving lane(s), keeps exact site/IP/name facts
  for a mixed HTTP `Host` + ignored TLS SNI row, and sums only surviving
  announced counts. `unignore` never lowers the cutoff.
- **First-write fence.** Hint (PTY writer and detached stderr), prompt `Enter`
  and desktop helper NDJSON each wait for writability outside the live lock,
  then under the live lock re-check the ticket and write the first byte with
  `O_NONBLOCK`. `WouldBlock` returns `Retry` with no commit. Before the first
  byte an ignore cancels with nothing written and (for the hint) promotes the
  earliest surviving announced attempt; after the first byte output is past
  visibility. Process-wide refcounted `O_NONBLOCK` management keeps aliased
  stdout/stderr flags coordinated and restores them when the last guard drops.
- **Prompt and ledger.** Ledger admission is a pure check; `owed` is recorded
  only after the first `Enter` byte succeeds. A rejected forced-cut `Enter`
  restores the saved pre-cut `VtState` before releasing held bytes or
  re-projecting. A visible question retains its validated `Allowance` and answers
  with it without re-resolving mutable row slots.
- **Desktop bounds.** Helper stdin writes are nonblocking with a 2 s
  `HELPER_WRITE_TIMEOUT`; `Remove` uses the same bound and `Quit` uses
  `min(HELPER_QUIT_WRITE_TIMEOUT, remaining QUIT_WAIT)`. A pre-first-byte ignore
  cancellation is normal (no failure, child stays healthy); a timeout/error
  before the first byte terminates the child and preserves acknowledged state;
  a partial line terminates the child, marks the banner ambiguous, settles via
  `on_post_unknown`, and the next pump reconciles.
- **Protocol and CLI.** Protocol v5 carries the combined ignores page with
  `tool`/`project`/`session` sources plus `ignore`/`unignore` mutations; v4
  clients asking for ignores are rejected with no fallback. `access ignores`
  joins project sources by exact `(name, record_id)`. Ignore commands never
  mutate effective egress, the assembled network policy or `allowances.json`.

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
