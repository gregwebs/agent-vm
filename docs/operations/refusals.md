# Refusals

Seeing what a sandbox refused, answering in the terminal, and macOS notifications.

## Seeing what the sandbox refused

The runtime refuses a guest's egress attempt and records why: the site that
decided, whether the policy was yours or the platform's, the protocol, the
destination, and any name the guest supplied. `agent-vm access` shows that list
for the current project — from the sessions running right now, and from the
project's own refusal log afterwards.

```bash
agent-vm access                       # the last 24 hours
agent-vm access --all                 # the whole retained log
agent-vm access --session 3f9a12c4    # one live or logged session
```

```text
ID        KIND            DESTINATION                                                         COUNT  FIRST-SEEN         LAST-SEEN          SESSION          ACTION
46d712fd  network denial  tcp 203.0.113.10:443 · api.example.com (DNS cache, guest-supplied)  3      2025-10-09 08:50Z  2025-10-09 08:52Z  running          run `agent-vm access allow 46d712fd --session 3f9a12c4` (session) or `agent-vm access allow 46d712fd --session 3f9a12c4 --project`
88f5da9d  network denial  tcp cdn.example:443 (SNI, guest-supplied) · last IP 198.51.100.8    2      2025-10-09 08:51Z  2025-10-09 08:53Z  ended (unclean)  session ended; run `agent-vm access allow 88f5da9d --session 0e0f1011 --project`
a00b2078  policy lock     tcp 10.0.0.7:53                                                     1      2025-10-09 08:49Z  2025-10-09 08:49Z  ended            can't be allowed: platform policy
```

**Refusals coalesce.** One row is one destination in one session, and one row per
credential for a credential refusal: two credentials refused at the same
destination have two remedies, so they never share a row. The destination is what
an allowance would have to name, so a name the guest supplied over TLS SNI or an
HTTP `Host` is the destination, with the address kept as evidence; a DNS answer
the guest's own resolver produced is evidence, and the address is the destination;
a name the guest asked the resolver for is the destination. Every guest-supplied
name is marked and escaped — it is text, never a fact.

**The ID is stable.** Eight hex digits, derived once from the session, the
destination and — for a credential refusal — the credential, stored in the log and
never recomputed, so a row you copied from a run is the same row after the session
ends. The same ID appearing in two sessions is flagged in a footer and never
renamed: an ID is unique within one session, not across them.

**The time columns** are when this destination was first and last refused in that
session, to the minute. The first sighting survives later ones. Minute precision
cannot tell 50 attempts in one minute from a single one, so it is `COUNT`, not the
two columns, that separates a single burst from a refusal that keeps recurring.

**The session column** is one of `running`, `running (no control socket)`,
`ended`, `ended (unclean)` or `not responding`. A session that bound no control
socket (a state root too deep for the kernel's socket path limit, or a busy log)
is still listed from the log while its heartbeat is fresh; one that stopped
without cleaning up is `ended (unclean)`.

**The action column names the one command that would change that row's session's
decision, or which allowance already names it, or why no command can.** A row is
one destination in one session, and an eight-hex refusal ID is unique only within
its session (see above), so every command carries `--session`; a bare ID could
name a row in another session too. On a `running` session the row offers both
scopes:

```text
run `agent-vm access allow 46d712fd --session 3f9a12c4` (session) or `agent-vm access allow 46d712fd --session 3f9a12c4 --project`
```

An **ended** session is offered `--project` only. That writes the record the next
launch of this project reads, and can never mutate a live session:

```text
session ended; run `agent-vm access allow 88f5da9d --session 0e0f1011 --project`
```

A session that cannot confirm a live change (`not responding`, `running (no
control socket)`) is offered no command, only `session cannot confirm live change;
relaunch with --allow-egress`. A network denial no allowance can name prints the
reason rather than a command `access allow` would reject: `this hostname was seen
over plain HTTP, so an allowance cannot name a port for it without allowing every
name on that port`, or `this refusal was observed at <site>, which this command
cannot turn into an allowance`.

**Some refusals can never be allowed**, and each names the boundary that holds it:
`can't be allowed: platform policy` is the deployment floor; `can't be allowed
here: credential policy` is the credential boundary; `can't be allowed: built-in
rule <site>` is an engine rule no allowance reaches. A credential refusal goes on
to state the credential, where the placeholder was sent and why its secret could
not serve it:

```text
can't be allowed here: credential policy; MSB_AGENT_VM_ANTHROPIC_UNUSED was sent in a request header, and its secret does not cover the destination
```

A record that does not name the credential says "a credential"; one that does not
say where or why leaves that part out, and a record that says none of them keeps
the bare sentence: a missing field means the record did not say, never that
nothing was refused.

When a **project allowance** names the destination, the cell reads:

```text
recorded project allowance tcp://[203.0.113.10/32]:443 (2025-11-09 09:22Z); not confirmed for this session
```

That is a claim about a file, not about the session that refused: the record
exists, for this project, with that destination and that timestamp. **Not
confirmed for this session** means exactly what it says — the command cannot see
whether the session that made the refusal had the record in force. It may not
have: the session may predate the record, the record may have been unusable at
that launch, a hostname record may have been skipped under a host proxy, the
guest may have connected without a DNS binding the record could match, or an
address record may still have been refused on a port another hostname
intercepts (plain TCP must then be TLS with an SNI). See
[Project allowances](egress.md#project-allowances-the-record).

**Footers, never rows.** A count appears under the table when the runtime decided
refusals it did not write (`suppressed`), when a session hit its per-session limit
(`lost`), when the log rotated past what the launcher could read (`some refusals
were missed (count unknown)`), and when whole sessions were evicted to keep the
log bounded. A missed rotation cannot be counted — the records are gone — so the
footer says so instead of inventing a number.

**One hint.** The first refusal in a session prints once on stderr, naming what
was refused:

```text
==> The sandbox refused a guest network request for cdn.example; run `agent-vm access` to see refusals (shown once per session)
```

The name is the destination an allowance would mention — the DNS name the guest
asked for, or the name in its SNI or `Host` header — and the address the guest
used stands in when the record carried no usable name. A name is printed only in
its DNS shape, so a guest cannot make the line say anything else; when nothing can
be named, the line is printed without a destination.

On a direct launch whose terminal the launcher relays (`agent-vm run …` /
`agent-vm -- …` resolved to a terminal), the launcher also asks about the refusal
in that terminal — see *Answering a refusal in the terminal* below. There the
question is the notice, so this line is not printed as well: one notice, not two.

### Ignoring a refused hostname

Some tools dial hosts they do not need. A tool declaration can **ignore** an exact
hostname: its refusals are still refused and still recorded, and they are simply
not announced. Add the field to the declaration that already wins the verb, and
keep its other fields:

```toml
[[tools]]
name = "agy"
command = "agy"
args = ["--profile", "work"]                     # keep what the tool already declares
network_requests = ["api.example.com"]           # keep those too
ignore_egress = ["aicode.googleapis.com", "play.googleapis.com"]
```

`agent-vm doctor`'s tool row names the file that declares the verb in its
`source=` column; that is the file, and the `[[tools]]` block, to edit. A second
declaration of the same name in the same file is a load error.

An ignore is matched **per attempt**, and only an attempt an allowance could name
is eligible:

- a **DNS query** or a **TLS name** (SNI, or a `tcp-hostname`) of that exact
  hostname is ignored;
- a name the runtime only saw in a plain HTTP `Host` header is **not** ignorable —
  no allowance can name a port for it — so that attempt is still announced;
- an address, a policy lock, a credential refusal and a GitHub repository refusal
  are not ignorable either: those say the agent tried to use something you have not
  approved.

What that changes, and what it does not:

- **No hint, no question, no banner** for an eligible refusal of that name, and
  none of the three is used up: the hint goes to the first refusal that is **not**
  ignored, and an ignored attempt is never offered as a question or counted in a
  banner.
- **It grants nothing.** The destination stays refused. An ignore is not a third
  answer beside allow and refuse; it only changes whether a refusal is announced.
- **It is listed.** `agent-vm access` marks each ignored row in ACTION, before the
  allow command it still offers. The label is display metadata read back from the
  project refusal log — the tool that declared the ignore when the row was
  recorded — not proof of the current configuration, so a hand-edited or older log
  can attribute a row to a tool your config no longer declares:

  ```text
  ignored (tool agy); run `agent-vm access allow 1a2b3c4d --session 3f9a12c4` (session) or `agent-vm access allow 1a2b3c4d --session 3f9a12c4 --project`
  ignored (tool agy); session ended; run `agent-vm access allow 1a2b3c4d --session 3f9a12c4 --project`
  ```

  A row that mixed announced and ignored attempts says so: `ignored (tool agy) for
  1 of 2; ` and then its usual action. The COUNT column is always every attempt
  (the stored rows and the display count); the question and the banner count only
  the selected announced attempts. For an affected mixed row the announced facts,
  witness and count come from the selected attempts only. A row with no exclusion
  or cut keeps the legacy representation, including a mixed HTTP/SNI row that
  mixes one attempt's name with another's site/IP — the single-supplier guarantee
  is narrowed to affected rows. `ignored (tool agy)` names the tool whose
  declaration the ignore came from, and a name two tools ignore is still one row
  with one label.
- **Exact names only.** `ignore_egress` takes the hostname allowance grammar with
  no scheme and no port, so one entry covers every port a name is refused on —
  unlike an allowance, which is port-scoped. A subdomain is a different name.
- **It travels with the tool.** The list folds over the same `tools` closure a
  launch provisions, so a `shell` that provisions the tool ignores its names too.
  Every tier may declare one; at most 64 names. One declaration that both requests
  and ignores a name contradicts itself and is refused at load.
- **Allow wins, for the traffic the grant covers.** An ignore never refuses, and a
  grant never silences: both are decided per attempt, so a name that one composed
  tool requests and another ignores can do all three things at once. Take a launch
  whose closure requests `x.example` on port 443 and also ignores `x.example`:
  - its **443 traffic** is allowed by the grant, so it is never refused and no row
    appears;
  - an **eligible TLS refusal of `x.example` on 8443** matches no grant (a grant is
    port-scoped) and is still an ignored destination, so the row is marked
    `ignored (tool …)` and is quiet;
  - a **plain HTTP `Host` attempt of `x.example` on 8443** is not ignorable at all
    (no allowance can name its port), so it is announced as usual.

  `doctor` marks the moot entry — `ignore_egress=x.example (moot: requested on port
  443)`, or `ports 443/8443` when both are requested — naming the ports, because a
  grant covers neither every port nor a plain HTTP attempt. A grant from a
  persisted `[network]` entry, a recorded project allowance or a flag is not
  evaluated there, and granted traffic produces no refusal row at all.
- **What an older build costs.** The mark is a field in the project refusal log
  that older builds do not know. An older `agent-vm` that rewrites
  `refusals.json` re-encodes every session without it, so ended and socketless
  sessions lose their marks; the rows and their counts survive, and a running new
  build's live view is unaffected.

#### Session and project ignore and unignore

For a refusal already recorded, ignore its destination for this session, and
with `--project` for every next launch of this project:

```text
agent-vm access ignore <ID> [--session ID] [--project]
agent-vm access unignore <DESTINATION> [--session ID] [--project|--session-only]
```

`ignore` defaults to this session's in-memory mark; `--project` applies it to
the session at once and records it in `~/.config/agent-vm/ignores.json` for
every next launch in this project (any tool), after the launcher validates the
row. `unignore` defaults to removing both the session mark and the project
record; `--project` removes only the project record and `--session-only` removes
only the live mark. Neither verb changes effective egress, the assembled network
policy, or `allowances.json`. `ignore` accepts a refusal ID (the same ID and
`--session` disambiguation as `access allow`) and derives the canonical hostname
from the row; invalid rows and plain-HTTP-only rows are refused
(`NotIgnorable`, exit 1). A mixed HTTP-first/later-SNI row resolves to its
eligible hostname attempt; only Name-lane attempts are excluded and plain HTTP
stays announced.

**Project store contract.** The store is version 1 JSON, keyed by the project
path's SHA-256 (`project::digest_hex_of`) with the absolute `path` as its
preimage, at most 4,096 records and 1 MiB, unique by `(project, canonical name)`,
with fresh 32-hex `record_id` values and nonnegative display-only timestamps. A
read uses a nonblocking no-follow descriptor, classifies version before size,
decodes bounded, retries a replaced descriptor to `Unsettled`, and is validated
before filtering to this project. A write takes the separate `ignores.lock`,
verifies the directory, re-reads the whole store under the lock, and replaces
the file atomically at 0600. A damaged, untrusted, newer, unreadable or unsettled
store is not applied, is named once, and is never rewritten; launches then
announce every refusal from it. The CLI writes a project record only after the
launcher accepts the row: invalid rows, older/newer/unsupported/ending/
unreachable/unknown launcher outcomes and ended/socketless/no-socket sessions
write nothing. If the store write fails after the session mark applies, the
session mark stands, the store is unchanged, and the command exits 1. Removing a
project record never changes a running session's adopted copy: that session
keeps ignoring until relaunch.

Side effects by reachable state (session mark / project store):

| state | `ignore --project` | `unignore` (default) | `unignore --project` | `unignore --session-only` |
|---|---|---|---|---|
| reachable v5 launcher, accepted row | session applied, then record written | session removed, then record removed | record removed | session removed only |
| already present / already applied | session unchanged, record written idempotently | session removed, record removed | record removed | session removed only |
| invalid row, not ignorable, full, declared, ending, superseded | no session change, no record written | no change | config/store untouched | no change |
| older / newer / unsupported launcher | no record written | no store change (session outcome refused) | record removed independently | no store change |
| unknown transport (post-write EOF/timeout) | no record written | no store change | record removed independently | no store change |
| ended / socketless / no socket | no record written | store removed, session reported unconfirmed (exit 1) | record removed independently | session reported unconfirmed (exit 1) |
| no active session | n/a (needs a live row) | record removed, no session change | record removed | no change (exit 0) |
| store failure after session mutation | session mark stands, store bytes untouched, exit 1 | record failure reported, exit 1 | record failure reported, exit 1 | n/a |
| damaged / unreadable / newer store | session mark may apply, record write refused, bytes untouched, exit 1 | record write refused, bytes untouched, exit 1 | record write refused, bytes untouched, exit 1 | n/a |

A declared ignore (`[[tools]] ignore_egress`) is owned by its config file:
`ignore` prints `already ignored by tool <tool> in <source>; nothing changed`
(exit 0), and `unignore` exits 1 pointing at that tool's `ignore_egress` in that
literal source path. The CLI stays offline; the source path comes from the
launcher. `unignore` removes only a session mark; old excluded attempts stay
excluded and the next refusal of that name is announced normally.

A session ignore cancels only queued, not-yet-visible work made solely of named
attempts. Commit boundaries: Hint — an owed ticket is cancelled unspent, a
committed/claimed line is untouched. Prompt — a queued or pre-Enter question is
cancelled (held bytes released, no decline signal); once the writer accepts the
Enter frame the visible question stays answerable, and a close without answer
maps ignored attempts to `Excluded{Ignore}`. Desktop — a staged pre-handoff post
is cancelled with no `Post`; a sent Post is never cancelled, and on ack failure or
timeout named attempts become `Excluded{Ignore}` without retry. A sent but
unacknowledged Post therefore may already be showing: an acknowledged banner is
kept as context with no `Remove`, excluded from later banners until a new refusal.

Retry identity is a fresh `RecordId` per invocation; retrying an observed old
record id after unignore/re-add is `Superseded` and never re-applies or removes a
newer mark. Client transport outcomes: failure before any request byte is
`Unreachable` (nothing changed); any post-write EOF/timeout/malformed or
unrecognized reply is `Unknown` (`may have been applied`; re-running with a
fresh record is safe). Only well-formed pre-apply errors are definitive
refusals: `unsupported-version` is classified by its `supported` list regardless
of the reply's `v` (older launchers answer at their own protocol version), and a
v5 `bad-request` is `Unsupported`; a wrong-version `bad-request` is `Unknown`.
Live mutations are refused while a session is ending. `--record-id` is internal
and rejected by clap; `--project` and `--session-only` are accepted where
documented and conflict on `unignore`.

See [ADR-0088](../adr/0088-ignored-destinations.md), and
[`ignore_egress`](../../USAGE.md#tools) for the field.

### Seeing what a running session ignored

`agent-vm access ignores [--session ID]` lists the destinations a launch
**adopted**, per session and per source, whether or not anything has been refused
yet:

Captured from a two-launch fixture (each launch draws its own session ID):

```text
$ agent-vm access ignores
Scope: sessions observed through project sockets and the retained refusal log. Sessions without either may be missing.
SESSION   SOURCE    ADOPTION  COVERAGE               DESTINATION
57c465b5  tool agy  adopted   moot: TLS port 443     aicode.googleapis.com
57c465b5  tool agy  adopted   no applied name grant  play.googleapis.com
SESSION   SOURCE      ADOPTION  COVERAGE             DESTINATION
e309ff06  tool build  adopted   moot: TLS port 8443  www.gstatic.com
```

Each session is its own block, sorted by session ID, because the columns are per
session and a reader compares one session's rows with another's.

Two observations are joined here, never one number:

```text
declaration (ignore_egress, folded at launch)   applied authority (the runtime)
        │                                               │
        ▼                                               ▼
   adopted sources                             TLS ports already granted
        └──────────────► one row per name ◄─────────────┘
                     ADOPTION + COVERAGE
```

- **Adoption** is what a launch declared or adopted from the project store plus
  its active session marks. Tool and session sources always print `adopted` and
  `session`; the record id travels on the wire for fence validation and join
  identity but is not displayed. Older v4 launchers fall back to the tool-only
  page. The tool label is the **first declaring tool in fold order**, clipped
  visibly (`tool agy (label clipped)`) when it has to be shortened, and a name
  two tools ignore is still one destination under the first declarer. A config
  edit made after the launch prepared changes nothing here: relaunch to change
  it. Two launches can therefore give different answers, and naming one never
  imports the other's sources.
- **Project source join rules.** The launcher reports a `project` source with the
  exact `record_id` it adopted at launch. The CLI joins that against the current
  store by `(canonical name, record_id)`: the matching row is `adopted`; an
  adopted record absent or replaced in the store is `adopted (forgotten in store;
  still in force)`; a damaged, unreadable or newer store is `adopted (store
  unknown)` with one warning naming the file; a store row this session did not
  adopt (for example added after launch) is a `project` row marked `not adopted
  (next launch)`; when no store is configured (`$HOME` unset) the join is `not
  applicable` (`adopted (store not applicable)`). Tool and session sources never
  use the store join. A tool's adoption of a name therefore never proves a newly
  recorded project source was adopted, and a forgotten row still in force is
  reported rather than omitted.
- **Coverage** is that session's **applied** authority, per port. `moot: TLS port
  443` means the runtime holds an applied **hostname grant** for that name on TLS
  port 443, so an ignore has nothing of its own to act on there. `no applied name
  grant` means no applied row names it, so an eligible refusal stays quiet.
  `starting; no applied grant` means the runtime has not attached yet. `unknown`
  means the authority could not be read or contradicted itself.

  The cell is a fact about **that grant row**, and nothing more. It is not a
  promise about connectivity: a credential rule, a GitHub repository rule, a
  policy lock or a platform decision can still refuse the attempt, and the
  listing evaluates no attempt at all. It is not a promise about the port either:
  a plain HTTP `Host` attempt of the same name on 443 is still announced, because
  no allowance can name a plain-HTTP port. `access egress` is the command that
  shows what a session may reach.

A grant is port-scoped, so a name can be moot on 443 and still ignored on 8443.
A queued grant makes nothing moot: it has not reached the runtime. An authority
whose revision is impossible is `unknown`, not a grant: no policy revision at all
for a row that claims to be applied, `policy_revision: 0`, a live swap below
revision 2 (the runtime attaches at 1 and confirms a swap at 2 or later), or a row
applied above the revision the session reached.

**Scope.** Without `--session`, the report starts with the scope line above and
covers the sessions it can observe through this project's control sockets and its
retained refusal log. There is no registry: a launch that wrote no socket and no
retained heartbeat is invisible, and even a healthy log can evict a session whose
launcher is still running. So:

- a project with no sessions directory prints the scope line and `No running
  session observed in this project.` and exits 0, creating nothing;
- a damaged, unreadable or newer refusal log, a directory that disappeared after
  it was opened, a socket that refused the connection, or any session whose
  ignored destinations could not be read makes the project-wide result
  **incomplete**: verified sessions are still listed, the reason is on stderr,
  and the exit status is 1. A zero status covers only the observed set;
- `--session ID` is that session's own answer. A verified live answer exits 0 even
  while unrelated sessions, the directory or the log are failing; a session that
  cannot answer says `ignored destinations unknown: …` and exits 1, and a session
  whose status cannot be established at all says so rather than guessing from the
  log.

**Read-only.** Listing an ignore creates and changes nothing: no
`allowances.json`, no new `ignores.json`, no refusal snapshot, no assembled
policy, and no VM, image, valid tool config or credential lookup is needed to
run it. It reads `ignores.json` only to join the project source; a damaged store
is named once and never rewritten. `access ignore`/`access unignore` change only
the live session marks and, when the project scope applies, the project store.

### Answering a refusal in the terminal

A **direct command launched on a terminal** gets an in-terminal question about
each network refusal. The guest keeps running; what waits is its terminal output
while the question is up. A refusal of an ignored destination is never asked
about, and a question for a row that mixed attempts counts only the announced
ones (see [Ignoring a refused hostname](#ignoring-a-refused-hostname)).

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

- **Which launches.** Only `run`/`--` with a terminal on stdin *and* stdout. The
  catalog tools (`claude`, `pi`, …) and `shell` keep the one hint and
  `agent-vm access`; so does any launch that streams instead of using a terminal.
- **The keys.** Type one of `s`/`session`, `p`/`project`, `d`/`deny` or
  `n`/`never` on the input line and press **Enter**; the letters are echoed, and
  Backspace erases. Case does not matter. `s` allows the destination for this
  session, `p` records it for this project (and applies it now unless the launch
  could not intercept the port), and `d` keeps refusing. `n` keeps refusing and
  stops the question for that destination in this session. Enter on an empty line,
  Esc and Ctrl-C also keep refusing, without the letter first.
- **Nothing answers by itself.** A letter is never an answer: only Enter submits
  the line, so a stray keystroke, a terminal's own reply, or a split escape
  sequence cannot allow anything. What you type is ignored for the first half
  second, so the tail of a command you were already typing at the guest cannot
  become an answer. An unrecognised line does nothing at all — the question stays up
  with what you typed. A byte that is not a letter clears the line, so a line never
  holds an answer you did not type in one go. A paste, or two letters that arrive in
  one read, clears it too (the prompt turns bracketed paste off, so the read
  boundary is the only evidence a paste leaves). Keys typed during the question
  never reach the guest.
- **Afterwards.** The guest gets its terminal back — screen, cursor, character
  set, mouse tracking, bracketed paste, origin mode — and its held output follows
  in order. An alternate-screen guest is asked to redraw itself.
- **One at a time.** A second destination refused meanwhile waits; the prompt says
  `+1 more waiting`. The guest gets the terminal back for at least 2 s between
  questions, and at most 8 wait (the rest are left to `agent-vm access`).
- **No answer.** The question is refused 60 s after it appeared.
- **An answer elsewhere wins.** `agent-vm access allow <ID>` while a question is
  shown closes it, and a `p` from the prompt can never promote an allowance the
  CLI already gave.
- **When it is not shown.** `AGENT_VM_NO_ACCESS_PROMPT=1`, `TERM=dumb`, a
  redirected stdout, a terminal under 40 × 19, a host HTTP proxy in use, a
  refusal no allowance can name (a policy lock, a credential refusal, plain HTTP to
  a hostname), or a guest terminal state the launcher cannot give back exactly (a
  full reset on the alternate screen, left/right margin mode, an unknown character
  set, a soft reset over a non-default mode). The hint and `agent-vm access` always
  remain.
- **Limits, stated.** An alternate-screen guest's own saved cursor is overwritten
  by the question's save. A terminal without the alternate screen (GNU screen with
  its default `altscreen off`) shows — and clears — the question on the main
  screen; set `altscreen on` or turn the prompt off. Inside tmux, visibility is
  tmux's confirmation, not the outer terminal's.
- **Turning it off.** `AGENT_VM_NO_ACCESS_PROMPT=1`. Any unrecognised value leaves
  the prompt on and prints one warning naming the accepted values.

See [ADR-0069](../adr/0069-in-terminal-access-prompt.md).

**Incomplete announcements and recovery.** The refusal log is display-only and
has no live checkpoint: a log-only recovery request is always `NoLiveCheckpoint`
and never replays the log as debt. A valid live owner with retained progress
recovers exactly even when the disk record is absent, stale or damaged; disk
never overrides live. There is no production restart path in #915 and no CLI
command for recovery. When an announcement surface is incomplete (activation
with an unknown suffix or gap, hint-queue overflow, affected evidence overflow,
cold-ledger overflow, final-journal overflow or replacement lag), the session
queues one notice per session:

```text
==> Session <sid>: refusal announcements incomplete: <reason>; run `agent-vm access --session <sid>` to inspect retained refusals.
```

Reasons are `delivery history unavailable`, `attempt evidence unavailable`,
`attempt evidence exceeded retention bound`, `some refusals were not retained`,
`some earlier refusal updates were not retained`, `delivery outcome unknown` and
`final delivery transitions exceeded retention bound`. Normal suppression,
successfully repaired receiver lag and helper child respawn emit no notice. The
ordinary listing and its footers are unchanged.

**Final notifications.** At session end an affected attempt waiting on an
unexpired or queued Prompt question is not promoted to a final banner; expired or
immediately postable debt may post once when the final record persisted. A
fixed-declaration mixed row settles a completed Post ack by exact coverage, so a
later HTTP retry counts and names only the new owed attempt. The final journal is
bounded; overflow is typed incomplete and posts no guessed affected banner.

**Where it lives.** `<state root>/<hash>.sessions/`: `refusals.json` (the log)
and one `<sid>.sock` per running session. The directory is `0700`, the socket
`0600`, the peer's UID must match yours, and there is no TCP listener. See
[ADR-0064](../adr/0064-read-only-refusal-feed.md).

**When it degrades.** Nothing here can fail a launch, and each failure costs a
named part of the feature. Precisely what happens:

| What went wrong | What you see, and what you lose |
|---|---|
| The `.sessions` directory cannot be created or adopted (not a real directory, another owner, a mode other than `0700`) | One notice naming it. This session has no log and no socket, and `agent-vm access` never lists it. |
| The socket path is longer than the kernel allows | The runtime's own control socket path is twelve bytes longer than this one, so a state root deep enough to overflow the launcher's socket is refused before this feature runs, with its own error naming the fix. Should the launcher's socket alone ever be over budget, it prints one notice, keeps recording to the log, and you lose the live view, not the record. |
| Another session holds the log lock when this one starts | One notice. No live view; this session's refusals are still recorded, on a later attempt at the lock. |
| A write to the log fails (full disk, permissions, a lock held elsewhere) | One warning on stderr, worded as "this session's refusals are not being recorded", and a second one only after a write succeeds again. The live view keeps working for as long as the session runs; whatever was not written is lost when it ends. |
| The log on disk cannot be used (not a regular file, larger than 2 MiB, not decodable, or below this build's version) | `agent-vm access` prints one warning naming the file and says the sessions it held are not listed. Only a later write from a session replaces a damaged file, keeping the old one as `refusals.json.damaged`. |
| The log was written by a *newer* agent-vm | One warning; the file is read but never replaced. A newer file whose contents this build cannot fully decode is still recognised as newer, from its version alone, and still never replaced. |
| A reader cannot keep up | It is dropped, or resynchronised with a whole snapshot. Nobody else is slowed. |
| The runtime's own log cannot be read for a while | The session's rows stay listed and gain `some refusals were missed (count unknown)`; a late record is never counted twice. |
| A write evicts sessions to stay in bounds | A footer counts the sessions whose records are **gone**. A live session that is evicted is written back by its owner and is not counted. |

### Desktop notifications on macOS

On macOS a refusal can also arrive as a Notification Center banner, so it reaches
you when the terminal does not have your attention.

- **When it posts.** Immediately when no question will ask: a piped `run`, `-T`, a
  catalog tool (`claude`, `pi`, …), `shell`, an `attach`, a streaming launch,
  `AGENT_VM_NO_ACCESS_PROMPT=1`, or a refusal no question can ask about (a policy
  lock, a credential refusal, plain HTTP to a hostname, a host proxy). Otherwise
  5 s after the question becomes visible, so an answer beats it — and an answer is
  a letter or word plus Enter, as above. Typing without Enter does not delay the
  banner; the Enter that follows removes it. A question that cannot be drawn (a
  terminal below 40 × 19) delays the banner not at all, and one the writer stalls
  on delays it no longer than 5 s.
- **One banner per session**, replaced in place and grouped by project. A repeat
  of something the banner already lists updates it in Notification Center without
  popping again; a destination it has not listed yet pops. Posts are at most one
  every 3 s, so a guest retrying a blocked host cannot become a banner storm, and
  banners are silent: no sound plays, and the permission prompt asks for alerts
  only.
- **A click approves nothing.** It opens a terminal in that session's project and
  state root, runs `agent-vm access --session <ID>` in it, and leaves the shell
  open for a command you type. A click is a look, never a grant.
- **A stale click**, on a banner whose session has ended, shows the same report
  with `ended` and offers only the `--project` command. When the session's final
  record could not be written it says `no session <ID> in this project's running
  sessions or refusal log` and opens the shell anyway: then the banner is the only
  record that the refusal happened.
- **Which terminal it opens.** `AGENT_VM_NOTIFY_TERMINAL`: `terminal` (the
  default), `ghostty`, `wezterm` or `alacritty`. Terminal and Ghostty are verified;
  WezTerm and Alacritty are best-effort. See the
  [environment knobs](../../USAGE.md#launch-options).
- **Turning it off.** `AGENT_VM_NO_NOTIFICATIONS` — the accepted values are in the
  same [environment table](../../USAGE.md#launch-options).
- **Ignored destinations are never posted.** A refusal of an ignored name is not
  a banner, and a banner that mixes one with an unignored attempt counts only the
  announced ones (see [Ignoring a refused hostname](#ignoring-a-refused-hostname)).
- **When notifications are denied** for agent-vm in System Settings, one line
  appears once, through the same route as the hint above (after the question's
  leave, if one is up):

  ```text
  ==> macOS notifications are off for agent-vm; run `agent-vm access` to see refusals (shown once per session)
  ```

  Posting stops for that session and no refusal is ever held back for it. The
  permission prompt itself appears with the first banner, and nothing is owed or
  lost while it waits.
- **What other launches get: nothing.** Over SSH, under `sudo` or root, on Linux,
  and from a `--single-binary` install, no banner is attempted and no warning is
  printed; the hint and `agent-vm access` remain, exactly as before. A bare
  `cargo run` is in that group: the helper is only ever found beside
  `<bundle>/bin/agent-vm`, never borrowed from another build.

See [ADR-0082](../adr/0082-macos-notification-helper.md).
