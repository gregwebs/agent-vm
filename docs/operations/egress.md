# Egress

Allowance grammar, project allowances, named sets, and interception.

## Seeing what a session may reach

One session's **effective egress** is what its guest may reach *right now*: the
authority the launch configured, the project allowances the runtime has applied,
and the session allowances it holds, as of the runtime's latest confirmed policy
revision. An allowance that is recorded for the project but not yet applied to
this session is not effective egress, and credential rules and GitHub repository
rules only ever narrow it.

`agent-vm access allowances` shows the allowances; `agent-vm access egress` shows
what they add up to. The answer comes from the running launcher over the
session's control socket, so there is nothing to read when no session runs.

```bash
agent-vm access egress                  # the one running session in this project
agent-vm access egress --session 3f9a12c4
```

```text
Session 3f9a12c4 (policy rev 2)
DESTINATION          PORTS    VIA            SOURCE                   STATUS
api.anthropic.com    443      set:anthropic  persisted grant          applied
platform.claude.com  443      set:anthropic  persisted grant          applied
crates.io            443      set:rust       persisted grant          applied
api.github.com       443      -              persisted grant          applied
203.0.113.10/32      tcp:443  -              session allowance        applied (rev 2)
internet (public)    all      -              --allow-internet-egress  applied
DNS: any name, via --allow-internet-egress
Narrowed by: credential rules; GitHub repos gregwebs/agent-vm
```

**`VIA`** is the source that granted the row: the egress reference you wrote
(`set:[ALIAS:]NAME`), the bare name of the declared tool whose own request granted
it, or `-` when an entry granted it directly. A nested set counts toward the
reference you wrote.

**`SOURCE`** is one of `persisted grant` (your `[network]` table, or a group it
enables), `--allow-egress`, `authorized tool` (a declared tool's own requests),
`--allow-internet-egress` /
`--allow-lan` / `--allow-host`, `project allowance`, `session allowance`.

**`STATUS`** is `applied`; `applied (rev N)` for an allowance a live policy swap
confirmed at revision `N` (boot is revision 1, so a swapped allowance is 2 or
more); or `queued` for one accepted before the runtime confirmed it. While the
header says `(starting)` the runtime is not attached yet and every row is
`queued`.

**Rows are per source and per destination.** A destination granted by two sources
gets two rows — revoking the session allowance removes only its own row. Live
allowances naming one hostname are grouped by confirmation state, never across it:
`tcp://a.example:443` applied at revision 2 and `tcp://a.example:8443` applied at
revision 3 are two rows, as are an applied and a queued entry for one name.

**Row order** is hostnames first — rows with a `VIA` grouped by reference in the
order you wrote them, then the names granted directly — then addresses, then the
destination groups `internet (public)`, `lan (private)`, `host (loopback)`. A
disabled group gets no row. **A queued row never widens an applied one**: its
ports are its own grants' ports.

**Nothing allowed** prints the header and one sentence, and nothing else:

```text
Session 3f9a12c4 (policy rev 2)
All guest egress denied.
```

**The `DNS:` line** repeats the launch's own DNS decision — `DNS: any name, via
<the grants that authorize it>`, `DNS: allowed hostnames only`, or `DNS: denied`.
**`Narrowed by:`** appears only when something narrows this session without
adding to it: `credential rules` when a credential overlay is registered, and
`GitHub repos <owner/repo, …>` when the GitHub hook was given a repository
allow-list.

| Situation | What you get | Exit |
|---|---|---|
| Exactly one running session | the table | `0` |
| No session in this project | one line pointing at `agent-vm access allowances` | `0` |
| More than one | a usage error naming them; pick one with `--session <ID>` | `2` |
| `--session` not an 8-hex ID | the argument error | `1` |
| `--session` names nothing known | the unknown-session error | `1` |
| The session has ended | it is not running; effective egress exists only while a session runs | `1` |
| The session has no control socket, is not responding, its launcher predates `access egress`, or its launcher is newer than this agent-vm | one line saying why it is unavailable | `1` |
| Inside the guest | one line saying to run it on the host | `1` |

**Memory only.** The launcher answers from memory over protocol v3 of the session
control socket; nothing new is written to disk, here or anywhere (see
[ADR-0066](../adr/0066-live-egress-allowances-and-writer.md)). A session
started by an older agent-vm reports that its launcher predates `access egress`
until it is relaunched with this build; a launcher that speaks only versions
above this build's is reported as newer, and then this agent-vm is the one to
update.

### Project allowances (the record)

A **project allowance** is a grant bound to one project's path identity, not to
your whole host: another project — including a copy or a moved version of this
one — never inherits it. Allowances live in one machine-written file,
`~/.config/agent-vm/allowances.json`:

```json
{"v":1,"records":[
 {"project":"<sha256 of the canonical project path>","path":"/Users/u/code/app",
  "destination":"tcp://[203.0.113.10/32]:443","recorded_ms":1762680120000}]}
```

**`agent-vm access allow <ID> --project` writes it; `agent-vm access revoke`
deletes it for a live session through protocol v5 under the controller's `op_lock`
(or directly only on healthy offline evidence).** Hand-editing is unsupported and
the format may change. The writer is one read-modify-write under
`~/.config/agent-vm/allowances.lock`, replacing the file atomically at mode
`0600`, and it **refuses rather than heals**: a file it cannot decode (a later
version, damage, or content this build must not replace) is reported and left
byte-identical — never reset, archived or replaced. A store whose directory is
untrusted, or whose file has a second hard link or is not this user's, refuses the
write the same way the launch guard refuses it. The first `--project` grant on a
host creates `~/.config/agent-vm` itself, mode `0700`; every read path leaves it
exactly as it found it (and does not create it). See the table below for what an
unusable one costs. The default `access revoke` scope is **all** (session and
project live entries plus the project record); `--project` removes the project
record and project-scope live allowance while leaving session-scope entries intact;
`--session-only` removes only the session's memory allowance and never deletes a
record.

```console
$ agent-vm access allow 46d712fd --project
sibling sessions (not targeted; unchanged until relaunch): deadbeef (running)
allowed tcp://[203.0.113.10/32]:443 for session 0a1b2c3d (running) (policy revision 2) and recorded for this project (2025-10-09 08:53Z)
sibling sessions still unchanged until relaunch (running siblings keep refusing until relaunched; the record reaches them then): deadbeef (running)

$ agent-vm access revoke tcp://[203.0.113.10/32]:443 --session 0a1b2c3d
sibling sessions (not targeted; unchanged until relaunch): deadbeef (running)
revoked tcp://[203.0.113.10/32]:443 for session 0a1b2c3d (running) (policy revision 3); the project record was deleted
sibling sessions still unchanged until relaunch (running siblings keep allowing it until relaunched): deadbeef (running)
```

**Every live change is target-only.** `allow` and `revoke` change **one**
session: the one that refused the ID for `allow`, or the single active session for
`revoke` (`--session <ID>` when more than one is active). Sibling sessions keep
their old policy until they relaunch, and the command names each with its state
(`running`, `running (no control socket)`, `not responding`, `ended`,
`ended (unclean)`) before and after. Successful live changes, session-only v2,
and a durable `Completed` receipt with an `Unconfirmed` live result keep the
regular relaunch wording. Neutral `sibling sessions (not targeted)` wording on
both lines (no relaunch implication) is reserved for live refusals (including
legacy refusals), pre-send unavailability, and indeterminate outcomes; a store
refusal prints no sibling line. There is no `--all-sessions`.

**An ID that names more than one session is refused.** A refusal ID is unique
within one session, so the same ID can exist in a live session and in the log.
`allow <ID>` without `--session` exits `1`, names every session that carries it,
and changes nothing. `--session <ID>` selects the session *before* the ID is
looked up, so the qualified command acts only on the session it names.

**A live grant cannot add TLS-intercepted ports.** The runtime can replace its
rule list but not the ports it intercepts, so `access allow` on a hostname whose
port the launch did not intercept is refused (or, with `--project`, recorded for
the next launch and reported as such, exit `0`). Removing hostnames — including
the last one — narrows within the launch's ports and applies immediately.

**`access revoke` promises what it can confirm.** After a completed confirmed
revoke, new matching connections are refused only if no remaining rule admits the
destination: another scope, the launch's own `--allow-egress`/`[network]`, or
another process/policy may still admit it (the command reports this launch's
`still_effective` fact where it applies, but that cannot see other processes or
store path spellings). Connections already open keep running. For a running reachable session, a project/all revoke uses one
strict, non-destructive observation and one protocol-v5 `revoke-record` request;
the launcher deletes its store record and revokes live entries inside one
`op_lock` critical section, so a concurrent grant is ordered before or after the
revoke. The request binds the selected 8-hex session ID and the store-directory
spelling fingerprint; a `wrong-session` or `store-mismatch` refuses before
mutation.

A **completed unconfirmed durable receipt** (the targeted session cannot confirm:
it is starting, its runtime is too old, or it is still applying its boot
allowances) carries the launcher's disk `removed`/`absent` result: the record is
deleted or reported absent, memory follows the revoke result, the command names
the session and says stopping it is the guaranteed hard cut, and it exits `1` (the
`BootPending` receipt says the live revoke was not applied instead of "nothing
changed"). This is different from a **lost reply, timeout, or post-send truncation**
(`Indeterminate`): no receipt arrived, so the command claims neither disk nor live
memory state, and never deletes directly. A **pre-send connect failure** after
selecting a live target (`NotFound` or another connect failure) likewise says the
command sent no revoke and made no direct delete, without claiming disk/memory
unchanged. A destination no allowance names is reported as *not a session or
project allowance of this session* — plus, when this launch's own
`--allow-egress` or `[network]` still admits it, that it is still allowed — and with
no policy revision, because no swap was made.

Direct removal of one record from `allowances.json` outside a live controller is
allowed only when the single predicate `PreparedDurable::direct_delete_allowed` is
true: an observed healthy `Enumerated` sessions directory, healthy refusal log,
`unresolved.is_empty()`, and `live_writers.is_empty()` (validated live sessions,
socketless sessions, and fresh non-ended log writers, including `info.socket:true`
rows after unlink). The absent case is bound to project/path only when the sole
`SessionsDir::open` inside `prepare_durable_revoke` returns `Ok(None)`; unusable
directories error and post-open disappearance refuses. Direct record removal
refuses for ambiguous durable selections, named misses or ended/log-only targets
while any live writer or unresolved peer exists, partial/unhealthy scans, and
`IdentityInvalid`. An explicitly named validated live peer may still receive v5
despite unrelated uncertainty (its socket path and session ID are validated), but
unqualified selection with unhealthy evidence or any non-validated live writer
refuses; live targeting never authorizes direct record removal.
Healthy observation is **not** proof of quiescence: publication after enumeration,
drain after unlink, evicted live log rows without an `evicted_sessions` increment,
and discovery observing only the selected state root while the store resolves
separately all remain possible; there is no registry or cross-controller lock, and
`Ok(None)` does not prove no launcher uses that store.

A reachable pre-v5 launcher refuses durable revoke with capability-specific guidance:
a v1-only launcher advises update or stop (v2 revoke is unsupported, so no
`--session-only` retry); a shipped v2-capable launcher advises update, stop, or the
same selected SID with `--session-only`. Store and live state stay intact and no v2
request is sent. `--session-only` remains an unbound legacy v2 exchange with no
durable delete. A pre-send connect failure after selecting a live target sends no
revoke and makes no direct delete (`NotFound` is `no_peer`; `ConnectionRefused` is
inconclusive on Darwin and joins timeout/busy/access as `Unavailable`); post-send
timeout/EOF/truncated or mismatched replies are indeterminate with no fallback and
no unchanged claim. `access allowances` is a snapshot, not a completion barrier.
A local pre-mutation `WriteError::Stopped` on direct deletion reports the record
state as unknown without naming a session or claiming a live change. An explicitly
excluded ordering case remains: a v2 grant whose handler was cancelled after its
blocking record write started can outlive its `op_lock` guard and land after a
later v5 revoke; connection-cancellation ownership is limited to a live runtime,
and runtime shutdown may drop the async task/guard while the store flock still
orders individual writes.

**A live `--project` grant is recorded only after the runtime confirms it.** If
the record cannot be written at that point, the allowance stays in force for this
session only and every later `access` / `access allowances` call says
`applied to this session only (rev N), not recorded for the project: <reason>`.

**`session allowances` are memory only.** `agent-vm access allow <ID>` without
`--project` adds one for this session and records nothing — except on a runtime too
old to replace its policy while it runs, where it records the next-launch project
allowance, says so, and exits `0`. `agent-vm access allowances` lists both the
record and every live session's allowances: a `SCOPE DESTINATION RECORDED SESSION
STATUS` table with one row per (project allowance, active session), `SESSION = -`
when no session is live, and a STATUS cell that names a session it could not ask.
It never revokes and never exits `1` except for an unparsable `--session`. For
everything a session may reach — the configured authority as well as these
allowances — see [Seeing what a session may reach](#seeing-what-a-session-may-reach).

**One record, one grant, one project.** `project` is the full SHA-256 of the
project's canonical path; `path` is that path and must hash to `project`, or the
file is damaged. `destination` uses the same grammar as `--allow-egress`
(`tcp://IP:PORT`, a CIDR, a bare hostname, `tcp://HOST:PORT`), so a record and a
flag mean the same thing. Unknown fields are refused: any field a later release
adds needs a new `v`, so an older agent-vm can never silently ignore one.

**Every usable record joins the next launch of its project**, through the same
policy computation as a flag, and the launch says so:

```text
==> Egress authority: 2 project allowance(s) from "/Users/u/.config/agent-vm/allowances.json"
==> Egress policy: allowing tcp://[203.0.113.10/32]:443 (project allowance)
==> Egress policy: allowing TLS to api.example.com (project allowance)
```

The recorded set is replaced whole on every launch; nothing accumulates. A
recorded entry that duplicates a configured one is one entry with both sources
named, exactly as a flag that duplicates a persisted grant is.

**A recorded hostname has a configured hostname's global effects.** TLS
interception is host-wide (ADR-0037): once any hostname allowance is in force,
its ports are intercepted for *every* destination, so plain TCP to an
**address** on 443 must be TLS with a matching SNI, and UDP to that port is
dropped. A record therefore behaves exactly like a configured name. Prefer
`tcp://HOST:PORT` records when you mean one port.

**A host HTTP proxy skips hostname records.** The runtime resolves those names
on the host, so the sandbox never sees an SNI it could verify. A *configured*
hostname refuses such a launch outright; a **recorded** one is skipped with one
warning and its address records still apply.

**Two states refuse the launch.** The launch guard measures this file like
`config.toml` ([ADR-0038](../adr/0038-config-dir-exposure-guard.md)): a second
hard link to it (`nlink != 1`) refuses — another name for it could be written
inside a guest and removed before the next launch — and so does a file the guard
cannot inspect at all. Both name the file. Nothing else about the store fails a
launch.

**When it degrades.** Every other state costs the records and nothing else: the
launch keeps exactly the authority you configured, and prints **one** warning
naming the file.

| What went wrong | What you see, and what you lose |
|---|---|
| The file is absent | Nothing at all. A launch does not create it. |
| It is empty, not decodable, has an unknown field, a `path` that does not hash to its `project`, a duplicate (project, destination), a control character in a destination, more than 4096 records, a `v` below 1, or is larger than 1 MiB | One `warning:` naming the file, saying it could not be used and that this version does not repair it — move it aside to start over. No record is applied. |
| It is a directory, FIFO or socket | The same warning, naming the file. It is never opened. |
| It is a symlink | One warning: it is untrusted (never "damaged"), because its target may be writable by a guest or a project. |
| It is owned by another user, or group/other-writable; or its directory is | One warning naming which. Mode `0644` is trusted; `0600` is what agent-vm writes. |
| It has more than one hard link | The **launch is refused** (E1), naming the file. |
| The guard cannot inspect it (any error other than "no such file") | The **launch is refused** (E2), naming the file. Not applying it now cannot stop a guest laundering it into the next launch. |
| It cannot be read (permissions, I/O) | One warning, with the cause. No record is applied. |
| It was written by a **newer** agent-vm | One warning: nothing from it is applied. `agent-vm doctor` still counts it, and reports the version. |
| It is replaced (renamed over) while being read | The reader reopens, up to three attempts in all, and uses the new file. If every attempt sees a file that was replaced, one warning says it "changed while being read" and nothing is applied — that outcome is never reported as damage. |
| One destination in it no longer parses | One warning naming up to three such destinations (then how many more). **The file's other records still apply.** |
| `$HOME` is unset | Nothing: no user config is read at all then. `agent-vm doctor` says `not checked`. |
| `$HOME` is set but empty or relative | One warning for `access`, and `agent-vm doctor` exits nonzero. A **launch** is refused earlier, before the store is read: it cannot locate the authority home. |

`agent-vm doctor` reports the store under `==> project allowances`: the file's
state and mode, this project's records, other projects' record counts, and
**orphans** — records whose project path no longer reaches a directory. A path
replaced by a symlink to a live directory is followed and reported as a project;
a dangling link is an orphan; a path that cannot be inspected at all (a link
loop, a permission failure) is `unknown`, not claimed gone. A damaged, untrusted,
unreadable or replaced file makes `doctor` exit nonzero *after* every later
section has printed.

> **`tool:` and `set:` in an allowance.** `tool:NAME` is not an egress reference:
> a declared tool grants its own `network_requests` when it launches
> ([ADR-0075](../adr/0075-explicit-tool-authorization.md)), so an entry naming
> a tool is a load error naming its position, and `tool:8443` is the hostname
> `tool` on port 8443. `set:NAME` **is** a reference, in any ASCII case, and it
> fails closed: `set:8443` names the egress set `8443`, and a file this project
> reads must declare it; a `set://…` URL is refused as an unsupported scheme.
> Write `tcp://tool:8443` or `tcp://set:8443` when you mean the hostnames.
> `egress_sets` is a top-level field name, so it is reserved in **both** named-set
> tables and is refused at load —
> `mount_sets[0]: egress_sets is not a mount set; a top-level egress_sets must be
> written before the first table header (keys after [mount_sets] belong to it)`.
> See [Egress references](../../USAGE.md#egress-references) and [Egress sets](#egress-sets).

Tool-launch guest egress is **denied by default**, including DNS query authorization.
Agents that call provider APIs need `--allow-internet-egress`, or a TLS hostname
allowance (`--allow-egress api.example.com`) narrower than the whole internet.
Grants compose independently. CLI grants apply only to this launch; persisted
grants come from the user config.
The temporary guest booted by `setup` for verification still uses the SDK
public-internet and DNS default; this launch policy does not cover it. `setup`
runs each
configured tool's declared `command --version` from a project-selectable image.
These guests have no project mounts or secrets.

| flag | what it opens | guest-side address |
|---|---|---|
| `--allow-internet-egress[=BOOL]` | public internet plus DNS queries | public addresses |
| `--allow-lan[=BOOL]` | Private group: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7 | LAN IP |
| `--allow-host[=BOOL]` | sandbox gateway, rewritten to host loopback; includes the host resolver | `host.microsandbox.internal:<port>` |
| `--allow-egress SPEC` (repeatable) | one numeric IP/CIDR, optionally protocol/port-scoped, **or** one hostname (TLS only) | dial by IP or TLS SNI |
| `--publish HOST:GUEST[/proto]` | host port → guest port (`tcp` default; `/udp` for UDP); **never opens egress** | inbound to guest |
| `--auto-publish` | mirrors guest wildcard/loopback listeners to host loopback | host `127.0.0.1:<guest-port>` |

Each Boolean flag without a value means true; `--allow-internet-egress=false`,
`--allow-lan=false` and `--allow-host=false` grant nothing for that group.
Explicit `=false` overrides a saved true for that group.
LAN and host never imply public internet access. Guest loopback, link-local
and cloud metadata are not part of the LAN grant. Prefer the narrowest grant:
every process in the guest receives the authority you open.

### Hostname allowance grammar

A hostname allowance covers **TLS on intercepted ports only**. It is the narrow
alternative to `--allow-internet-egress`: instead of every public address, it
authorizes one exact name, verified by the TLS SNI the guest sends and by the DNS
answer the runtime cached for it ([ADR-0037](../adr/0037-hostname-egress-allowances.md)).
Plain HTTP to a hostname is **not** supported.

| form | example | scope |
|---|---|---|
| bare hostname | `api.example.com` | every intercepted port of this launch (443 by default) |
| `tcp://HOST` | `tcp://api.example.com` | same as bare |
| `tcp://HOST:PORT` | `tcp://git.corp.example:8443` | that port only |
| scheme-less `HOST:PORT` | `api.example.com:8443` | same as `tcp://HOST:PORT` |

A hostname is ASCII and case-insensitive, canonicalized to lowercase, with at
most one terminal dot (stripped, so `API.Example.COM.` is `api.example.com`).
Its labels must be letters, digits and `-`; the **final label must not be
numeric**, which rejects inet_aton forms such as `1234`, `1.2.3`, `127.1` and
`0x7f.1`. Wildcards (`*.example.com`), a leading dot, userinfo, a path, query or
fragment, brackets, non-ASCII (write an A-label) and the host alias are refused.
A single-label name such as `build` is accepted and authorizes exactly that DNS
name — no search-domain expansion, so a guest stub that appends a search suffix
queries a different name and gets NXDOMAIN.

**Ports are global to the launch, and widen cross-host.** The intercepted ports
are `{443}` unioned with every `PORT` any `tcp://HOST:PORT` entry names. A bare
hostname gets all of them, so adding `tcp://git.corp.example:8443` also widens
every bare hostname to 8443 and makes 8443 TLS-only for **every** destination
(see the interception paragraph below). Write `tcp://api.example.com:443` to pin
one port. `tcp://host:80` is accepted, but port 80 then becomes TLS-only
globally, not plain HTTP. Credential-only ports never widen a hostname rule.
Ports 53 and 853 (the DNS dispatch ports) and `udp://HOST` are refused; UDP can
only be allowed by an explicit IP/CIDR permission.

**Startup notices collapse names.** One line per (effective port set, set of
sources), in first-seen order. Each egress reference on the line becomes
`NAME (count)` — the bare name of the `set:` — where the count is how many
distinct names on that line the reference granted. Names no reference granted
are listed up to three and counted past that. So a launch with three references
and seven other names prints:

```text
==> Egress policy: allowing TLS to anthropic (2), openai (3), rust (3), and 7 other hosts
==> list: agent-vm access egress
```

`on ports …` appears only when a port other than 443 is intercepted, and then on
every hostname line. The tag names the sources that granted the line, joined
` and `; a line whose only source is your persisted `[network]` table carries no
tag, and a launch with no sources at all still prints none. `==> list: agent-vm
access egress` appears once, directly after the hostname lines, only when a line
hid a name. Address, group, proxy, override and DNS lines are unchanged. See
[Persisted grants](../../USAGE.md#persisted-grants-user-config) and
[Egress references](../../USAGE.md#egress-references), and
[Seeing what a session may reach](#seeing-what-a-session-may-reach) for the full
table behind the pointer.

**Private answers need an extra grant.** A hostname resolving to a private or
reserved address is not admitted by the hostname rule alone; add `--allow-lan`,
or a **port-less** local numeric allowance. A bare or `tcp://` CIDR admits the
answer and authorizes the address wide; a port-less `udp://CIDR` admits it
**without** authorizing TCP, giving name-isolated TCP authority. A port-scoped
numeric rule does not qualify (rebind protection).

**A selected host HTTP proxy refuses a hostname launch.** `HTTPS_PROXY`,
`HTTP_PROXY` or `ALL_PROXY` pointing at a usable `http://` proxy makes the
runtime route through a proxy that resolves the CONNECT name itself, so the
address it dials would not be the one policy checked. A hostname launch is then
refused before launch with fixed text; unset the proxy, use an IP/CIDR
allowance, or use `--allow-internet-egress`. `NO_PROXY=*` is the only exemption
(a per-name `NO_PROXY` entry does not lift the refusal). A non-`http` value (for
example a `socks5://` proxy) is not selected and keeps the existing notice.

### Egress sets

A **named egress set** is a list of allowances you write once and select by name.
Declare it in `[egress_sets]` in any file the launch reads — your user file, the
project config, or a file the project sources — and reference it with `set:NAME`
in persisted `[network] allow_egress`, in `--allow-egress`, or inside another set:

```toml
[[tools]]
name = "codex"
command = "codex"
network_requests = ["api.openai.com"]

[[tools]]
name = "claude"
command = "claude"
network_requests = ["api.anthropic.com"]

[egress_sets]
corp   = ["git.corp.example", "tcp://registry.corp.example:8443", "10.0.0.5"]
agents = ["api.openai.com", "api.anthropic.com", "set:corp"]

[network]
allow_egress = ["set:agents"]
```

`set:agents` grants `agents`' whole closure — its own literals and the nested
set — once, in first-seen order with duplicates removed:

```text
tcp://api.openai.com:443
tcp://api.anthropic.com:443
git.corp.example
tcp://registry.corp.example:8443
10.0.0.5/32
```

How one entry becomes authority:

```text
user config.toml (one verified read)
  [[tools]] codex / claude          [egress_sets] corp, agents      [network]
        │                                  │                             │
        │ validate_tools                   │ parse_sets (verified token)  │
        ▼                                  ▼                             │
   this file's tools ──────► compile every set's closure                 │
                             (tool: and set: folded in, budgeted)        │
                                        │                               │
                                        ▼                               ▼
                              resolve set:NAME to its closure ──────────┘
                                        │
                                        ▼
                              the same canonical union as hand-written entries
```

Rules:

- **Sets live in any file.** A project config and every sourced file may declare
  `[egress_sets]`, and the built-in config refuses one by presence, empty
  table included: `egress_sets cannot be declared by the built-in config; declare
  sets in a project or sourced config and select them with set:NAME`. A sourced
  file's `set:NAME` resolves inside that file; the project config and the command
  line may write `set:ALIAS:NAME`.
- **Presence verifies the file.** A file that declares `[egress_sets]` is
  authority-bearing, so it must be a regular, singly-linked file owned by you in
  a directory you own. An empty table counts.
- **Declaring grants nothing.** Only a `set:` entry in `[network] allow_egress`
  or `--allow-egress` grants; the definitions alone allow no traffic.
- **Names** are one or more ASCII characters: `[A-Za-z0-9_]` first, then
  `[A-Za-z0-9_.-]`. Case is significant, so `Corp` and `corp` are two sets.
  Numeric names (`8443`) are valid names. The `set:` prefix folds case; the name
  does not.
- **Nesting and forward references.** A set may list literals and `set:NAME`, and
  may name a set declared before or after it. In a sourced file each name
  resolves against **that file's own `[egress_sets]`**; in the project config a
  bare name resolves to the project's own set first, then the source `use_egress` authorizes,
  then the one source that declares it, and a qualified `set:ALIAS:NAME` always
  names its holder. A tool is not a set
  member: launch the declared tool instead
  ([Tool authorization](../../USAGE.md#tool-authorization-the-declaration-is-the-verb)).
- **Cycles are config errors**, including a cycle in a set nothing references.
  The error names the entry that closes it:
  `egress_sets[1][0]: egress-set reference cycle`.
- **Every declared set is validated**, used or not: an unknown set, a malformed
  allowance or a cycle fails the load wherever it is written,
  as `config: "<file>": egress_sets[D][I]: <reason>`.
- **Expansion is bounded.** Compiling the whole table may charge at most 65,536
  allowance visits (a literal entry, each allowance of a child set's closure; a
  repeated `set:` in one set is free). Exhaustion is
  `egress_sets: expansion work exceeds limit of 65536 allowance visits`.
- **A bare member widens** to every intercepted port, exactly like a bare
  `[network]` entry: `git.corp.example` above takes 443 *and* 8443 because the
  same closure pins `tcp://registry.corp.example:8443`.
- **Notices and `doctor` name the reference you wrote, not the sets it nests**;
  `doctor`'s expansion shows what the nesting grants. A nested chain has several
  paths and unbounded depth, and the entry-level reference is the thing you
  delete to revoke, so `set:agents` is named and `set:corp` is not.
- **TOML scoping trap.** A key written after a `[table]` header belongs to that
  table, and two different mistakes follow from it. First: a *reserved* top-level
  field written after `[egress_sets]` becomes a set definition, so a late
  `network = {}` or `mounts = [...]` is refused by name
  (`egress_sets[0]: mounts is not an egress set; a top-level mounts must be
  written before the first table header (keys after [egress_sets] belong to it)`).
  Second, and silently: a bare `allow_egress = [...]` after `[egress_sets]` is a
  **valid set named `allow_egress`**, not a network grant. Nothing is refused, no
  traffic is granted, and the launch is all-denied
  (`==> Egress policy: all guest egress denied …`) until an entry says
  `set:allow_egress`. `allow_egress` is a key of `[network]`, so write it under
  that header — and write every top-level assignment before the first header.
- **A mount set may not be called `egress_sets`**: the eleven top-level field
  names are reserved set names in both tables. `use_mounts`/`use_egress` are
  root-only as well, so a later assignment of either is refused by the placement
  gate before it could name a set.

Notices, for `[network] allow_egress = ["set:agents"]` on the config above:

```text
==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:agents)
==> Egress policy: allowing TLS to agents (2) on ports 443
==> Egress policy: allowing TLS to agents (1) on ports 443, 8443
==> Egress policy: allowing TLS to agents (1) on ports 8443
==> list: agent-vm access egress
```

Every hostname the set granted collapses into the set's own count, on the port
line it belongs to; a numeric allowance it granted keeps the address line's own
tag, unchanged. `git.corp.example` is a bare member, so it widens to both
intercepted ports and is the `443, 8443` line.

Two sets granting the same name collapse into one line, in written order, and the
count of each is the number of names on that line it granted. With
`[network] allow_egress = ["set:corp", "set:agents"]` on the same config:

```text
==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:corp and set:agents)
==> Egress policy: allowing TLS to corp (1), agents (1) on ports 443, 8443
==> Egress policy: allowing TLS to corp (1), agents (1) on ports 8443
==> Egress policy: allowing TLS to agents (2) on ports 443
==> list: agent-vm access egress
```

A `set:` reference is named without its prefix — `agents (2)` — because it already
reads as a name; a declared tool's grant keeps its own tag, `(tool fetcher)`, so it cannot be mistaken for a
hostname.

When one view shows **two files holding the same set name**, the label carries the
holder: a source's set renders `alias:NAME` and the project's own renders the bare
`NAME` (which is exactly what a bare reference resolves to). Every other view —
one holder to a name, or a name only one file holds — keeps the bytes above.

`agent-vm doctor` lists each persisted entry-level reference with its flattened
closure (64 items, then `+N more`), under the file that wrote it:

```text
persisted egress references in "/home/u/.config/agent-vm/config.toml" [network]:
  set:agents -> tcp://api.openai.com:443, tcp://api.anthropic.com:443, git.corp.example, tcp://registry.corp.example:8443, 10.0.0.5/32
```

A reference the project config wrote and a user set answered prints under the
project's own header, with the holder named beside the spelling — the edit is in
the project file, the set is not:

```text
persisted egress references in "/path/to/project/config.toml" [network]:
  set:home:corp (user config "/home/u/.config/agent-vm/config.toml") -> tcp://git.home.example:443
```

A reference **two files wrote** prints under each author, in that file's own
first-use order, and the holder is named when it is not the author. The second
`corp` identity here is authored by `team`'s own `[network]` and again by the
project:

```text
persisted egress references in "/home/u/team.toml" [network]:
  set:corp -> tcp://git.team.example:443
persisted egress references in "/path/to/project/config.toml" [network]:
  set:team:corp (source team "/home/u/team.toml") -> tcp://git.team.example:443
  set:home:corp (user config "/home/u/.config/agent-vm/config.toml") -> tcp://git.home.example:443
```

### Tool network requests

Shipped Claude/Codex/OpenCode/Pi declare a [scoped baseline](../default-tool-network-requests.md)
for provider, provisioned account-refresh, relay and catalog paths, not every
optional connection. Copilot is deliberately incomplete pending [#340](https://github.com/gregwebs/agent-vm/issues/340).
Dsh has no configured universal provider; shell has no provider destination of
its own. `agy` declares the hosts of its own in-guest sign-in and backend (four
names); it uses optional host Antigravity injection, and the proxy adds
`www.googleapis.com` to that credential's substitution hosts per launch only
when the launch's declared requests include it. Empty metadata does not
mean offline, and a custom catalog inherits none
of it: a tool's `network_requests` fold over its own `tools` closure, and a
`default_tools` grant folds the same way.

**No launch prints a tool network-request report.** A declared tool's requests
are authority: the launch grants each name as an exact hostname allowance (see
[Tool authorization](../../USAGE.md#tool-authorization-the-declaration-is-the-verb)), so
nothing is unmet, and with no declaration there is no tool whose requests could
be reported (ADR-0083). `agent-vm doctor` is
where a resolved tool's list is visible, as `network_requests=…` with `(own N)`
when its closure adds more than it declares.

Under the starter, `agent-vm shell` therefore takes 12 exact TCP/443
destinations, Pi's 11 folded through `tools` plus `models.opencode.ai`; see
[the list](../default-tool-network-requests.md#the-starters-twelve-destinations)
and the evidence document for versions, exclusions and maintenance ownership.

A tool may also declare `ignore_egress`: exact hostnames whose refusals are
recorded but never announced. It grants nothing — the names stay refused — and it
folds over the closure like `env` rather than like `network_requests`: every
visited member contributes, the built-in included, because an ignore is not
authority. So a `shell` that provisions a tool carries that tool's ignores. One
declaration that both requests and ignores a name contradicts itself and is
refused at load; the same name across two composed tools is legal, and the launch
then allows the traffic its grant covers, so the ignore is moot there.

Announcements are suppressed per **attempt**, by the same rule that decides what
`access allow` could grant: an eligible DNS query or TLS name of the exact hostname
is quiet, while an attempt no allowance can name — plain HTTP `Host` evidence, an
address, a policy lock, a credential refusal — is still announced. Because a grant
is port-scoped too, the two rules can apply to different ports of one name: a
request on 443 allows that traffic, an ignored eligible TLS refusal on 8443 is
quiet and marked, and a plain HTTP `Host` attempt on 8443 is still announced. See
[Ignoring a refused hostname](refusals.md#ignoring-a-refused-hostname).

`agent-vm access ignores` is the read that shows this per session: the names a
launch adopted, and the ports of **applied** authority that already cover them
(`moot: TLS port 443`). It is not `access egress`: adoption is what a launch
declared, coverage is what its runtime applied, and a grant that covers a name
produces no refusal row at all. A queued grant makes nothing moot. See
[Seeing what a running session ignored](refusals.md#seeing-what-a-running-session-ignored).

The report that **does** print is about an **image's** declared hosts, below:
those are requests, never authority, and the launch continues. Its coverage check
is lookup-free and syntactic, not a promise of connectivity, and the same check
suppresses a covered host in a first report and a covered addition in a change
report:

| Launch grant | Request coverage |
|---|---|
| `--allow-internet-egress` | Any name and port |
| Same-name hostname allowance | Its effective ports, including bare-name cross-host widening |
| IP/CIDR, `--allow-lan`, `--allow-host` | Not matched to names; may be a false “unmet” |

Covered names still depend on resolution/NXDOMAIN and private-answer eligibility
([DNS and launch behavior](../../USAGE.md#dns-and-launch-behavior)), and
[TLS client requirements](#tls-client-requirements).

### Image network requests

An image can declare the hosts its own software contacts at runtime, in OCI
config labels under `org.agent-vm.network-requests.`
([ADR-0060](../adr/0060-image-network-requests-reported-once-then-as-changes.md)):

- `…image.<component>` is reported in one `for every launch` group, the union of
  every such label.
- `…agent.<agent>` is its own `for <agent>` group. The launcher never matches a
  group to the tool you launched, so a renamed or wrapper tool cannot silently
  miss its hosts.

The labels are read from the validated config of exactly the content the launch
boots — the approved digest, not a moving tag — before the sandbox is created.
They are **requests**, never authority: a label never grants access, never changes
the sandbox network policy, and never fails a launch.

Before boot, each group's requests that this launch's grants do not cover are
printed, once per selected image reference and then as changes:

```text
==> Image network requests (ghcr.io/x/standard:latest): for every launch deb.debian.org
==> Image network requests (ghcr.io/x/standard:latest): for codex api.openai.com
==>   image requests above are not covered by this launch's public or same-name grants (no lookup; DNS, private-answer and TLS client limits still apply); they never grant access and the launch continues; each image reference is reported once, then as changes
==>   to grant: --allow-egress HOST or tcp://HOST:PORT, or --allow-internet-egress; IP/CIDR, --allow-lan and --allow-host grants are not matched to names
```

Coverage is the lookup-free check described under
[Tool network requests](#tool-network-requests). It suppresses covered requests
in a first report and covered additions in a change report. It
never suppresses a removal, an ignored label or a count line, so a fully covered
group prints nothing while a host the labels removed still prints.

Later launches of the same reference compare against what was last **shown** for
each group, so the report is a change list: `+host` for an added request this
launch cannot reach, `-host` for a removed one.

```text
==> Image network requests (ghcr.io/x/standard:latest) changed: for codex +api.example.com, -chatgpt.com
```

Two consequences are deliberate, and `agent-vm doctor` is the way to see the full
current picture at any time:

- A change whose additions are all covered prints nothing and stays **pending**
  for that group; the first later launch on which an addition is unreachable
  shows it. Changing only your grants therefore never re-reports what you were
  already shown.
- A request that was covered when its own group's line printed is recorded
  without being shown, so removing that grant later does not report it. Closing
  this would require per-request tracking, which would also lose removals of
  never-shown hosts.

A group you were never shown disappears silently. At most 64 request labels are
considered, in key order; beyond that a `… beyond the first 64 in key order; this
report is partial` line appears, once. Invalid labels get one `ignored invalid
label` line each, and unrecognized keys under the prefix are counted once; the
raw refused value is never printed.

The baseline lives in `<state root>/image-network-requests.json` — the state root
the launcher already uses: `AGENT_VM_STATE_DIR`, else an absolute
`XDG_STATE_HOME/agent-vm`, else `$HOME/.local/state/agent-vm`. It is mode 0600,
bounded at 256 references and 8 MiB, least recently seen dropped, last writer
wins. It is display state: a damaged, unreadable or unwritable store means the
report is simply printed in full again, and a path that is not a regular file (a
symlink, a directory) is never replaced — every launch reports in full until you
remove it. To see everything again, run `agent-vm doctor` or delete that file.

### TLS client requirements

TLS interception is per-port and global. Port 443 is intercepted whenever a
launch has credentials, any hostname allowance (including a bare name on a
zero-credential launch), or published ports; each `tcp://HOST:PORT` hostname
allowance adds its `PORT` to the intercepted set for the whole launch. Tool
`network_requests` themselves never enable TLS. On every intercepted port, for
every destination, clients must send a TLS ClientHello with SNI; no-SNI and
non-TLS traffic is dropped. UDP/QUIC is dropped, so HTTP/3 clients must fall
back to TCP.

Clients must trust the sandbox CA installed by the
[boot image contract](../../USAGE.md#boot-image-contract). Clients with their own store or
pins (Java keystores, Chromium/NSS, Python `certifi` used directly, pinned
certificates) need separate CA integration or compatible pinning; without it,
they fail under interception.

When relying on a hostname allowance, the ClientHello SNI must equal the allowed name,
and the dialed address must be bound to that name in the runtime DNS cache.
Resolve through the guest's configured resolver: a client using its own DoH,
hard-coded addresses or `/etc/hosts` cannot establish that binding itself.
An unbound address is refused unless another grant covers the flow.
This cache-binding requirement does not apply to Public-group or numeric flows.

**DNS-cache bindings expire.** When relying on a hostname allowance, a client
that keeps using a previously resolved IP past the runtime's minimum
resolved-hostname TTL gets a reset unless the binding is refreshed. CNAME
chains bind under the queried name, so a stub resolver that re-queries the CNAME
target separately gets NXDOMAIN.

A covered network request is still subject to these client requirements.

**Plain-text protocols can be interrupted once any hostname rule exists.** With
at least one hostname rule, a numeric/group-authorized flow on a non-intercepted
port has its first flight inspected: a missing or multiple HTTP `Host` header is
blocked; printable bytes that contain a header boundary (`\r\n\r\n`) are parsed
as HTTP and an invalid request line or non-`HTTP/1.x` version is blocked —
including mid-stream, so plain-text protocols (SMTP DATA, IMAP literals, Redis
inline, IRC) can be blocked. Printable bytes that look like an HTTP request
prefix are buffered, then blocked. Conclusively binary first flights pass
unchanged, and a server-first banner relays before the handler waits for client
bytes. This narrows what numeric grants carry; it never widens a hostname rule.

A project `[network]` is authority too: the project config adopts its own
allowances and group booleans through its own verified read, a source's only
when `allow = true` and its pin is approved (ADR-0076). Adopted grants merge
with launch flags as described in [Persisted grants](../../USAGE.md#persisted-grants-user-config).
