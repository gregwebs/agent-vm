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

### Answering a refusal in the terminal

A **direct command launched on a terminal** gets an in-terminal question about
each network refusal. The guest keeps running; what waits is its terminal output
while the question is up.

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
