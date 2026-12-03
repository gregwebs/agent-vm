# ADR-0056: the macOS keychain item as a second Anthropic host credential location

## Status

Accepted. Implementation decision for [agent-vm
#492](https://github.com/gregwebs/agent-vm/issues/492). Amended by
[#497](https://github.com/gregwebs/agent-vm/issues/497): the adapter decodes the
hex presentation `-w` falls back to (*One decode is the whole policy*), and the
real-binary contract now runs in macOS CI. _Amended by
[#808](https://github.com/gregwebs/agent-vm/issues/808): a security review
ranked PATH hijacking of host keychain reads above the former "no security gain"
claim, so production pins `/usr/bin/security`; the test seam is now the
unit/debug-only `AGENT_VM_TEST_SECURITY` program override._ The host-only
token file and its per-connection re-read ([ADR-0010](0010-wire-file-backed-credential-injection.md))
are unchanged, and the foreign item is **never** addressed through agent-vm's own
secret store ([ADR-0024](0024-host-secret-inventory.md)).

## Context

On macOS a host whose Claude Code login lives in the keychain could not run
`agent-vm pi`. The Anthropic provider read exactly one location — the **host
credential file** `~/.claude/.credentials.json` — and on that host the file is a
stale copy the CLI never rewrites. The launcher copied the stale `expiresAt` into
the guest placeholder, the proxy substituted the stale token on the wire, and
every turn failed with `401 … OAuth access token …` while `claude` in the same
terminal worked. `agent-vm doctor` said `ok (EXPIRED 61h31m ago)`.

Rotation could not recover either. The guest's refresh attempt reaches
`_intercept-hook`, which runs `claude -p hi --model sonnet`, which refreshes *the
keychain item*, after which the hook re-read the same stale file and answered a
typed `503`. The outage was permanent for that host: it survived relaunches, and
`/login` inside the guest is an authorization-code exchange the hook rejects by
design.

Both readers are host-side processes (the launcher, and the hook, which
microsandbox runs on the host), so the guest needs no keychain access for any of
this.

## Decision

Anthropic has two **host credential locations**: the file, and — on macOS only —
the generic-password item Claude Code maintains under the service name
`Claude Code-credentials`. Both are read, both are parsed by one parser
([`crates/agent-vm/src/host_credential.rs`](../../crates/agent-vm/src/host_credential.rs)),
and the **later `expiresAt` wins**. An absent or unparsable expiry sorts as
`i64::MIN`; an exact tie keeps the **file**, so a host whose Claude Code writes
only the file observes no change at all — the keychain is an additional
candidate, never a replacement.

```
file ─────┐
          ├─ eligible? (parses ∧ non-empty claudeAiOauth.accessToken)
keychain ─┘        │
                   ├─ neither  → Err, the *file's* reason (today's 503 vocabulary)
                   ├─ one      → that one
                   └─ both     → later expiresAt; tie → file
```

One module owns location, reader, selection and parse. Its three consumers keep
their own policy: capture decides what to install, the hook decides serve /
rotate / fail, doctor decides what to render. The hook re-reads **both**
locations at every re-read point, which is the actual fix: the store the host CLI
refreshes is the one the old rotation could not see.

Capture still writes exactly two things — the 0600 host-only token file and the
guest placeholder carrying the chosen `expiresAt` — and **agent-vm never writes
either location**. The read-once/write-only-the-host-copy invariant is unchanged.

### Selection is a freshness heuristic, not a validity check

A later `expiresAt` does not prove a bearer is still accepted, nor that it
belongs to the account the user meant. It is the only ordering two opaque blobs
offer, and it is right in the case that matters: the location the host CLI
refreshed most recently. Expired-but-parseable credentials stay **eligible**;
expiry only orders candidates, and the hook decides from the chosen one exactly
as before. That is why a stale launch does not bail: capture succeeds, and the
guest's refresh heals the session.

### Why `security`, not `keyring` or the Security framework

The item's ACL trusts the binary that created it, `/usr/bin/security`, because
Claude Code spawns that binary for every read and write. Measured on the
reporting host: `security … -w` returned immediately, while an equivalent read
from a non-Apple binary through the `keyring` crate (already a dependency)
**blocked for 25 s on a consent dialog**. A proxy hook must never do that, and
`kSecUseDataProtectionKeychain`-style non-interactive reads are not reachable
through the `security` CLI — which is the whole reason for reading through it.

### `/usr/bin/security` is pinned

[#808](https://github.com/gregwebs/agent-vm/issues/808) reverses the original
PATH decision. A security review ranked a PATH-hijacked host keychain read above
the former claim that it added no security risk. Production invokes the absolute
`/usr/bin/security` path, so it resolves no keychain program through the
environment. Tests pass a fake program only through the
`AGENT_VM_TEST_SECURITY` override compiled in unit and debug builds; a shipped
binary cannot be diverted by that variable.

### Bounds

| Bound | Launch and `doctor` | Hook |
|---|---|---|
| Keychain polling budget | 5 s | 2 s |
| Budget coverage | **one** deadline across the account-qualified query and its bare retry | same |
| Item size | `MAX_HOST_CREDENTIAL_FILE_BYTES` (1 MiB) **on the item**; cap+1 bytes are collected so the newline `security -w` adds is not counted, and anything still over the item cap is oversized | same |
| stderr | drained to a sink, never logged, never in an error | same |
| child environment | `host_cli`'s allow-list: cleared, then `HOME`/`PATH`/`USER`/`LOGNAME`/`TMPDIR`/locale/proxy vars | same |
| trailing byte | at most one `\n` removed — the presentation byte `security -w` adds | same |
| hex presentation | one decode, only after a failed parse, on a non-empty even-length all-hex string (so at most the item cap, and at most half of it decoded) | same |

A timeout, a non-zero exit other than "item not found", a malformed blob or an
oversize makes the keychain candidate **ineligible** — never an error that fails
a launch, never a block.

What that buys is a **polling/wait budget, not an absolute deadline**. Each
attempt costs its share of the deadline plus the bounded kill/reap and collector
grace that follow it; process spawn and OS scheduling sit outside the arithmetic,
and the runner checks for a successful exit before it consults the elapsed time,
so a read that answers late but answers is kept rather than discarded to defend a
boundary. The cleanup is not free and is counted: every attempt ends in `finalize`,
which reaps within `REAP_CEILING` and waits up to `STDERR_GRACE` for each of the
two collectors, and the success path spends one more `STDERR_GRACE` on stdout
before that. The worst case for one read is therefore the polling deadline plus
one `REAP_CEILING`, four `STDERR_GRACE` waits (two per attempt) and two
`POLL_OVERSHOOT` granularity ticks — `HOOK_KEYCHAIN_NOMINAL_COST`, which the hook
assertion spends three times alongside the lock ceiling, the 45 s CLI timeout and
slack, and requires to fit microsandbox's 90 s handler budget; it does not claim a
hard real-time guarantee under arbitrary OS delay.

**Calls per attempt:** **two** is the maximum, and it is also the common
non-success number. A read that finds the item makes **one** call; a miss on the
account-qualified query falls through to the bare retry, so an item that is not
there costs **two** exit-44 calls. No call is made when the attempt starts with
its share of the shared deadline already spent, or in a build with no keychain
location at all (non-macOS, where the file is the whole answer).

`errSecItemNotFound` is exit status **44**. A test override that names no
executable is also treated as absent, so `doctor` stays byte-identical in that
fixture.

### The measured `security` contract

Established by a test against the real `/usr/bin/security` in a **disposable**
keychain (never the login keychain, never the default search list, never the real
item). It runs in the `macos` CI job (`script/test/keychain-contract.sh`, through
`script/test/ci-legs.sh`) and stays opt-in locally: the test is
`#[ignore]`d and only runs with `AGENT_VM_REAL_KEYCHAIN_CONTRACT=1`.

| Fact | Measured behaviour |
|---|---|
| Read shape | `security find-generic-password -a <acct> -w -s "<service>"`; the keychain is a positional argument on this macOS, which is how the contract test isolates itself |
| `-w` output | the item's data followed by exactly one `\n` |
| Writes | plaintext (`-w <data>`) and hex (`-X <hex>`, the option Claude Code passes through `security -i`) both round-trip to the intended bytes |
| `-w` and non-printable data | **hex-encodes** the data — a trailing `\n`, or any byte outside printable ASCII, is enough. The adapter recognises that presentation and decodes it exactly once ([#497](https://github.com/gregwebs/agent-vm/issues/497)), so a credential JSON that gains one such byte stays selectable |
| Missing item, or an item under a different account | exit status **44** |
| Bare query | finds an item when exactly one matches; with several matches the order is not specified, which is why the bare query is only a retry for a miss |

That hex behaviour is also why the "one newline retained" rule is stated as a
byte-level rule for the adapter: data the CLI would present as plaintext never
ends in a newline, because such data is presented as hex instead.

### One decode is the whole policy

`security -w` is the only writer of the hex presentation, so the decode lives in
the adapter: try the JSON parse first and, only when it fails on a non-empty,
even-length, all-hex-digit string, decode **once** and parse again (#497). The
file location gains no decode path, gains no second parser, and the failure
vocabulary is unchanged.

One decode settles the question, which is why there is no nesting and no
recursive retry:

- Plaintext can never arrive as hex — `{` is not a hex digit — so a document
  that parsed is never decoded, and the two presentations cannot be confused.
- A second decode could only re-decode a decoded buffer, and hex of hex decodes
  to hex, not JSON, so it could only manufacture a credential out of an item
  that holds none. An item whose data is hex-shaped but not a credential
  (`deadbeef`) therefore stays ineligible.
- The bound does not change: the decode runs on at most the already-capped
  buffer, and produces at most half of it.

A double failure stays an ineligible candidate with
`Unusable::HostCredentialMalformed`, and the reason that survives is the
**decoded** parse's. It describes the item rather than the presentation — a
hex-encoded non-credential reads as `missing claudeAiOauth`, not as "not valid
JSON" — and it carries only serde's own error text, the same shape the file
location already renders, so no item bytes reach `doctor`, a log or an error.

### Account precedence

The item is written for one account, so the query is account-qualified first,
mirroring Claude Code's own computation ($USER, then the passwd name, then its own
very small charset rule and its own literal fallback `claude-code-user` —
`$LOGNAME` is never consulted). `security` matches **any** account when `-a` is
omitted, so a miss falls through to the bare `-s` query as belt and braces; the
first match wins.

### Known risk, documented rather than solved

A locked login keychain can show an unlock dialog for `security` too. The polling
budget bounds **agent-vm's wait** — the process group is killed at the deadline —
and `doctor` then renders the item as
`macOS keychain UNUSABLE - timed out after 5s (is the login keychain locked?)`
rather than omitting it. It is not a guarantee about the dialog's own lifetime: a
resident GUI agent can keep that window in front of the user after agent-vm has
given up on the read.

### Known limitation

A custom `CLAUDE_CONFIG_DIR` (or a non-production environment) changes the
service name: Claude Code appends `-<sha256(config dir)[0..8]>` and an
environment suffix. agent-vm reads the default item only, which matches the
limitation its hard-coded `~/.claude/.credentials.json` already has for the file
location.

### No new Verus contract

[ADR-0018](0018-machine-checked-boundary-contracts.md) contracts are for leak
boundaries, resource limits and untrusted-input parsing. Selection here is an
*availability* decision over two already-bounded reads, and the bytes still go
through the existing serde parse; the cap comparison sits inside an I/O adapter,
the same way `read_bounded_regular_file` does it. Recorded so the omission is a
decision, not an oversight.

### Three `doctor` renderings change on a host with no keychain item

`doctor` now uses the hook's parser for the Anthropic row. Every valid credential
renders byte-identically, and the row shape and wording do not change, but three
*malformed* cases do:

| Credential | Before | After |
|---|---|---|
| empty `claudeAiOauth.accessToken` | `ok` | `UNUSABLE - claudeAiOauth has no accessToken` |
| `expiresAt <= 0` | `ok (EXPIRED …)` | `ok` (no expiry) |
| float `expiresAt` (e.g. `9999999999000.7`) | `ok` | `ok (expires in …)` — truncated to an integer millisecond value and rendered as an ordinary relative expiry against the current clock, not `ok` and not a literal float |

Keeping a second parser to preserve those three strings was rejected: calling an
empty token `ok` while capture writes it and the hook refuses it is a defect.

## Evidence

Probes run on the reporting Mac (macOS with a real `Claude Code-credentials`
item) before the implementation:

| Probe | Command | Result |
|---|---|---|
| Not-found status | `security find-generic-password -s "agent-vm-probe-<pid>-absent"` | **44** |
| Hermeticity with a temp `HOME` | `env -i HOME=$(mktemp -d) PATH=/usr/bin:/bin security find-generic-password -s "Claude Code-credentials"` | **44** — `security` resolves `$HOME/Library/Keychains/login.keychain-db` |
| Hermeticity with **no** `HOME` | `env -i PATH=/usr/bin:/bin security find-generic-password -s "Claude Code-credentials"` | **0** — the real item. `security` falls back to the passwd home, so a harness that unsets `$HOME` is *not* isolated |
| Item shape | `security find-generic-password -s "Claude Code-credentials"` | `acct="claude"` = `$USER`; `-w` prints the file-shaped JSON |
| `keyring` crate read from a non-Apple binary | reporter's measurement | blocked ≥ 25 s on a consent dialog |

**The CLI does persist a refresh to this item** — the assumption the self-heal
rests on. Recorded from the installed Claude Code 2.1.310 binary (fragments
quoted, not paraphrased): the store's service name is
`` `Claude Code${suffix}` `` built from `var zRe="-credentials"`; its write path is
`` `add-generic-password -U -a "${s}" -s "${n}" -X "${o}"` `` fed to `security -i`;
and the OAuth refresh calls that path through a compare-and-swap in a three-attempt
loop, logging `"OAuth refresh CAS save failed"` on failure. A rotated access token
therefore lands in the keychain item, not only in memory — so the hook re-read is
worth shipping, and the fallback ("ship capture only; mid-session expiry recovers
by relaunch") does not apply.

Test isolation after [#808](https://github.com/gregwebs/agent-vm/issues/808)
uses the explicit `AGENT_VM_TEST_SECURITY` override rather than a `PATH` shadow.
The no-`$HOME` harnesses — `config_doctor`, `mount_follow_links`, `mount_fork`,
and `mount_protected_pi` — use `support::security_without_host_keychain()` to
pass an exit-44 stub through that seam. Unit tests that read the keychain name
an explicit fake or unspawnable program too. The override is compiled only in
unit and debug builds; a shipped binary invokes `/usr/bin/security` directly.

## Alternatives rejected

- **Read the item through the `keyring` crate or Security.framework.** The 25 s
  consent dialog, above.
- **Resolve `security` through `PATH`.** Rejected by
  [#808](https://github.com/gregwebs/agent-vm/issues/808): a PATH-hijacked host
  keychain read is a security risk, and the explicit debug/unit test seam
  preserves fixture control without exposing a shipped binary to it.
- **Let `credentials.yaml` name the foreign item.** A same-named entry is a
  **Replaced provider**, which drops the guest placeholder *and* the OAuth
  refresh route, so expiry would become unrecoverable without a relaunch.
- **Sync or repair `~/.claude/.credentials.json`** from the item. That makes
  agent-vm a writer of the vendor's login path — the one thing the invariant
  forbids — and re-stales wherever a user has two consumers.
- **`claude setup-token` / long-lived tokens.** A different credential with a
  different lifecycle; it does not fix a user's existing login.
- **Add a keychain location to the other three providers.** Out of scope: Codex's
  `~/.codex/auth.json` is a file on the reporting host, and Linux Secret Service
  is agent-vm's *own* store ([ADR-0024](0024-host-secret-inventory.md)), a
  namespace agent-vm owns. A foreign item is never addressed through it.

## Consequences

- A macOS user whose login is only in the keychain needs no manual file surgery,
  and a host that writes both locations uses whichever is fresher without
  configuring anything.
- A stale file can no longer shadow a live keychain login, and an expired access
  token recovers mid-session without relaunching the sandbox.
- A launch on macOS now attempts one `security` read (a second only when the
  account-qualified query misses, none when the location is unavailable), and
  `doctor` does the same within its 5 s budget: 5 s at launch and in `doctor`,
  2 s in the hook. A locked keychain **may** show an unlock dialog; agent-vm's
  wait for it is bounded by those budgets and then degrades to the file, while
  the dialog itself is the platform's behaviour and is not bounded here.
- `snapshot_host_creds` stays file-only — a keychain item has no hashable path —
  and the launch notice (`run::creds_notice`) is unchanged: once the fresher
  location wins, the anomaly it would warn about no longer affects the guest.
- `doctor` gains a source clause only when an item exists.
