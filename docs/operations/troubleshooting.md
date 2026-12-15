# Troubleshooting and host integration

herdr, doctor, the microsandbox cache and database, and the guest user.

## Running under herdr

[herdr](https://herdr.dev/tui/docs/agents/) shows a terminal sprite for the
agent it detects in each pane. It sees this launcher, not the guest agent behind
it, so a shipped tool declares a **pane agent hint** (`herdr_agent`) and
`agent-vm` labels itself with it: when `HERDR_ENV=1` and `HERDR_AGENT` is
absent, a launch of an eligible tool replaces itself with the same PID plus
`HERDR_AGENT=<hint>`. The six shipped agent templates are labelled automatically
— `pi`, `claude`, `codex`, `opencode`, `copilot`, `agy` — while `dsh` and `shell`
declare none.
A replacement catalog labels only what it declares.

- **Opt out** with `HERDR_AGENT= agent-vm pi` (an empty value counts as present,
  so nothing is relabelled and no sidebar entry appears).
- **Override** for one command: `HERDR_AGENT=pi agent-vm run pi`.
- **No automatic hint** for `run`, the top-level `--`, or a bare `shell`. `run`
  and `--` name no catalog declaration; a bare `shell` is excluded by route even
  when a project declaration supplies it, so a hint on one is report-only
  (`doctor` prints it). Provisioning `pi` from another tool's `tools` list is not
  selection either. A `home:shell`/`repo:shell` is not the bare affordance and
  can opt in with its own hint.
- **State is screen-detected only.** The label names the agent; the state herdr
  shows comes from the guest's screen. Metadata and session relay are
  [#761](https://github.com/gregwebs/agent-vm/issues/761).
- **Pi with an editor-replacing extension** (for example
  `@burneikis/pi-vim`) can hide the composer line herdr looks for. Pi is still
  recognized, but it stays `idle` while working, because no screen rule matches
  and herdr applies its known-agent idle fallback; see
  [herdr#6248](https://github.com/herdrdev/herdr/issues/6248) for the fix or
  workaround. To work around it, copy the **active** Pi manifest in full to
  `~/.config/herdr/agent-detection/pi.toml`, keep its other rules, and add
  `{ line_regex = ['^\s*[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏] Working$'] }` to the `any` list of each
  of its two `working` rules, keeping their existing matchers; then run
  `herdr server reload-agent-manifests` (see
  [detection manifests](https://herdr.dev/tui/docs/agents/#detection-manifests)).
  Check which manifest is active with `herdr server agent-manifests --json`.

## Moving the state root

If your state root is inside the project you launch from, or under a writable
`--mount`, every launch from there refuses with a message naming
`<hash>.sessions` and this section. Move it once:

1. **Stop every session of the affected projects.** A running session launched
   before this guard existed still lets its guest write `.sessions` while you
   move its state.
2. Choose a state root outside every project you launch from, for example
   `export AGENT_VM_STATE_DIR=~/.avm`. Launching from, or mounting, a narrower
   directory works too, and needs no move.
3. Or move the existing root and point the variable at the new place:

   ```bash
   mv ~/.local/state/agent-vm ~/.avm && export AGENT_VM_STATE_DIR=~/.avm
   ```

   That one directory holds this project's state, `.secrets`, `.mounts`, image
   pins and — when `AGENT_VM_STATE_DIR` was set — `msb-home`. The private
   `msb.db` records absolute paths, so if the runtime rejects it, run
   `agent-vm doctor --reset-msb-db`, which resets the runtime's own database
   only: image approvals, secret stores and forks are untouched.
4. An existing `.sessions` is adopted where it is, and only if it is a real
   directory owned by you with mode exactly `0700`; anything else is not
   adopted, and one notice says so.

## Shared microsandbox image cache

By default agent-vm keeps its microsandbox state — including the OCI image
cache — entirely private under `MSB_HOME` (see above), so a
separately installed `msb` (Homebrew on macOS; a distro package,
`cargo install`, or a from-source build on Linux) can never shadow
agent-vm's KVM-enabled `libkrunfw`. That also means agent-vm and any other
`msb` install each store and pull their own copy of every image.

Set `AGENT_VM_SHARE_MSB_CACHE` (accepted: `1`/`true`/`yes`/`on`) to opt into
redirecting only agent-vm's image cache at the shared `~/.microsandbox/cache`
directory that other `msb` uses, so image layers/vmdk/manifests aren't stored
or pulled twice. Use `AGENT_VM_MSB_CACHE_DIR=<path>` to point at a
non-default cache location instead. This opt-in is one-way: the first run
with it set writes `MSB_HOME/config.json`, and unsetting the variable later
does not revert that write (see *Reverting is a manual step* below). Every
spelling in the accepted set counts, so a `AGENT_VM_SHARE_MSB_CACHE=yes`
left over in a shell profile opts you in on the next run.

What stays private: `db/`, `tls/`, `secrets/`, and `sandboxes/` remain under
`MSB_HOME`; only the cache is shared. `libkrunfw` is
unaffected (resolved via `MSB_PATH`, not the cache override), so the
shadowing protection above still holds.

Caveat: only enable this when the other `msb`'s version is close to the
vendored fork's — the on-disk cache format (erofs/vmdk/manifest schema) is
not guaranteed compatible across microsandbox versions. Avoid running the
two concurrently against the shared cache with mismatched versions. If
images misbehave, unset the variable **and** remove the persisted redirect
as described in *Reverting is a manual step* below — unsetting the variable
alone does not fall back to the private cache.

**Reverting is a manual step.** The redirect is persisted to
`MSB_HOME/config.json`. Unsetting
`AGENT_VM_SHARE_MSB_CACHE` does **not** by itself restore the private cache —
agent-vm only writes `config.json` when the flag is on, so a later flag-off
run leaves the previously written `paths.cache` pointing at the shared
directory. To fully revert, delete that `config.json` (or remove the
`paths.cache` key from it).

## Checking what agent-vm can see

```
agent-vm doctor
```

Prints the active `MSB_HOME` and bundled schema, then every host
credential source agent-vm reads — present / absent / unusable, plus how
long the Claude token has left — and which of them were captured for the
project you run it in. It never prints token bytes, and it never repeats the
value of a launcher variable it refuses or ignores. A row is withheld only
when `credentials.yaml` is unusable — the only state in which it can claim one of
those names — and that row's path actually came from `AGENT_VM_STATE_DIR`,
`XDG_STATE_HOME` or `XDG_CACHE_HOME`: the row keeps its label, names that
variable, and says the value is not shown (#353). A `$HOME`-derived path prints
unredacted, and `--reset-msb-db` names the db it moves, because that
recovery command needs the path. This is the first
thing to run when an in-VM agent comes up signed out. See
[Credentials](../../USAGE.md#credentials).

After host agent credentials, a `==> credential store` section reports exactly
one status row before the tool configuration:

```text
credential store: not probed (0 tracked names)
credential store: reachable (read-only check)
credential store: unavailable (<fixed failure advice>)
credential store: not probed (inventory unavailable)
```

The first row means the validated names-only inventory is empty or absent: no
native lookup runs, and store health remains unknown. Otherwise doctor makes one
reserved-account lookup, regardless of the number of tracked names, without
reading user credentials, taking an inventory lock or creating files. A pending
read emits one warning after about 2s and is abandoned after about 5s, even on a
terminal (plus scheduler/output overhead). `reachable (read-only check)` says
only that this lookup answered: it does **not** mean writable, unlocked, or that
every item is accessible. A write-testing probe is deliberately not run, not even
by default — it would create and destroy a synthetic store item, which `doctor`
never does, and could prompt — so the row names the check that ran instead. An
inventory error adds an escaped recovery diagnostic. See [ADR-0024](../adr/0024-host-secret-inventory.md#amendment-credential-store-diagnostics-agent-vm-379)
for the store boundary and platform limitations.

The reserved account is never written by agent-vm and cannot be selected through
`ServiceName`; it is not an OS-enforced reservation against other programs or
manual keychain editing. Under normal successful searches its absence becomes
NoEntry/Absent. Native setup/search failures, including a missing Linux default
collection, remain classified failures rather than being forced to Reachable.
A lookup may prompt or fail before absence can be established. On macOS an
externally created matching reserved item could have its bytes read and discarded
inside keyring; no secret bytes cross the adapter. Neither a no-prompt guarantee
nor a universal absent-account NoEntry guarantee is made.

It also prints the resolved [tool configuration](../../USAGE.md#tool-configuration) — the same
verb list `agent-vm --help` shows. Each verb row reports what that launch
resolves: `credentials=` is the tool's own declared built-in providers, while
`provisions=` and `persist=` are folded over its `tools` closure — the same
closure the launch links. Because a closure can add paths the row's own tool
does not declare, the `persist=` count names the own count in parentheses
whenever the two differ, e.g. `persist=3 (own 1)`.

Neither provider column shows a custom `credentials.yaml` service:
`credentials=` lists the five built-in names only, and a custom service is
resolved from its authorization at launch. A `required: true` authorization
whose value is missing still refuses that launch, and no row here reports it.

**Launch-aware credentials.** A `credentials.yaml` entry named after a built-in
provider replaces that provider's credential handling for every launch that
requests it (see [Authorizing a stored value for injection](credentials.md#authorizing-a-stored-value-for-injection)). So
the host-credential rows are annotated: a provider a configured launch replaces
reads `replaced by credentials.yaml for <verbs> (host file not read)` rather
than leaving a green/absent row to be misread, and a provider no configured
launch requests reads `not requested by any configured launch`. When a
configured launch requests an authorized service, `doctor` also prints a
`==> credentials.yaml (launch credentials)` section naming it as `authorized for
this launch` — or, for a `source: secretspec` entry, `authorized for this launch
from SecretSpec (<name>, profile <profile>, manifest <path>, executable <path>)`
with the note that the launch resolves the value through `secretspec serve
--read-only`, not `doctor`. `doctor` never runs the configured SecretSpec
executable and never asks SecretSpec for a value, so its output is identical
whether or not one could be served. This launch-authorization view reads the
authorization file only —
**not** the credential store — so that view never prompts and never writes; whether
a value is actually stored
is [`agent-vm secret ls`](../../USAGE.md#storing-your-own-secret-values)'s answer, and the
section says so. A host with no `credentials.yaml`, or with only authorizations
no launch requests, prints no credential rows; the section still appears when
the file itself needs a diagnostic (a file-mode or compatibility-alias warning).

**Guest-managed Pi credentials.** The same run also reports the project's
persistent Pi state (canonical `<state>/pi/agent/{auth,models}.json`, plus any
real pre-#96 `<state>/home/.pi` that a launch has not yet moved). The report is
**structural**: it names a provider ID, a credential kind (`api_key`/`oauth`/
`configuration`/`unknown`) and field names such as `key`, `access`, `env` or
`headers.Authorization` — never a value, command, environment reference or URL.
An exact agent-vm placeholder is quiet; anything else, or a malformed/unsafe/
oversized file, is reported as potentially sensitive. Only `auth.json` and
`models.json` are inspected — settings, sessions and installed packages are not.

`doctor` never resolves `!command` values, expands environment references,
refreshes OAuth, or writes, rewrites or removes anything; it only reads: the host
credential files above, the tool configuration, `credentials.yaml`, the two
Pi files, the cached image metadata of the selected image, plus the names-only
secret inventory and optional bounded native credential-store check above. Ordinary `doctor` also performs **no** initialization
at all — it is dispatched before microsandbox bootstrap, so it works even when the bundled `msb`
is missing or unpatched, and it reports the computed paths rather than validating
that binary. The explicit `agent-vm doctor --reset-msb-db` is the mutating
exception and keeps its existing behaviour.

Ordinary doctor exits nonzero for inventory discovery/load errors or credential-store
availability failures, after printing the complete report when `MSB_HOME` can be
computed. An absent inventory is a successful not-probed result. An uncomputable
`MSB_HOME` still fails early. Configuration, boot-image and invalid-image-environment
errors retain precedence over store health failures; output I/O failures take
precedence over deferred diagnostics. Reset skips inventory discovery/loading and
native availability entirely, even with broken configuration or inventory.
Located damage to the image-approval store also fails ordinary doctor, even when a
valid selected image would otherwise win; the documented exception is the
invalid-Unicode `AGENT_VM_IMAGE_TAG` branch, whose environment refusal stays the
single trailing diagnostic. An unlocatable `$HOME` adds no failure of its own.

The report is advisory, not enforcement: it neither blocks a launch nor promises
that a host substitution exists. Your decision whether to remove or rotate a
guest-managed credential.

## A tool keeps announcing refusals it does not need

Some tools dial hosts they do not need, and each refusal is announced once. If the
tool works without those hosts, **add one field to the declaration that already
wins the tool's verb** — not a new `[[tools]]` block, and not a replacement:

1. Run `agent-vm doctor` and find the row for **the verb you launch**
   (`1. agy -> ...`). Its `source=` column names the declaration that wins it:
   `source=user:<file>`, `source=project:<file>`, or `source=sourced:<alias>:<file>`
   for a file the project sources. Two cases have no file to edit yet:
   - `source=built-in` means no file's declaration wins **this** verb. (A
     qualified same-name declaration can still exist — doctor lists it as its own
     row, e.g. `home:shell` beside the built-in `shell`.) For a tool other than
     `shell`, `agent-vm tools print <name> >> ~/.config/agent-vm/config.toml`
     writes the shipped definition into your user config, and because nothing else
     declares that name, the bare verb you already launch is the one you just
     edited.
   - **The bare `shell` verb is special.** A user or sourced `shell` never claims
     the bare route — it is reachable only as `home:shell` (or `<alias>:shell`) —
     so `tools print shell` plus steps 2–3 changes `home:shell`, not the `shell`
     you ran. Either launch `agent-vm home:shell` after that edit, or declare
     `shell` in the **project** config (`agent-vm config edit`), which does claim
     the bare route; then keep launching `agent-vm shell`.
2. Open that file and find the `[[tools]]` block whose `name` is the tool.
3. Add the `ignore_egress` line inside that block and leave every other field as it
   is:

   ```toml
   [[tools]]
   name = "agy"
   command = "agy"
   args = ["--profile", "work"]                  # keep: replacing the block drops it
   network_requests = ["api.example.com"]        # keep: the tool's own authority
   ignore_egress = ["aicode.googleapis.com", "play.googleapis.com"]
   ```

A second declaration of the same name in one file is a load error, and replacing
the block silently drops its `args`, `network_requests`, `credentials` and
`env` — the shipped `agy` template declares `--gemini_dir` and
`AGY_CLI_FORCE_FILE_TOKEN_STORAGE` among them. Edit an existing `agy` block in
place rather than appending a second one.

The refusals stay refused and stay listed in `agent-vm access`, marked
`ignored (tool agy)`; the eligible ones are simply not announced — no hint, no
question, no banner. An ignore never widens what the guest can reach, which is what
allowing the name would do. It covers an exact hostname on every port, so a
subdomain needs its own entry. Only an attempt an allowance could name is ignored
(a DNS query or a TLS name), so a plain HTTP `Host` attempt of that name can still
be announced, and an address, a policy lock or a credential refusal cannot be
covered at all.
See [Ignoring a refused hostname](refusals.md#ignoring-a-refused-hostname). To see
what a running launch actually adopted — before, during or after any refusal —
run `agent-vm access ignores [--session ID]`. It also names the ports an applied
hostname grant already covers: a name listed as `moot: TLS port 443` has a grant
row on that port, so the ignore has nothing of its own to act on there — which is
not a promise that the traffic succeeds, and a plain HTTP `Host` attempt of the
same name is still announced. See
[Seeing what a running session ignored](refusals.md#seeing-what-a-running-session-ignored).

## Recovering from a forward-migrated microsandbox db

sea-orm migrations in microsandbox are one-way. If a newer, separately
installed `msb` ever opens agent-vm's private `MSB_HOME/db/msb.db`, it
forward-migrates the schema — and the older bundled `msb` agent-vm ships
can then never open that database again. Every subsequent `agent-vm`
command that talks to the db (`claude`, `codex`, `shell`, ...) fails.

agent-vm detects this up front — on `shell`/`run` and on `agent-vm msb
<args...>` — and stops with a message naming the offending migration(s)
instead of letting the raw sea-orm error through. Recover with:

```
agent-vm doctor --reset-msb-db
```

This moves `msb-home/db/` (including the `-wal`/`-shm`/lock files) aside to
a timestamped `db.reset-<epoch-seconds>` sibling — non-destructive, and
reversible: the command prints the instruction that puts it back. That
instruction is one line even when the path holds a control byte, and it names
the bytes the filesystem actually holds (not the escaped spelling the
`from:`/`to:` lines show). It is a guard, not a bare `mv`: if a launch has
recreated `db/` in the meantime, it refuses — naming both paths on stderr, with
a nonzero exit — because moving the backup then would nest it inside the new
database instead of restoring anything. Move the current `db/` aside and paste
it again, or keep the new database. A path that needs no quoting prints as
itself, so no shell reinterprets it; one that needs `$'…'` is read only by bash
or zsh, so the report prints `(quoted for bash or zsh)` on the next line. That
note is about the words: the command itself is POSIX shell syntax, so run it
with `sh`, bash or zsh, not fish. Interactive Bash with history expansion on is
the one exception: if the path contains `!`, enter `set +H` on
an earlier line first, or paste into zsh instead. The command resolves
`MSB_HOME` the same way `agent-vm` itself does, so it only ever touches
agent-vm's private state, never a separate `~/.microsandbox` install. The instruction names absolute paths, so it works
from any directory. The state root itself is absolute by rule: a relative
`AGENT_VM_STATE_DIR` is refused before anything moves, and a relative
`XDG_STATE_HOME` is ignored (as the XDG spec asks) with a note on stderr naming
the root actually used. If no `db/` exists, it prints a no-op message and exits
0.

The next `agent-vm shell`/`run` finds no `db/` and lets the bundled `msb`
recreate it fresh at its own schema, re-pulling images on first boot — no
further action needed.

## Guest user / `--root`

By default the in-guest agent runs as **the host user** — the same
uid/gid that invoked `agent-vm` — instead of root. This is defense-in-depth
on top of the microVM boundary itself; matching the host uid is also
required to keep write access to the project/state bind mounts (a
non-root guest uid only gets owner bits on those when it equals the real
host uid). `whoami`/`id` inside the guest report your host username
(resolved from `$USER`) with your host uid/gid; `$HOME` is your **host home
path** (for example
`/Users/alice`), backed by the host directory `<state>/home` inside the
per-project state dir, with the
`.claude`/`.gitconfig`/`.config/gh`/`.pi`/etc. dotfile symlinks rooted there
instead of at `/root`.

Pass `--root` (or set `AGENT_VM_ROOT=1`) to run the guest as uid 0 with
`HOME=/root`. You need `--root` for:

- **Docker-in-VM** — `dockerd` needs root; there's no non-root path for it.
- Anything else that specifically expects to run as root inside the guest.

See [`docs/adr/0001-non-root-guest-via-native-user.md`](../adr/0001-non-root-guest-via-native-user.md)
for the full design rationale.

## `No space left on device`

The writable root disk — the image's own filesystem outside every bind mount, so
`/tmp`, `/var` and `/usr` — is 16 GiB by default. `--root-disk <GIB>`
(`AGENT_VM_ROOT_DISK_GIB`) sizes it for one launch.

It holds no build cache, by design: each launch creates it and discards it with
the sandbox, so raising it buys scratching room, not anything that survives.
`$HOME`, the project directory and every `--mount` are host binds and draw
nothing from it, so a cache that must outlive the launch belongs in one of those
— a writable `--mount`, or the build tool's own cache directory pointed at the
project (for example `CARGO_TARGET_DIR`, or `npm_config_cache` from a project
runtime hook).
