# Writing the configuration

Sources, the project config, tool definitions, and the shipped catalog.

## In-repo `config/agent-vm.toml`

A repository config is **not** auto-loaded. The suggested repository path is
`./config/agent-vm.toml`, named as a source in the project config:

```toml
# Top-level keys must precede the first [[sources]] header.
image = "repo:image"          # optional: let the repo choose the boot image

[[sources]]
name = "repo"
path = "./config/agent-vm.toml"
```

`image = "repo:image"` is optional and selects that file's image. Each of the
source's `[[tools]]` declarations is then a launch verb — bare when the name is
unique, otherwise as `repo:<verb>`.

A repository that still ships the legacy `.agent-vm/config.toml` gets a note at
the end of `==> tool configuration`, because that path is never read:

```text
note: /work/repo/.agent-vm/config.toml is not auto-loaded; a repository config is read only when this
project's config sources it. To use it, review its content, move it to
./config/agent-vm.toml, and source that file: run `agent-vm config edit`
and add a `[[sources]]` entry for it.
```

The note does not change the exit status and appears whether the configuration
loaded or failed. It disappears once the project config sources that path: either
the moved `./config/agent-vm.toml` (no legacy file is left to report) or the
legacy path itself, for a project that already sourced it. To keep a legacy
catalog:

1. review the file — it may have come from a branch you do not trust;
2. move it to `./config/agent-vm.toml` (the note is about the legacy path, not
   about repository configs in general);
3. run `agent-vm config edit` in that project and add the source entry inside
   the existing project config. A project with no config yet is created seeded
   with the `home` source; add one table and leave the rest alone:

   ```toml
   [[sources]]
   name = "repo"
   path = "./config/agent-vm.toml"
   trust = false
   allow = false
   ```

4. answer the review the same run shows for the new `trust = false` source, or
   run `agent-vm config approve` afterwards;
5. run `agent-vm doctor` and confirm the verbs appear and the note is gone.

A `trust = false` sourced file is content-pinned before its bytes are parsed.
A digest not already approved refuses a non-interactive launch; `config edit`
shows a review and asks once before it records the new bytes (see
[Editing the project config](#editing-the-project-config-agent-vm-config-edit)).
Keep secrets out of a sourced file: the review deliberately shows its text and
the protected project store retains an exact snapshot.

`agent-vm config diff` and `agent-vm config approve` review and record a pinned
source without a launch (see
[Managing the project config](#managing-the-project-config-agent-vm-config)).
To *share* a team catalog, have the project config [source](#sources) it instead
of copying definitions.

## Managing the project config (agent-vm config)

`agent-vm config` is a built-in that reads and writes this project's
`projects/<project-id>/config.toml` **without a runtime**: it works with no msb
installed, no cached image and an `AGENT_VM_STATE_DIR` that does not exist, and it
works while the configuration is broken or has unapproved source pins.

- `agent-vm config show` prints the effective configuration: the resolved
  `[[sources]]` with `trust`, `allow` and `pin=approved sha256:<hex>`, the
  authorized image, `default_tools`, the project's `use_tools`/`use_mounts`/
  `use_egress` authorizations, the effective top-level `mounts`, and `[network]` with the
  **complete** resolved `allow_egress` set. It is read-only and offline, never
  prints a CLI or environment override, and exits 0. A load or catalog error
  prints the header and the error and exits 1; a pending source's error names
  `agent-vm config diff` and `agent-vm config approve`.
- `agent-vm config diff [SOURCE]...` prints the escaped review of every
  `trust = false` source whose current bytes match no approved digest, exactly
  the transcript the interactive prompt shows. `SOURCE` is a `[[sources]]`
  `name`, or `:dockerfile` for the project config's Dockerfile; with none, every
  pinned file is reviewed. It is read-only: it never
  creates a store or a lock and never approves. The transcript goes to stdout
  and a final stderr line names the changed aliases. Exit status is `diff(1)`'s:
  **0** when every pinned source matches an approved digest (nothing is printed),
  **1** when a diff was printed, **2** for a read, size or output failure.
- `agent-vm config approve` shows the review and asks `[y/N]` on this project's
  foreground terminal, then records exactly the sources it showed. With no
  interactive terminal it refuses, writes nothing, and points at the
  non-interactive form. An already-approved source needs no answer.
- `agent-vm config approve --expect SOURCE=sha256:HEX ...` is the
  non-interactive form: the flag value is the consent, bound to the digest
  `config diff` printed on its `+++` line. `SOURCE` may be `:dockerfile`, and
  when the project declares one it must be named exactly once. It approves only
  when **every** declared pinned file is named exactly once and every inspected
  digest equals the expected one; a missing, repeated or mismatched source
  refuses the whole batch and writes nothing. A source named twice, or a
  `trust = true` or undeclared name, is a usage error or a refusal before any
  store work.
- `agent-vm config edit` edits this project's config in your own editor, then
  checks, saves and reviews it (see
  [Editing the project config](#editing-the-project-config-agent-vm-config-edit)).
- `agent-vm config rm` removes this project's `config.toml` and revokes its
  pins — source and Dockerfile approvals alike: `pins.json` is unlinked and the stored `pin-*.toml` snapshots are
  *attempted* in one bounded pass (below). The
  project store directory, `config.lock`, `pins.lock`, and `github-repos.lock` stay — they are
  permanent coordination inodes — and image approvals, `allowances.json`, and
  `github-repos.json` (use `agent-vm config repos revoke --all`) are untouched,
  because they are not project configuration. It asks no question, matching
  `secret rm`. Nothing stored exits 0 with `nothing was removed` and
  creates nothing; a refused write exits 1 with nothing removed, and an
  unreadable or untrusted pin store refuses before anything is removed. The
  pass is bounded at 2,048 names scanned and 2,048 unlink attempts, so what it
  did is what it reports: the snapshots it actually removed, the names it could
  not remove, and — for a pass that did not finish — why it stopped short (its
  bound, or a directory read that failed). A pass that stopped at its bound or on
  an error still exits 0 — the revocation is complete — and names another
  `agent-vm config rm`, which tries another bounded pass. That rerun is not a
  cursor: it walks the directory from its first entry again and may remove
  nothing, so a directory padded with names this cleanup does not own can leave
  snapshot bytes on disk after a completed removal.
- `agent-vm config repos [show]` inspects this project's host-managed GitHub
  repository decisions (`~/.config/agent-vm/projects/<project-id>/github-repos.json`)
  and compares them against `.git/config` / `.gitmodules` candidates in the
  current project directory (read-only). Approved repositories are listed with
  their approval timestamp; declined repositories are listed with their decline
  timestamp and, when detected, provenance. Undecided detected repositories are
  listed separately.
- `agent-vm config repos approve [--expect OWNER/REPO]...` selects approve and
  decline decisions for detected repositories interactively on a foreground
  terminal, or non-interactively records the named repositories as approved when
  `--expect OWNER/REPO [--expect OWNER/REPO]...` is supplied. Approving a declined
  repository records it as approved instead. Newly discovered repositories in
  `.git/config`, `.gitmodules`, or mounted scan roots never auto-approve on
  launch. When every detected repository is approved or declined, a launch
  proceeds with token scope only for the approved repositories; declined
  repositories get no scope and do not prompt. If any detected repository is
  undecided, an interactive launch opens the shared repository selector, and a
  non-interactive launch fails closed before VM creation with approve and decline
  `--expect` commands. The selector walks each undecided repository: **Enter**
  approves the current row and advances, **Down** declines the current row and
  advances, and **Up** returns to an earlier row to change its decision. Type `a`
  or `all` and press Enter to approve every row; type `n` or `none` and press
  Enter to decline every row. After the walk, a summary lists the chosen approved
  and declined sets and asks for confirmation. Confirming records both sets in
  one atomic write under `github-repos.lock` and prints `==> approved GitHub
  repository X` or `==> declined GitHub repository X` per repository. Declining
  the summary, EOF, Ctrl-C, or invalid input writes nothing and starts no VM.
  Later launches with every detected repository decided are silent about declined
  repositories; `config repos show` and `agent-vm doctor` list them. The prompt
  enforces the interactive repository cap before rendering or reading input.
- `agent-vm config repos decline --expect OWNER/REPO [--expect OWNER/REPO]...`
  records the named repositories as declined without a terminal. A declined
  repository grants no token scope, stops prompting, and is listed by
  `config repos show` and `agent-vm doctor`. Approving it replaces the decline.
  Explicit `--repo OWNER/REPO` grants single-launch scope for a declined
  repository without writing the store.
- `agent-vm config repos revoke [--all | OWNER/REPO...]` clears either an
  approval or a decline so the repository is undecided again, or unlinks
  `github-repos.json` (`--all`).

`github-repos.json` is store version 2. An older version is refused without
migration; move the file aside to start over.

Removal is a revocation barrier, not an unlink. Under `config.lock`, `rm` first
writes the pin store's removal marker — a `rotating` record whose manifest still
names the old generation — and only then unlinks `config.toml`, then `pins.json`,
attempts to finalize a new generation under `pins.lock` while `config.lock` is
still held, and then attempts the bounded snapshot cleanup; a header write that
fails is reported and does not skip that cleanup. The revocation is complete
before the cleanup starts: no manifest names an approval, so the leftovers are
bytes nothing names, whether or not the marker was finalized. From the marker
on, every approval in that store is unreadable and no review can record one: a
review of the removed config that was already in flight is refused. A read that
opens the pin store reports it as an interrupted removal instead of a healthy
one, and a read opens the pin store only when a source is pinned — so the marker
is visible for as long as `config.toml` exists. `config edit` also re-checks the
marker after it saves and again before the reload that follows an approval, so an
edit whose config pins nothing still notices a removal staged during the run, and
an approval whose removal was staged while the operator answered is reported with
that approval rather than as a healthy store. With the config already unlinked,
`config show` and `doctor` report the healthy configuration they see (no project
config, the implicit home source, nothing pinned) and exit 0, because nothing
makes them open the store. A crash at any point therefore leaves no usable
approval, and re-running `agent-vm config rm` finishes the removal. That includes
a crash after the marker is finalized and inside the snapshot cleanup, where no
marker is left to adopt: with no `config.toml` and no marker, `rm` looks for the
leftovers themselves, takes `pins.lock`, requires `pins.json` to be absent (only
`ENOENT` counts) and the header to be `live` or `init`, and runs one more bounded
pass. It creates nothing, so a project that never committed or removed anything
still exits 0 with `nothing was removed`. Bytes can survive a completed removal;
what cannot survive is an approval a launch could read. `config rm` deletes
whatever `config.toml` is there, so copy the file elsewhere first if you want to
keep it. While the marker is live, `image set-default` refuses to publish a
replacement config, naming this command. When both apply — an unresolvable
reference *and* a live marker — the marker decides: `set-default` reads it before
it acquires anything, so the operator is told the removal is pending rather than
being handed a registry failure for a reference that could not matter yet.

Exit status: `show` 0 for a printed report, `diff` 0/1/2 as above, `approve` 0
when it records or finds nothing to do, 1 for a refusal or a store error, `edit`
0 when what it published — or found already correct — loads with nothing left to
approve, 1 for every other outcome (the editor failed, a save was refused or the
store no longer held the base, the config does not load, an approval was declined
or could not be recorded, or its receipt could not be printed), `rm` 0 for a
completed removal (including "nothing was removed") or 1 for a refusal or a
failed reset; a usage error is 2 throughout.

`approve`, `diff` and `edit` also refuse while a `config rm` marker is live,
naming the unfinished removal rather than reporting an ordinary project.

## Editing the project config (agent-vm config edit)

`agent-vm config edit` is the one procedure for changing this project's config:
there is no second publication path and no second consent path, because it calls
the same `ProjectConfigStore::save` and the same review commit as `config
approve`.

1. `$VISUAL`, then `$EDITOR`, is the editor. Both empty or unset means `vi` from
   `PATH`, which needs a real foreground terminal on stdin; without one the
   command refuses before creating anything. An explicit editor may be a GUI or a
   headless command — it is run, and its failure is reported.
2. The value is split into an argv, not run through a shell: words are separated
   by whitespace, single quotes make everything literal, double quotes make
   everything literal except backslash escapes, and a backslash outside quotes
   escapes the next character. `$VAR`, `${...}`, backticks, `~` and `|` are
   ordinary characters, and the buffer's path is appended **once**, as the last
   argument. A pipeline, expansion or a `cd` belongs in a wrapper script; the
   refusal for malformed quoting says so.
3. The editor works on a private copy — an `0700` directory inside `$TMPDIR`
   (or `/tmp`), and a `0600` file in it — seeded from the current file or, with
   no project config, from the seed that declares only the implicit `home`
   source (the example in [Sources](#sources)). `$TMPDIR` must be the system
   sticky directory or one this user owns with no group or other write, and so
   must every directory above it, with one addition: a parent root owns is
   admitted when only root can write it too, which is what `/` and
   `/private/var/folders` are. So `/tmp` under `/` keeps working and so does a
   root under a directory this user owns `0700`, while a `0777` non-sticky
   `$TMPDIR`, one under a directory its group or others can write, and one
   under a directory another user owns are refused, naming the parent, its mode
   or owner, and the remedy. `$TMPDIR` also may not be the project store
   directory nor anything beneath it — that directory holds this project's
   `config.toml`, `config.lock` and `pins.json`. Both rules are decided on
   resolved routes rather than spellings: a symlink into the store is refused
   as the store, a name below a store that does not exist yet is refused the
   same way so it never waits for the store to be created, and a symlinked
   parent is judged as the directory it leads to. Anything else refuses before
   anything is created. The directory's path is checked against the descriptor
   that holds it **before the editor is handed the path and again when it exits,
   before the edited copy is opened**: the leaf name under that descriptor,
   every component of the absolute route (a symlinked ancestor is refused, not
   followed), the directory the route names and its parent must all be this
   run's directory, the ancestors must still pass the same owner/mode rule that
   admitted `$TMPDIR` — a parent made writable by group or others during the
   edit is refused with that parent, its mode and the remedy — and **every**
   lookup that fails to answer counts as a refusal rather than as agreement. A
   directory renamed during the run, a name above it replaced, or a route that
   stopped being private therefore ends the run before reading the edited copy or
   publishing this attempt: the bytes are read through the descriptor this run
   holds, and only after the name still verifies as reaching it. The store is
   never the editor's input, and the store's config is never written until the
   copy has been checked for TOML, retired and misplaced keys and every
   `[[sources]]` entry's shape. That check needs no store, so an unparseable
   copy is refused without writing — `nothing was written`, or `nothing more was
   written; the config this run saved earlier stands` when an earlier attempt in
   this run did publish.
4. Only changed bytes replace the file, and an absent project config is created
   even when the operator changed nothing — that run is named `created`. An
   already-correct file is not rewritten and its inode is not replaced, so every
   later sentence about that run says `unchanged` — never `saved`, which claims a
   write it did not make, and never `nothing more was written` after a run that
   wrote nothing in the first place.
5. What was published — or the file already in place — is then read back with the
   exact revision this run holds, and its launch catalog built. A load failure is
   reported as `saved ...` (or `unchanged ...`), `but it does not load` with exit
   1: the file is live and launches refuse. A pinned source whose bytes are not
   approved is reviewed on this run's foreground terminal, and the commit records
   exactly what it showed; a declined or unanswerable question records nothing,
   and an approval whose receipt could not be printed still exits 1 on a healthy
   reload. Without a foreground terminal the config is still live and the command
   prints the `agent-vm config approve` command to run.

   A read that cannot establish that revision — a replacement, or a file that is
   no longer a regular file — is reported as a conflict, never as a verdict on the
   bytes, and never with a claim about what the current bytes need: the run did not
   read them. A live `config rm` marker is reported as that removal at each point
   the run looks for one — before the first editor, after the save and before the
   reload — which [Removal](#managing-the-project-config-agent-vm-config)
   describes. A review too large to render is never asked for: the run prints the
   digest of the exact bytes it read and the non-interactive `agent-vm config
   approve --expect <source name>=sha256:DIGEST` form, because `config approve`
   and `config diff` would refuse that review again rather than show it.
6. Any failure after the directory exists keeps the whole directory holding your
   bytes and prints its path — including a run whose editor could not be started,
   because the run cannot tell how far the editor got; only a fully successful run
   removes it. A static refusal, a saved-but-unloadable config and a declined
   approval offer `Edit the project config again? [y/N]` on a foreground terminal
   — without one, no question is asked and the refusal says so — which starts the
   next editor on the bytes you last wrote, never on the file, and only while the
   store still holds the `config.lock` and route this run started from or published
   under, and the file at the revision it wrote. A file, lock or directory that
   changed in the meantime is refused, naming which of the three moved, and your
   copy is kept. Removal deletes the buffer and the directory through the
   descriptors this run holds, never through the path handed to the editor, so a
   directory put in that place by another process is not deleted; when the name no
   longer denotes this run's directory the copy is kept, its path is printed, and
   the message says that name is not verified to reach it.

An interrupt (`SIGINT`, `SIGQUIT`) delivered to this process once it has installed
its handler — while the editor runs or in the moments before it starts — vetoes
the save even when the editor handles it and exits 0, and says `nothing was
saved` — or `nothing more was saved` when an earlier attempt in this run
published. A delivery that arrives before an editor starts says so
(`SIGINT arrived before the editor started`), and a delivery that arrives after
an attempt's editor has returned — while the run was validating, asking, or
waiting for your answer about editing again — is counted against the next attempt,
so asking for another edit after an interrupt does not start a second editor. A
child that dies of a signal is reported by that signal. A
copy left behind by `SIGTERM`/`SIGHUP` is not reported, because a process that
dies to them runs no cleanup: that is the contract, not a bug.

The editor must wait for its final write before it exits. An editor that
daemonizes — including a GUI editor started without a wait flag, such as
`code --wait` omitted — returns before the file is complete, and the bytes read
at that moment are what is published.

## Sources

The project config may name other config files with `[[sources]]` tables. Each
table has a required `name` and `path` and optional `trust` and `allow`
booleans, both defaulting to `false`:

```toml
# PROJECT CONFIG ONLY. Top-level keys must precede the first [[sources]] header.
image = "repo:image"                            # optional: authorize the repo's image

[[sources]]
name = "home"                                   # read as the user config
path = "~/.config/agent-vm/config.toml"
trust = true                                    # exempt from #736 pinning
allow = true                                    # adopt this file's top-level keys

[[sources]]
name = "repo"
path = "./config/agent-vm.toml"
```

- **`name`** (required, `[a-z][a-z0-9_-]{0,31}`, unique): the file's stable
  alias. `doctor` and every diagnostic print it as written,
  `image = "<name>:image"` selects one of its images, and `<name>:<tool>`
  launches one of its tools.
- **`path`** (required): `~/REST` is `$HOME/REST`, `/ABS` is used as is, and
  anything else is relative to the project root. Paths are resolved lexically:
  `.` segments are dropped, `..` is left for the filesystem to resolve, and
  nothing is canonicalized. `~` alone and `~user/...` are refused.
- **Unique**: two entries may not share a name or resolve to the same path, and
  no entry may name the project config itself (including through `..`, a symlink
  or a hard link — the identity of the opened file is what is compared).
- **Bounded**: at most 32 declared sources, and at most 4 MiB read from all of
  them together. Both refusals name the limit and the entry count, never a
  value from the file. A handful of sources is the normal case; the bound is
  what keeps one project config from turning `agent-vm doctor` into thousands
  of filesystem reads.
- **Flat**: only the project config may declare `sources`. A sourced file that
  declares it — `sources = []` included — is refused. So is a top-level key
  written after a table header (`[network]`, `[[tools]]`, `[[sources]]`): TOML
  scopes it into that table, where nothing reads it, so the refusal names the
  header and says the line belongs above the first one.
- **A string list is refused.** `sources = ["repo
  ./x.toml"]` and `sources = ["home:trust ~/.config/agent-vm/config.toml"]` do
  not load; each string entry reports the `[[sources]]` table form instead.
  Convert `"<alias>:trust <path>"` to a table with `trust = true` (and add
  `allow = true` if you rely on that file's top-level `image`, `mounts`,
  `[network]` or `default_tools`), and `"<alias> <path>"` to a table without
  attributes.
- **An omitted `sources` key** means the single implicit entry `{ name = "home",
  path = "~/.config/agent-vm/config.toml", trust = true, allow = true }`, i.e.
  exactly the behaviour before this key existed. `sources = []` sources nothing,
  so the user config is not read at all.
- **A missing `home` file** (`path` equal to `~/.config/agent-vm/config.toml`
  with `trust = true`) is fine (`absent`). Every other missing declared source is
  an error naming the file and its `sources[N]` entry.

### `trust`: which read path, and pinning

`trust = true` exempts a source from content pinning (#736) and reads it through
the strict path:

- **Any path outside the active checkout may be trusted.** The route is walked
  from `/` with a directory-descriptor stack: a symlinked or writable ancestor,
  a foreign-owned link, a component inside the checkout or an enclosing Git
  worktree, and a final link whose target resolves inside them are all refused
  **before any byte is read**. `~/.config/agent-vm/config.toml` keeps its dotfile
  symlink compatibility; no other trusted path does.
- **The read is verified unconditionally.** Owner, mode, link count and the
  immediate directory are measured whatever the file declares, so an image-only
  or tools-only file is measured too.
- `trust = false` (the default) reads the file once through its checkout or
  external route, hashes its bounded bytes and checks this project's approved
  pins **before** UTF-8 or TOML decoding. A final in-checkout symlink may be
  followed. A digest not already approved needs approval, regardless of `allow`;
  returning to an approved digest needs none. A relative spelling stays in the
  checkout scope, so name an intended outside file with an absolute or `~/`
  path. See [ADR-0077](../adr/0077-pinned-config-sources.md).

### `allow`: adopt or stay inert

`trust` and `allow` are independent; all four combinations are legal:

| `trust` | `allow` | read | top-level `image`, `mounts`, `[network]`, `default_tools` |
|---|---|---|---|
| `true` | `true` | route check + verified read | **adopted** |
| `true` | `false` | route check + verified read | **inert** (not adopted, not refused) |
| `false` | `true` | bounded read + content pin | **adopted after approval** |
| `false` | `false` | bounded read + content pin | **inert after approval** |

Adoption is ordered, and the project config always outranks what it sourced:

- **`image`**: the **first** `allow = true` source in `[[sources]]` order that
  declares one supplies the fallback, so appending a source at the bottom never
  hijacks an earlier one's boot image. `image = "<name>:image"` in the project
  config selects any declared source's image regardless of `trust` or `allow`.
- **`mounts`**: every `allow = true` source's list in `[[sources]]` order, then
  the project config's own list. Identical declarations at one guest path
  deduplicate; differing ones are a load error naming both files.
- **`[network]`**: `allow_egress` entries union in the same order; group booleans
  OR-union across the sources and an explicit project boolean overrides them.
  A `set:[ALIAS:]NAME` reference resolves through the project scope: the source
  `use_egress` authorizes, then the one source that declares the name, and
  `set:ALIAS:NAME` names its source outright.
- **`default_tools`**: each `allow = true` source's list contributes in
  `[[sources]]` order, after the project config's own list. A source entry names
  a tool that source declares; the effective grant is the union of every
  contributor's closure, folded once.

An inert top-level key is **silently ignored, never refused** after its source
is approved: it activates nothing, spends nothing, and `doctor` lists it. An
inert `image` is still validated and remains explicitly selectable with
`image = "<name>:image"`. A disallowed source's `[[tools]]` are **not** inert —
a declaration is a launch verb — so launch one as `<name>:<tool>`; to adopt its
`default_tools` (and the rest of its top-level authority), set `allow = true`.

### Reviewing a source whose digest needs approval

A `trust = false` source whose digest is not already approved stops the load
before parsing. Only a direct or tool launch with foreground stdin and stderr
may show the escaped unified diff and ask `Approve N pinned source changes for
this project? [y/N]`. `doctor`, help, built-ins, `agent-vm config …`,
non-interactive runs and redirected stdin or stderr never prompt and, as
non-launch invocations, never write source pin state. The prompt refuses rather
than truncating a large review; approving reloads once, so a still-unapproved
hash is a fresh refusal rather than a second question.

The refusal names `agent-vm config diff` and `agent-vm config approve`. Both
work without a terminal: `diff` prints the same review, and
`approve --expect SOURCE=sha256:HEX` records the digest it printed. An eligible
foreground launch remains the review-and-ask path. The review is exact config
text, not a redacted secret view: never place secrets in a sourced config. No
resolved credential is fetched, interpolated or printed by this process, and
pending or snapshot bytes do not enter diagnostics or logs.

`agent-vm doctor` lists what the project config sources and where the boot image
came from:

```text
==> tool configuration
user:    /home/me/.config/agent-vm/config.toml (found, 2 tools)
project: /home/me/.config/agent-vm/projects/3f9c…/config.toml (found, 0 tools)
sources:
  home /home/me/.config/agent-vm/config.toml (found, 2 tools) [trust=true, allow=true]
  repo /work/app/config/agent-vm.toml (found, 1 tool) [trust=false, allow=false, pin=approved sha256:<hex>; inert: image, mounts, [network]]
resolved: declared tools; launch-verb order
  1. pi -> "pi"; …; source=sourced:repo:/work/app/config/agent-vm.toml
default_tools: pi -> provisioned for `shell` and a direct command
note: the bare `shell` verb is the built-in fallback, because no project entry
claims that route; a `shell` you declared stays reachable as its
`<alias>:shell` spelling.
…
==> boot image
…
project: ghcr.io/team/app:7 [repo:image /work/app/config/agent-vm.toml]
source team: ghcr.io/team/other:1 [/work/app/team.toml]  (inert; allow = false — to select it, write image = "team:image" in the project config or set allow = true)
selected (without --image): ghcr.io/team/app:7 (from repo:image in /work/app/config/agent-vm.toml)
```

When the project config sources nothing at the user path, the user row reads
`(not sourced by the project config)`, and an empty list reads `sources: none`.

## Merge order and defaults

Every `[[tools]]` declaration is a launch verb; there is no list to author over
them. The verbs appear in **declaration** order — the user config's, then the
project config's, then each source's in `[[sources]]` order — and the bare
spelling is won by a project declaration, or by the one user or sourced
declaration of that name. Two files declaring one name with no project winner
leave the bare name in conflict: both stay launchable as `home:pi` / `repo:pi`,
and the bare launch is refused naming both. A reversed pair such as `b` and `a`
is legal, and `--help` and `doctor` show that order. The merge is a union of
whole definitions, **not** a field-by-field overlay: a repo cannot fill in an
omitted `persist`, `credentials`, or `tools` on another file's definition, and a
differing `network_requests` or `ignore_egress` list is a conflict rather than a
merge.

The top-level `image` is **not** merged: the project config's own `image` wins,
and otherwise the first `allow = true` source in `[[sources]]` order supplies the
fallback (ADR-0076). There is no compiled-in catalog to fall back to: no
readable tier declaring a tool leaves only the `shell` fallback and `run`/`--`,
and an image-only file is a supported way to have no tools.

A project declaration that differs from a same-named user or sourced definition
warns once, and the project definition is the bare verb, e.g.:

```text
warning: tool "claude" in /home/alice/.config/agent-vm/projects/<project-id>/config.toml overrides
         /home/alice/.config/agent-vm/config.toml; differing fields: command, args
```

`doctor` also prints the selected boot image (excluding `--image`, which it does
not accept), so you can see which source won:

```text
==> boot image
AGENT_VM_IMAGE_TAG: <unset>
user:    ghcr.io/gregwebs/agent-vm-standard:v0.1.3 [/home/alice/.config/agent-vm/config.toml]
project: none
default: retained default [/home/alice/.config/agent-vm/default-image.json]
selected (without --image): ghcr.io/gregwebs/agent-vm-standard:v0.1.3 (from user config /home/alice/.config/agent-vm/config.toml)

==> image network requests
for every launch deb.debian.org
for codex api.openai.com
requests never grant access; a launch reports those its grants do not cover, once per image reference, then as changes
```

The boot-image section also prints one `active images:` row, immediately after
`project default:` and before `selected (without --image):` when that row exists:
this project's recorded roles and unclaimed count on the host platform, with the
expanded pin-store path and no reference or digest. It is available even when the
configuration cannot be read. [Inspecting approved images](image-pins.md#inspecting-approved-images)
has the exact form, the `error:`/`unknown` states and the status rules.

The `==> image network requests` section is the same image selection's declared
[image and agent requests](egress.md#image-network-requests), read straight from the image
cache: every group in full, covered and empty ones included, with the
ignored-label and count lines. It never acquires anything, never contacts a
registry, writes no files and does not read the once-then-changes store, so it is
the way to see the complete current picture. Its fixed rows are `a local rootfs
or disk path declares no requests`, `not cached; doctor does not acquire images`,
`the selected image declares no requests`, and an `unknown:` row when the cached
metadata, the approval record or the cache location cannot be read. The same
64-request-label bound as a launch applies, and the excess line says the requests
above are incomplete.

## Tool references are local to their file

A `tools` reference resolves in the **file that declares the tool**, not in the
merged verb list. This is the guarantee that keeps a repository from activating
your credentials: naming a tool in a project config cannot pull in a tool your
user config owns.

Two consequences are worth knowing, because they are hard errors rather than
degraded behaviour:

- **A name only the other file declares is refused.** With `pi` in your user
  config, a project tool that says `tools = ["pi"]` fails. The error names the
  tier, the declaring file, the declaration index, the tool and the field
  (`tools[0]`). A shipped template is not a local declaration, so naming
  `claude` from a catalog that does not declare it is the same error.
- **Every definition's references are validated, including one no verb reaches.**
  A project `pi` that loses its name to your user `pi` is not a verb, but its own
  `tools` list must still resolve locally. Shadowing a broken definition is not a
  way to ignore it.

A definition that *is* declared locally still supplies its own provisioning to
everything in its file that reaches it: with a user `pi` and a project `pi`, a
project `helper` that names `pi` gets the project `pi`'s credentials and
persisted paths even while the user's `pi` holds the bare name. The same holds
transitively, and a reference cycle is a fixed point rather than an
error. Which of the two `pi`s runs bare is the project's declaration: a project
`pi` wins the bare name; otherwise the bare name is in conflict, so launch
`home:pi` or `repo:pi` (or authorize a source for a `default_tools` entry with `use_tools`).

The fix, per file that fails:

```toml
# Before — the project relied on the user config's `pi`.
[[tools]]
name = "helper"
command = "helper"
tools = ["pi"]

# After — declare the tool (and its own `tools` references) in this file.
[[tools]]
name = "pi"
command = "pi"
credentials = ["anthropic"]

[[tools]]
name = "helper"
command = "helper"
tools = ["pi"]
```

Copy the definition you need rather than trimming it: `tools = []` drops the
credentials and persisted paths the reference was there for. Nothing is merged
field-by-field, and a name both files declare is two whole definitions: one
`doctor` warning when the project declaration differs, and the project's own
tools resolve to the project copy either way.

The same rule applies to the synthesized `shell` fallback: it is a launch
affordance, not a declaration in your file, so `tools = ["shell"]` needs a local
`[[tools]] name = "shell"` or that edge removed. A *declared* `shell` with an
omitted `tools` inherits nothing (`[]`); automatic provisioning is
`default_tools`'s job.

## The `shell` fallback

When no retained definition claims the **bare** `shell` route — only a project
entry can claim it — the `shell` template
(from [`crates/agent-vm/src/default-tools.toml`](../../crates/agent-vm/src/default-tools.toml))
is appended, so a config that omits — or typos — `shell` never leaves you
without a way into the guest. It is **conditional**: a *project* config that
declares `shell` (even as `zsh`) claims the route and keeps its own definition; a
user or sourced `shell` is reached only as `home:shell`/`repo:shell`, so the
fallback still appears. The fallback does not fire on an unparseable config (see
*Errors and recovery*), and `doctor` labels the row with a note when it is in use.

**The affordance is `agent-vm shell`.** A bare `agent-vm` with no arguments prints
help and exits, and help, version and invalid argv never become a launch, so none
of them can boot a VM or ask for an approval.

Under a config that declares nothing, the fallback provisions **nothing of its
own**: no credential provider, no requested credential name, no `persist` path,
and no agent restored. It is resolved from a scope holding only that one shipped
`shell` definition, and it receives the effective `default_tools` grant, which is
empty unless a readable config writes that key. It is also not an
explicit-reference target (see
[Tool references are local to their file](#tool-references-are-local-to-their-file)).

The **templates** in
[`crates/agent-vm/src/default-tools.toml`](../../crates/agent-vm/src/default-tools.toml)
are `dsh`, `pi`, `codex`, `opencode`, `claude`, `copilot`, `agy`, `shell`, in that
order. They are defined once, embedded into the binary and never written to disk,
and `agent-vm tools print` renders them as your config
(see [Generating your tool config](#generating-your-tool-config)). `agy` is
**named-only**: the no-argument print leaves it out, because the recommended
v0.1.3 image does not carry it and `setup` probes every declared command; declare
it with
`agent-vm tools print agy >> ~/.config/agent-vm/config.toml`. Nothing in
them launches until a file declares it (ADR-0083): the templates are the source
of the paste, not a catalog the launcher carries. The one exception is the
`shell` block, which the runtime also cuts out as the synthesized fallback.
**`codex` and `opencode` have empty `args` on purpose** — their non-interactive
configuration is persisted as files, not a flag; do not add one.

`codex` sets `CODEX_HOME=/agent-vm-state/codex` and `agy` sets
`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` (with `--gemini_dir=/agent-vm-state/home/.gemini`
in `args`); no other shipped tool declares `env`. Codex is the one agent with no
`~/<dotfile>` symlink into the project state dir (its install prefix holds
`packages/`, so a `~/.codex` symlink would shadow the binary itself). The
starter's `default_tools` names `codex`, so a shell launch folds the pair onto
`CODEX_HOME` and the OpenAI credential is provisioned into that state dir;
dropping the pointer would leave a fully-provisioned, unreachable credential.
Any launch whose `tools` closure reaches `codex` inherits the pair, a `pi` launch
included (`pi` declares `tools = ["claude", "codex"]`), and no other shipped
definition reads it. See
[ADR-0016](../adr/0016-tool-declared-guest-env.md).

**`pi`.** Pi's user state (`~/.pi`, i.e. auth, settings, sessions, and global
packages under `~/.pi/agent`) is **project-scoped persistent state** at
`/agent-vm-state/pi`, in both guest modes — a `/login` inside a throwaway VM
survives a relaunch. The checkout's own `.pi/` resources are a separate path on
a separate mount. Agent-vm forces **no** project-trust policy: Pi's own trust
prompt appears when it would under vanilla Pi, and the answer you give is
remembered in the now-persistent `~/.pi/agent/trust.json`, so you decide once.
An explicit `--approve`/`--no-approve` (or `-a`/`-na`) is honoured because it is
simply Pi's own flag, forwarded untouched. A literal `--` after the verb reaches Pi
unchanged. `pi <subcommand>` (`pi list`,
`pi auth`, …) is forwarded **verbatim**, so the wrapper injects no `--extension`
there and subcommands stay subcommands. `pi` also ships with empty `args`,
like `codex`/`opencode` — any default flag would belong in the wrapper, not in a
config `args` list, because a prepended flag would displace a subcommand.

**The `claude-bridge` provider.** The image ships
[`pi-claude-bridge`](https://github.com/elidickinson/pi-claude-bridge), pinned,
under `/opt/agent-vm/pi-packages/`, and the wrapper loads it on every
non-subcommand `pi` invocation — so `/model` offers a `claude-bridge/…` entry
with no install step. It is **not** a Pi-managed package: `pi list` does not show
it, `pi update` and `pi uninstall` cannot see it, and its pin moves only when
this repo moves it
([ADR-0023](../adr/0023-image-owned-pi-extension-packages.md)). Its settings
live in `~/.pi/agent/claude-bridge.json` — `provider.plan`,
`askClaude.enabled`, and `provider.pathToClaudeCodeExecutable`. agent-vm seeds
exactly that last key so the bridge runs the image's own `claude` rather than the
Agent SDK's own platform package — guest-platform size in
[ADR-0023](../adr/0023-image-owned-pi-extension-packages.md). There is no
once-marker: the hook runs on **every** launch and re-adds the key whenever it is
absent, so **changing** the value is honoured but **removing** it is not (the
bridge needs it). Set `AGENT_VM_PI_NO_BRIDGE=1` (any non-empty value) to take the
bridge out of the picture entirely — the recovery hatch if it ever throws, or if
you installed your own copy.

The login it forwards is your **host** one, which on macOS may live in the
keychain item Claude Code maintains rather than in
`~/.claude/.credentials.json`; agent-vm reads both and uses the one that expires
later, and `agent-vm doctor` says which it used
([ADR-0056](../adr/0056-macos-keychain-as-a-host-credential-location.md)).

**Copying the item into the file is optional, and yours to run.** agent-vm never
writes, syncs or repairs the vendor's file or item. You may still want the file
itself current for a tool that reads only the file. The item's value is a secret,
so copy it through a private temporary file and only replace the destination once
the read succeeded — a plain `> ~/.claude/.credentials.json` truncates your
existing login *before* `security` runs, and a denied, missing or timed-out read
then destroys it:

```sh
# Run with ~/.claude present. Nothing here prints the token. The whole body is
# in a subshell on purpose: the `exit 1` then ends the copy, not the shell you
# pasted it into.
# `svc` must be the item's real name: the default is below, and a Claude Code
# with a custom CLAUDE_CONFIG_DIR (or a staging/custom environment) writes a
# differently-named item — see the note after this block.
(
    svc="Claude Code-credentials"
    dest="$HOME/.claude/.credentials.json"
    tmp="$(mktemp "$(dirname "$dest")/.credentials.XXXXXX")" || exit 1
    # Three conditions, and the last one is not paranoia: `security -w` prints
    # the item as hex when its data is not printable ASCII, so a non-empty
    # check alone would install a hex dump over a working login.
    if security find-generic-password -s "$svc" -w >"$tmp" && [ -s "$tmp" ] &&
        [ "$(head -c1 "$tmp")" = "{" ]; then
        chmod 600 "$tmp"
        mv -f "$tmp" "$dest" # same directory, so the replacement is atomic
        printf 'installed %s from the keychain item\n' "$dest"
    else
        rm -f "$tmp"
        printf 'no JSON item read for %s; %s left untouched\n' "$svc" "$dest" >&2
        exit 1
    fi
)
```

A failure leaves the destination's bytes and mode exactly as they were, and a
success installs a `0600` file in one rename; no temporary copy is left behind
either way. The read counts only if it produced a JSON document (the leading `{`
check), so a hex dump from `-w` is refused rather than installed. The trailing
newline `security -w` adds is harmless — it is JSON whitespace after the
document.

**Custom config directories.** A Claude Code with a custom `CLAUDE_CONFIG_DIR`
(or a staging/custom environment) appends a hash and an environment suffix to the
service name, so it writes something like `Claude Code-credentials-1a2b3c4d`
rather than the default item. agent-vm reads only the default item — the same
limitation its hard-coded `~/.claude/.credentials.json` path already has — so the
query above does **not** find that login. If you are in that situation, put that
item's exact name in `svc` (Keychain Access lists the names without revealing the
values), and treat the copy as a fallback for file-only tools: it is not the item
Claude Code updates, so it re-stales on its own schedule.

**The `agent-vm-codex` provider — pending image delivery.** PR B changes the
launcher, not the image: the pinned v0.1.3 standard image lacks this provider,
its wrapper activation and the registry-gated host-import warning clause.
[ADR-0044](../adr/0044-pi-reaches-host-codex-through-an-image-owned-provider.md)
defines PR A's contract for images carrying it: a small agent-vm-owned
extension, `/opt/agent-vm/pi-extensions/agent-vm-codex.js`, loaded by the same
wrapper. On such an image, when the project's guest
`/agent-vm-state/codex/auth.json` holds agent-vm's exact placeholder **and** your host has a `codex login`, it registers
an `agent-vm-codex` provider, so `/model` offers `agent-vm-codex/<id>` — Pi's own
`openai-codex` model ids — with no in-guest sign-in. Requests carry the guest
placeholder, and the proxy substitutes your host subscription token on
`chatgpt.com`; a refresh stays host-side on `auth.openai.com`. See
[ADR-0044](../adr/0044-pi-reaches-host-codex-through-an-image-owned-provider.md).
Three things to know:

- **It is a distinct provider, not Pi's own `openai-codex`.** An in-guest
  `/login openai-codex` therefore writes a different entry and is never
  shadowed — but see *Credential-free agents* in the credentials guide for why
  that login cannot complete once the host has a Codex login.
- **SSE only.** The extension forces Pi's SSE transport for this provider, so
  the WebSocket session reuse Pi otherwise negotiates under `transport: auto` is
  not used here.
- **A failed refresh says so.** If the host cannot refresh its login, the turn
  fails with a message asking you to run `codex login` on the **host**, then
  start a new turn. It carries no status, code or reply body, and Pi's session
  retry does not restart it.

Your **image** has to carry this extension. The shipped v0.1.3 standard image
predates it, and the image version that ships it is **pending publication** —
check the image's release notes, or `ls /opt/agent-vm/pi-extensions/` in the
guest. On an image without it the placeholder is still written and nothing
reads it, so `agent-vm-codex/*` is simply absent from `/model`. On an image
carrying A, its warning change uses the same registration gate: the host-import
sentence appears only when this provider registered. The current pin has no
such sentence or gate.

**Env.** The wrapper forces `PI_SKIP_VERSION_CHECK=1`, because agent-vm owns the
binary (a root-owned image layer) and Pi's "newer version" fetch can only ever be
noise. It forces **no** telemetry policy: `PI_TELEMETRY` is left exactly as the
**guest** environment sets it, and Pi's own default applies when it is unset.
agent-vm does not forward the host's value, so the supported override is
guest-side — a tool's config `env`, or an `export` inside `agent-vm shell`.

**Credential warnings.** Because a guest can leave a Pi credential in the
project's persistent state that any later tool in that project can read, every
launch (`agy`, `claude`, `codex`, `opencode`, `copilot`, `pi`, `shell`, and any
custom tool) prints a field-only advisory on stderr **before** the guest runs when it
finds a non-placeholder or unrecognized entry — for example
`auth.json: provider=anthropic type=api_key fields=key`. Placeholder-only state
is quiet. `agent-vm doctor` shows the same facts without starting Pi. This
advisory is **separate** from the in-guest Pi extension's own warning about a
future sign-in; the two are complementary and the launcher warning is emitted
regardless of whether Pi itself starts. It never prints a value, command or
environment reference, and it never blocks the launch.

The shipped `shell` declares **no** `credentials` and no `tools`, so under the
starter it *provisions* every provider the six `default_tools` names declare
without *requiring* any of them: the starter names every shipped template but
`shell` and the named-only `agy`, and the bare shell route is the one that
receives the grant. `agent-vm shell` still works for a user with no Anthropic or
Copilot login, and an in-guest
`copilot` works too. The grant belongs to the route, not to the name: a `shell`
you declare in your user file or a source is `home:shell`/`<alias>:shell` and
provisions only its own `tools` closure, while a **project** `shell` claims the
bare route and receives the same grant, and `tools = ["*"]` is refused. A config
that writes no `default_tools` gives a shell launch nothing to provision.

If you declare your own `codex` or `shell` tool in
`~/.config/agent-vm/config.toml` or this project's config, your definition wins
wholesale and has no shipped `env` to inherit — the template is not a parent
definition. Add
`env = { CODEX_HOME = "/agent-vm-state/codex" }` to it, or name a tool whose
closure declares it, or codex will start in the guest as signed out.

## Generating your tool config

`agent-vm tools print` writes this release's starter definitions to stdout as
user-config TOML — every shipped tool but the named-only `agy`;
`agent-vm tools print NAME...` writes only those tools (any shipped name), in
the order given. The output comes from the binary, never from a config file, so
it works with a broken or absent config, always matches the installed release,
and is the only way to make a shipped agent launchable: agent-vm launches only
declared tools (ADR-0083). The embedded `shell` fallback is the one **tool**
affordance that needs no declaration and no print.

The output is a **complete `tools` section**, not an increment: it goes where
your `tools` declarations go. Every declaration is a launch verb, so the pasted
output needs no second key.

The no-argument form is the **complete starter**: it carries the top-level
`default_tools` header that says what `agent-vm shell` provisions automatically
and what an authored direct route receives. For a file that does not exist yet,
this is the whole file (`>` truncates, so it is the new-file form):

```bash
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml
```

The header it writes (the printed file carries its own comment):

```toml
default_tools = ["dsh", "pi", "codex", "opencode", "claude", "copilot"]
```

A named subset (`agent-vm tools print pi`) emits **blocks only**, because it must
land in a file that already has its own top-level header — a second
`default_tools` assignment would make the document invalid TOML. That is the
form for a file you already have: append it with `>>`, naming only what the file
lacks (`claude` in the command below, if a block of the file's own already
declares it), and its other settings (`image`, `[network]`, another tool) stay as
they are.

```bash
agent-vm tools print pi claude codex >> ~/.config/agent-vm/config.toml
```

If you also want `agent-vm shell` to provision those tools, add the header
yourself: a top-level `default_tools = [...]` line belongs **above** the file's
first `[table]` or `[[tools]]` header, because TOML reads a top-level key after
a table header as one of that table's. A file that already has the line gets an
edit, not a second assignment: a repeated top-level key is invalid TOML. The
no-argument output's own header line is already in that position, which is why
`>` is the simpler form for a file with nothing in it.

Use one, not both: `>` writes the whole file, `>>` appends to one already there.
The exception is a named-only template such as `agy`: after `>` writes the
starter, append it with `>>`. If your config already has an `agy` block (from a
pre-#852 install), edit that block in place to add its current `args`,
`credentials` and `env`; appending a second block is a load error.
What an existing `tools` declaration needs first depends on its TOML form. An
empty top-level **assignment** (`tools = []`) makes `tools` a value, which
`[[tools]]` blocks cannot extend: TOML rejects the whole document, so delete
that line and put the printed blocks where it was. A *populated* assignment
(`tools = [{ name = "fetcher", … }]`) is different — it holds definitions of
your own — so do not delete it: convert each element into a `[[tools]]` block
first (the same keys, one block per element, in the same order), then append the
printed blocks for the names you do not already declare. `agent-vm tools print`
output is a complete `tools` section, so a second copy of it is a duplicate-name
error.
Existing `[[tools]]` **blocks** are an array of tables, so blocks for names the
file does not already declare can follow them; a name declared twice is a config
error, not a TOML one. Every block you add is a verb immediately; there is no
list to update.

- agent-vm launches only declared tools, so the no-argument form is the
  starting point for a file with no tools of its own. A file that already
  declares some gets only the names it lacks: one file cannot declare a name
  twice.
- A `tools` list resolves only within its own file (see [Tool references are
  local to their file](#tool-references-are-local-to-their-file)): `pi` names
  `claude` and `codex`, so a file holding `pi` alone loads but fails catalog
  resolution until both are declared too.
- The definitions print without `default-tools.toml`'s comments, in a fixed
  key order with empty defaults omitted; a header names the build that printed
  them.
- An unknown or repeated name fails with nothing on stdout. Unknown-name
  errors list the built-in names; repeated-name errors identify the repeated
  name.
- The commands write the **user** config. A project config whose `sources` list
  omits the implicit `home` entry — `sources = []` sources nothing — never
  reads that file, so a config generated there declares nothing for that
  project (see [Sources](#sources)).
