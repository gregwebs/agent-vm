# Host mounts and config sharing

Every-launch mounts, named sets, tool mounts, and the host paths agent-vm protects.

## Git metadata for linked worktrees

A linked worktree (`git worktree add`) keeps its own `.git` **pointer file** and the
per-worktree metadata in the main checkout's `.git`. Only the worktree's source is under the
project bind, so without help the guest's `git log` fails with "not a git repository". When
the launch directory's root is a linked worktree, agent-vm mounts that worktree's Git
metadata directories **at the paths Git computed**, so ordinary Git commands work in the
guest.

| `--git-mount` | what the guest gets |
| --- | --- |
| `ro` (default) | the metadata directories bound read-only; `git log`, `git diff` and `git status` work, and a write through that bind is refused |
| `rw` | the same binds, writable: the guest can stage, commit and change refs, objects, config and **hooks** that later run on the host |
| `off` | no discovery at all — not even a read of `.git` |

What is mounted:

- the **common directory** (`.git` in the main checkout: objects, refs, config, hooks and
  every worktree's registration) when the per-worktree directory lives inside it — one bind
  covers both — and the per-worktree directory separately when it does not;
- never the main checkout's source, never another checkout, never `objects/info/alternates`
  targets, and never a submodule's or `--separate-git-dir`'s metadata (those are not linked
  worktrees). "Never another checkout" is measured on canonical host paths, not on the guest
  spelling: a bare repository is all metadata and is bound whole, so a worktree *registered
  inside* one is refused rather than bound, and so is a symlinked alias of it. The residual
  is a checkout Git never registered there.

The launch prints one line, `==> Git metadata: linked worktree, read-only`, or, for `rw`, a
line that says the guest can change refs, objects, hooks and config shared by every worktree.
When the guest already reaches the metadata — it is inside the project bind, or a declaration
of yours carries it — nothing is added, and the line names that route instead of claiming an
access of its own: the metadata is exactly as writable as the route carrying it makes it.

`ro` is the default because it is what makes history readable without a prompt, an approval
store or a persisted setting: there is deliberately **no environment variable and no config
key** for the mode — write access to a repository is a per-launch decision.

The requests go through the same claim and protection pipeline as `--mount`, so:

- an equivalent `--mount <metadata>:ro` (or a `mounts` entry) **merges** into one bind and
  keeps its own origin in the diagnostics; a different one is refused naming both;
- a declaration that **encloses** the metadata guest path is never shadowed. The automatic
  requests are appended after yours, and the runtime mounts a parent before its child, so an
  automatic child bind would otherwise decide the access for part of your route. If the
  declaration is a plain live bind of the same host directory (`--mount ~/repos` for
  `~/repos/main/.git`) no automatic mount is added at all, in `ro` **and** `rw`, and the line
  says the metadata is reachable through it. Anything else — a different host directory, a
  `:fork` or a `:follow-links` route — is refused before boot naming both declarations and
  `--git-mount=off`;
- the host Pi credential files, the writable `~/.config/agent-vm` directory, agent-vm's own
  mounts and every declared `persist` link are guarded exactly as for `--mount`. "Agent-vm's own
  mounts" is measured on their canonical host paths as well as their guest spellings: a
  metadata directory that would enclose your state directory, or the guest home inside it, is
  refused even when a symlinked pointer hides that from the guest path;
- the metadata is not added to the GitHub repository allow-list, so `--no-git` keeps its
  meaning;
- `--no-git` and `--no-config-mounts` do not change the automatic Git mounts.

A broken or unmountable layout is refused **before boot**, never silently skipped:

```text
Error: linked worktree metadata for "/home/me/wt" is unusable: "/home/me/main/.git/worktrees/wt/commondir" is missing. Run `git worktree repair` in the main checkout or in "/home/me/wt", or pass --git-mount=off to launch without automatic Git metadata mounts.
```

`git worktree repair` is the fix for a broken relationship. `--git-mount=off` is the escape
hatch, and it is the only thing that skips discovery: a malformed `--mount`, a broken config
or any other check still refuses the launch.

Not covered:

- launches from a **subdirectory** of a worktree (the launch directory must be the worktree
  root), and ancestors or extra-mounted roots;
- a project remapped to `/workspace` (a path under the guest's tmpfs mounts or with control
  characters) — the guest could not resolve Git's relative pointers, so the layout is
  refused;
- submodules, `--separate-git-dir` directories and `objects/info/alternates` targets.

Limits worth stating plainly:

- `ro` protects **that bind**, not the repository. The writable project bind and any other
  writable route to the same directory still write — an *enclosing* route does not even get an
  automatic child bind, so nothing is made read-only — the guest can read shared history, refs
  and other worktrees' records, and an attacker who can write a complete Git-valid
  registration into a directory can still have it mounted. See
  [ADR-0062](../adr/0062-automatic-git-metadata-mounts.md).
- `rw` exposes shared `config` and `hooks`: a hook the guest writes runs on the host the next
  time Git runs there.

A **writable** `mounts = ["…/main/.git"]` entry (or `--mount …/main/.git`) is
refused on a default launch: the automatic read-only bind and that declaration
disagree at one guest path. The refusal is deliberate (an equivalent declaration
merges, a different one is refused), and there is a remedy for every intention:

- history only — make the entry `:ro`, or drop it and let the automatic bind do the work;
- write access — add `--git-mount=rw`, which is the *same* declaration as a writable entry, so
  the plan keeps one bind and the entry keeps its own origin in the diagnostics;
- neither — `--git-mount=off`.

## Extra and forked mounts

`--mount` accepts either a [mount set](#named-mount-sets) reference
(`--mount set:agent`, or `--mount set:ALIAS:NAME` for another file's set) or
`HOST[:GUEST][:MODE]...`. A reference is an exact lookup — never a relative path,
a directory or a tool — and takes no modes; a bare word is refused with that
migration. Every working absolute path keeps
this grammar, `HOST` must be absolute (the shell expands `~`, so a quoted `~/ref`
is refused), `GUEST` must be absolute too (`GUEST` defaults to `HOST`, a mirror at
the same absolute path — and the shell does not expand `~` after `:`, so
`--mount /a:~/b` is refused with a hint to write the guest path absolute), and
valid mode tokens are `ro`, `rw`, `fork`, `follow-links`, and `exclude=REL`.
Contradictory tokens (`ro`+`rw`, `rw`+`follow-links`, `fork`+`ro`, `fork`+`rw`)
are parse errors. Config entries differ: they accept `~/` in both path fields and
a project-relative **host** (`./x`, `../x`, `a/b`) —
see [Config mounts (user config)](#config-mounts-user-config).

| declaration | source and behavior |
|---|---|
| `HOST[:GUEST]`, `:rw` | directory, live writable bind |
| `:ro` | directory or regular file, read-only bind |
| `:follow-links`, `:ro:follow-links` | read-only discovery of resolved directory targets (see below) |
| `:fork` | directory root copied once into project state; nested link text preserved |
| `:fork:follow-links` | directory root copied once; symlink targets materialized into the copy |
| `:exclude=REL` | only with `:fork`; repeatable, normalized seed omissions |
| a live bind (`ro`/`rw`/`follow-links`) that would expose a host Pi credential file | **refused**; nothing is masked. `:fork` only where forking the root would help — see [Host Pi credential files are never mounted](#host-pi-credential-files-are-never-mounted) |

A live bind is a directory, or a regular file with `:ro`. A bare file mount
defaults to writable and is rejected, as is `:rw` on a file; the error names
the source and suggests `:ro` or forking the containing directory. `:fork`
copies a **directory** only: a file fork root is rejected, and a file cannot
be `:fork`ed. There is no writable single-file mount.

`:fork` creates a writable project-scoped copy on first launch. Later launches
bind that stored copy, never synchronize with `HOST`, and print the exact reset
directory. `:fork:follow-links` materializes link targets into that copy;
without it nested link text is preserved. `fork` conflicts with `ro` and `rw`.

Startup prints **one mount section**: a `==> Mounts:` header naming how many
host paths this launch exposes beyond the binds every launch has, where they came
from, then the mounts themselves, then preparation's notices. Up to three mounts
are named individually — a bind mounted at the path it was declared with needs no
arrow (`==> Mounting /home/you/.cargo/registry`), and a remap shows both sides
(`==> Mounting /srv/data -> /data (read-only)`). Past three nothing is listed:
the header keeps the sources and one pointer replaces the list, because
`:follow-links` announces each discovered target and the host tree bounds that
count:

```text
==> Mounts: 4 (config "/Users/you/.config/agent-vm/config.toml", set rust)
==>   view all 4 mounts: agent-vm msb inspect agent-vm-abc-42
```

A **fork** always gets its own line either way, because its stored copy is not
derivable from the declaration: `==> Initialized fork <source> -> <state>/forks/<id>/data`
on the first launch and
`==> Reusing fork <guest>: delete <state>/forks/<id> to reset` on later ones.
Delete the directory the line names, not the `data` bind inside it: the
directory also holds the manifest that marks the copy READY. That one line is the
fork's whole report — there is no second, bind-shaped line for it. Declarations
are named before the targets a `:follow-links` walk discovered, so a long
discovery tail is what the pointer replaces.

A seed copies regular files and directories. A **socket, FIFO or device node**
in the source is omitted, not copied and not a failure, with a notice like
`==> Omitted socket dashboard/gateway-9999.sock from the fork of <source>`: a
copied socket is a dead path the guest's own process cannot bind, and a copied
device node needs privileges the copier does not have. This is why a running
Pi's `~/.pi` — which keeps live sockets under `dashboard/` and `remote/locks/`
— seeds. The decision is the node's type, never its contents: a node standing in
the source is never opened, so its own permissions cannot block the seed. What the
copy does have to open and cannot — an unreadable regular file or directory — is
still a refusal. The fork **root** is still directory-only, and `:exclude=REL`
stays silent because an excluded node is never inspected at all.

At most eight such omission lines are printed per launch: the count spans every
fork the launch initializes, so two forked trees share one budget and one
summary. A source with more (a live Pi's `~/.pi` after a long session) ends the
list with `==>   … and N more special nodes not shown (a socket, FIFO or device
node is never copied into a fork, so it cannot be reached in the guest)`.
Omitted Pi credential files are never summarized: there are a handful and each
is printed.

Repeat `:exclude=REL`, for example
`--mount /host:/guest:fork:exclude=credentials.json:exclude=cache`. `REL` is a
nonempty normal relative path: it cannot contain `:`, control characters, `.`,
`..`, empty components, or an absolute path. Exclusions are **fork-only** — on
any live bind they are a parse error (`:exclude is only supported on :fork
mounts`). Fork initialization omits excluded entries, so a guest can later
create its own content there; an explicit child mount at an omitted path is
allowed, including a read-only file bind. Normal mount policies still apply:
file children must be read-only. Exclusions are not a persistent guest access
restriction.

Forks consume the full initial-copy disk cost. Their source is not an atomic
snapshot if it changes while copying. To reset/reseed, stop every launch using
the fork, remove the printed fork directory, and launch the identical
declaration again. Changing the source spelling, normalized guest path, follow
policy, or exclusions creates a distinct fork. A v2 fork whose manifest `kind`
is `file` (from an older build) fails closed: the error names the exact
directory to remove, and nothing is reseeded, migrated, or deleted
automatically.

Fork identity is versioned, and the current version is **v3** (the [host Pi
credential rule](#host-pi-credential-files-are-never-mounted) did not exist in
v2). A fork from an earlier build is therefore re-copied once from its source;
the old directory is not deleted, and the launcher prints its exact
path — `A fork from an earlier agent-vm build is no longer used: … It may
contain a copy of a host credential file — remove it` — so nothing is left
buried in state. **That notice repeats on every launch until the printed
directory is removed**; there is no acknowledgement, because acknowledging it
would leave a directory that may hold a plaintext credential. A v2 fork whose
original source is gone cannot be reseeded: the launch errors on the missing
source, and the printed orphan is what you remove.

## Config mounts (user config)

`~/.config/agent-vm/config.toml` can name mounts for **every** launch in every
project:

```toml
# at the top of the file, before any [table] header
mounts = ["~/reference:ro", "~/scratch:/work/scratch:rw"]
```

An entry is either a [mount set](#named-mount-sets) reference —
`set:NAME`, or `set:ALIAS:NAME` where the project config and the command line may
name a holder (a sourced file may not) — or the
[`--mount`](#extra-and-forked-mounts) grammar — `HOST[:GUEST][:MODE]...` with the
same modes (`ro`, `rw`, `fork`, `follow-links`, fork-only `exclude=REL`), the same
guest-path rules (absolute, not `/`, no `..`, `:`, `;`, `,` or control
characters), and the same checks (host Pi credential files,
the [protected config directory](#agent-vms-config-directory-is-never-writable-from-the-guest),
core-mount collisions, the file-mount restriction, and collisions with a declared
`persist` path). Only path spelling differs:

- `~/` at the start of `HOST` **or** `GUEST` is replaced by your `$HOME` **text**,
  exactly as an unquoted `--mount ~/ref` is expanded by the shell — so
  `~/Library/Caches/kache:~/.cache/kache:rw` binds `$HOME/Library/Caches/kache`
  from the host at `$HOME/.cache/kache` in the guest. A guest `~/` means your
  *host* home under `--root` too, never `/root`. A host starting with `.` or
  containing `/` (`./x`, `../x`, `a/b`) is **project-relative** and expands
  against the captured project directory, `..` kept lexical; a bare word (`rel`)
  is refused with the migration sentence, and `$HOME/x`, `${HOME}/x`, `~` and
  `~user/x` are refused because there is no environment expansion. A **guest**
  field accepts only an absolute path or `~/`: a `.`-led relative guest is
  refused as "must be absolute", and a bare word there reads as an unknown mode
  keyword instead (the same rule that tells `HOST:GUEST` from `HOST:MODE`). A `$HOME` ending in `/`
  therefore produces `//`, which is also what the shell gives you; the guest is
  normalized after expansion, so `/h//x` and `/h/x` are one claim.
- The spelling is preserved, never canonicalized, because fork identity depends
  on it: `~/ref` and an equivalent absolute path name the same source only if
  they are the same bytes. A guest `~/` expands before the claim, so
  `~/a:~/x` and `~/a:/home/you/x` are one declaration and one fork.
- A refusal that depends on what `$HOME` expanded to quotes the entry and shows
  the expansion — `mounts[0] "~/a:~/x" (expands to "/h,o/a:/h,o/x"): …`. A
  claim-time guest-path refusal stays site-only when the entry expanded nothing;
  other refusals keep their existing wording. Without a usable UTF-8 `$HOME`,
  either field spelled `~/` is refused with one sentence.
- **These mounts reach every project you launch in, including repositories you
  have not read.** Prefer `:ro` and `:fork`; a `:rw` config mount is a standing
  invitation to every future checkout. Their git remotes join the GitHub
  allow-list exactly as a `--mount`'s do, for the launch that mounts them.
- `:fork` config mounts are per project, like every fork: the copy lives in that
  project's state, and a second project seeds its own.

**Identical declarations merge; different ones are refused.** A config entry and
a `--mount`, or two config entries, that claim the same guest path are merged
when they are the same declaration (same host spelling, mode, follow policy and
fork exclusions) and rejected otherwise — naming both, for example
`guest path /work/scratch is claimed by different declarations (mounts[1] in
"/Users/you/.config/agent-vm/config.toml" and --mount); identical declarations
are merged and different ones are refused`. There is no last-wins and no CLI
override, so a repository cannot silently replace what you declared. Guest
spellings are normalized first (`/g//./x` is `/g/x`), host spellings are not, so
`~/ref` and `~/ref/` at one guest path are a refusal — the same refusal two
`--mount` arguments produce today. Parent and child guest directories remain
distinct mounts.

Selected config mounts apply to catalog tools (including the shipped ones), your
own project-defined tools, `shell`, and the [direct](../../USAGE.md#direct-commands) `run` /
`--` routes. `setup`'s verification guest ignores them, and `image pull` boots
no guest. The built-in config may not declare `mounts` at all: an empty
`mounts = []` is refused there too, because mere presence, not non-empty
contents, is what asks for authority. The user config, the project config and an
`allow = true` source may each declare one; the project's and the sources' are
adopted through their own verified read (ADR-0076).

**The file must be trusted.** A user config that contains `mounts` — even
`mounts = []` — must pass the same verified-file policy as `[network]`: a regular
file, reached directly, with one hard link, owned by you and not
group/other-writable, in an immediate directory owned by you and not
group/other-writable. The rule is about *presence*, because the file an attacker
would plant is cheapest to plant empty. A tools/image-only symlinked config keeps
working; a symlinked, hard-linked, foreign-owned, `go-w` or dangling one that
carries `mounts` is refused with the reason and the field. See [Persisted
grants](../../USAGE.md#persisted-grants-user-config) for the exact policy and its accepted
gaps.

**A missing source is not a config error.** Load needs no mount source: a config
naming a path you have not created — or one you cannot reach — loads, `doctor`,
`--help` and `--no-config-mounts` launches all work. A *selected* declaration
with a missing source fails that launch in preflight (`canonicalizing mounts[0]
in "…" host …`, under `preparing mounts (including mounts from "…";
--no-config-mounts skips them)`) rather than being skipped silently. A preflight
refusal *about a declaration* names it as `mounts[N] in "<file>"` and escapes
the spelling it echoes, so the sentence points at the entry to edit and not only
at the file, and a newline in an entry cannot add a line to it. Two exceptions,
both because the thing refused is not a declaration: a `:follow-links`-discovered
bind is refused as `--mount "<discovered path>"` and names the entry that made it
discoverable only in its `(discovered by …)` phrase, and the fork notices
(`==> Initialized fork …`, `==> Omitted …`) escape the spelling without
repeating `mounts[N]`. A `:fork` whose copy is already READY is reused without
reading the original source, exactly as a `--mount` fork is.

**`--no-config-mounts`** skips the automatic selection for one launch:

```sh
agent-vm --no-config-mounts shell       # this launch: no config mounts
agent-vm --no-config-mounts --mount ~/x:ro shell   # --mount still applies
```

It is a launch option, so it goes before the verb ([launch options go before the
tool verb](../../USAGE.md#launch-options)): write `agent-vm --no-config-mounts shell`, not `agent-vm shell --no-config-mounts`,
because after the tool verb it is a tool argument forwarded verbatim and the
config mounts still apply. It disables the automatic selection and its
preparation only. Explicit `--mount` (including `--mount set:NAME`, which still
applies a [named set](#named-mount-sets)), credentials, persisted
paths, agent-vm's own project/state mounts, egress authority, and every config
check (schema, mount sets, references and cycles, file trust) still apply: a
broken or untrusted mount config still fails the launch, because that is a
`config::load` error and the flag cannot run before it. It is also a usage error
on a built-in verb (`agent-vm --no-config-mounts doctor`), like every other launch
option.

**Where `mounts` lands in the file matters.** TOML assigns a key to the most
recent `[table]` header, so write it **before the first one**:

| written as | result |
|---|---|
| `mounts = ["~/ref:ro"]` before any header | top-level; verified and selected |
| `[network]` then `mounts = [...]` | a network setting: refused with `[network]: mounts is not a network setting; a top-level mounts list must be written before the first table header` |
| `[[tools]]` … then `mounts = [...]` | that full tool's **own** mount list (a supported construct, not a scoping mistake); a project tool's list resolves through the project scope, and a built-in tool declaring one is refused |
| `[mounts]` (table form) | top-level and present, so verified, then `mounts: must be an array of strings` |
| `[tools.env]` with `mounts = "~/private:ro"` | a legitimate **environment variable** named `mounts`; no mount is selected and no authority is asked for |
| `[[tools]]` with `mounts = 7` | a wrong type, still authority-bearing first, then `tools[0].mounts: must be an array of strings` |
| `[mount_sets]` then `mounts = [...]`, `dockerfile = "…"`, `image = "…"`, `tools = [...]`, `network = {}`, `mount_sets = {}` or `egress_sets = {}` | refused: those seven are the config's own top-level field names, so they can never be set names. The sentence names the key and the fix: `mount_sets[0]: image is not a mount set; a top-level image must be written before the first table header (keys after [mount_sets] belong to it)` |
| `[mount_sets.foo]` (nested table) | refused: a set's value must be an array of declarations or set names |
| `mount_sets = []` or any non-table | `mount_sets: must be a table of named arrays of mount declarations` |

The `==> Mounts:` header names every file that supplied one of this launch's
declarations, and the `[mount_sets]` names that actually did. When two files
contribute a set of the same name, each is rendered `ALIAS:NAME`; one file's
bytes are unchanged:

```text
==> Mounts: 3 (config "/Users/you/.config/agent-vm/config.toml", set pi-agent)
==> Mounts: 5 (config "/Users/you/.config/agent-vm/config.toml", sets rust, agent; --mount)
==> Mounts: skipped 2 from "/Users/you/.config/agent-vm/config.toml" (--no-config-mounts)
```

The count is binds, not declarations: two entries at one guest path are one
mount. A set is named when one of its own entries reached the guest, so a nested
set names itself rather than only the set that referenced it, and a declaration
written straight into the defaults list or a tool list has no set to name.
`--no-config-mounts` withholds a non-empty automatic selection and reports it as
`skipped N` — its own sentence when nothing else is mounted, or inside the
header when `--mount` still mounts something. Expect no section at all when
there is nothing to report: no declared mount, nothing withheld.

> ADR-0046 records why the file-trust rule, the merge rule and the preflight
> order are what they are. Named mount sets are the next section;
> tool-specific mount lists are in
> [Tool-specific config mounts](#tool-specific-config-mounts).

## Named mount sets

A **mount set** is a named list of mount declarations in any config file a
launch reads: the user config, the project config, or a file the project
sources. Declaring one mounts nothing — only the defaults list, a tool's own
`mounts` list, a nested set entry, or an explicit `--mount` selects it — and a
set may name other sets. A **sourced** file's `set:NAME` resolves inside that
file only, and a qualified spelling is refused there; the project config and
the command line may name the holder with `set:ALIAS:NAME`:

```toml
# at the top of the file, before any [table] header
mounts = ["set:agent"]       # optional automatic selection

[mount_sets]
agent = [
  "~/.agents/skills:ro",
  "~/.agents",
  "~/.config/github-app:ro",
]
pi-agent = ["set:agent", "~/.pi:fork"]
empty = []
```

```sh
agent-vm --mount set:agent shell
agent-vm --no-config-mounts --mount set:pi-agent shell
```

The first selects that set for one launch. The second suppresses the automatic
`mounts` list and still selects `pi-agent` explicitly — `--no-config-mounts`
removes the defaults, never your own command line. Both are launch options, so
they go **before** the verb. Neither changes credential provisioning or your
persisted paths.

**Names.** A set name is case-sensitive ASCII: `[A-Za-z0-9_]` first, then
`[A-Za-z0-9_.-]`. So `agent`, `pi-agent`, `_local`, `a.b` and `A` are names, and
`A` differs from `a`. `agent:ro`, `-agent`, `--mount`, `../x`, `./x`, `~x`,
`a/b`, `a b` and any non-ASCII spelling are not. Tool, route and command words are
not reserved: a set may be called `pi` or `shell`, and `--mount set:pi` selects the
set and never a tool. The config's own twelve top-level field names are reserved —
`default_tools`, `dockerfile`, `egress_sets`, `image`, `mounts`, `mount_sets`,
`network`, `sources`, `tools`, `use_egress`, `use_mounts` and `use_tools` —
because
TOML assigns a key to the most recent `[table]` header, so a top-level key written
after `[mount_sets]` lands in that table. Refusing those names turns the scoping
mistake into one sentence that names it, instead of `mounts = [...]` quietly
becoming a set named `mounts` that selects nothing. There is no implicit `agent`
set and no inference from tool names.

**`--mount` and config entries share one classification.** A host segment
starting with `/` or `~/` is a path and keeps the whole `HOST[:GUEST][:MODE]...`
grammar, so every absolute `--mount` that works today still works and is never
reclassified. A `set:` entry is a reference and a lookup: `set:NAME`, or
`set:ALIAS:NAME` where an alias is allowed — exactly two colons, so
`set:agent:ro` is source `agent`'s set `ro`, never a modifier, and
`set:agent:ro:fork` is malformed. A config file may also write a project-relative
host (`./x`, `../x`, `a/b`), which expands against the captured project directory,
and `..` is kept lexical rather than normalized. A valid bare word is **refused**
in both routes — `mounts = ["agent"]` names neither the set nor the path — with a
sentence that offers `set:NAME` for the set and `./NAME` (config) or an absolute
path (`--mount`) for the path. Everything else goes to the path grammar and is
refused there (`~x`, `$X`, `a b`).

**Everything is validated at load, whether or not anything selects it.** Unknown
names, an invalid definition and a set-reference cycle are config errors, in an
unused set and under `--no-config-mounts` too. A set whose own transitive closure
claims one guest path twice with *different* declarations is a config error as
well; two separately valid sets may still disagree at one guest path, and that
fails only when a launch selects both. `tools` reference cycles stay legal — they
are a different graph reaching a fixed point.

The expansion is bounded so a crafted file cannot hang config load: **65,536
leaf visits** is one shared count for the whole load and catalog build, never a
per-set allowance — it covers every declared set's closure and then every tool's
own list plus the tool-closure fold, with no reset per set, per list or per
launch. The top-level defaults add no charge of their own: the closures they
name were already counted when those closures were compiled. Past the budget the
refusal says which path spent it: a set path fails with `mount_sets: expansion
work exceeds limit of 65536 leaf visits`, a tool path with `mounts: expansion
work exceeds limit of 65536 leaf visits across mount sets and tool mounts`. Both
reach you under `--no-config-mounts` and in `doctor` too. Hundreds of ordinary
small sets are far below it; the fix for the message is to compose fewer sets
and shorter tool lists per launch, not to opt out, because load validation runs
regardless.

**Declarations are inert; selection is what mounts.** A `[mount_sets]` table (an
empty one included) and an empty set select nothing — in every tier — and a
sets-only file prints no `==> Mounts:` section. Repeated paths, a set named twice and a shared
nested set all deduplicate to one bind per declaration. Differing declarations at
one guest path are refused in every combination — default versus set, set versus
set, and `--mount` versus a selected set, in either order — with both declared
sites named and no override. Guest spellings are normalized first, host spellings
are not, precisely as for direct entries.

**Host paths and identity are unchanged.** Inside a set, `~/` expands by
concatenation onto your host `$HOME` text (not the guest's, and not the config
file's directory), a guest `~/` expands the same way, and after expansion guest
destinations stay absolute; there is no environment or
other relative expansion. The expanded spelling is preserved, so fork identity is
unchanged: moving the same declaration between `--mount`, the defaults list and a
named or nested set reuses the same project-scoped fork, and no set name, nesting,
config origin or traversal order can reseed it.

**Modes and protections belong to the leaves.** There are no per-set mode
overrides and no new mount modes; each path declaration carries its own `:ro`,
`:rw`, `:fork`, `:follow-links` and `:exclude=REL`, and the same protections
apply (host Pi credential files, the [protected config
directory](#agent-vms-config-directory-is-never-writable-from-the-guest), core
guest paths, the file-mount restriction, `persist` collisions). A read-only child
under a writable parent is allowed, and it does **not** prove the guest has no
writable alias to that child through the parent.

**Source existence is a launch-time question.** An unused set may name a path
that does not exist — its source is never stat'd, opened or canonicalized at load
— so it cannot block an unrelated launch. Selecting it fails that launch in
preflight, naming `mount_sets["NAME"][I] in "<file>"`, unless an already
initialized `:fork` copy is reusable. A sets-only config is authority-bearing
exactly like one with `mounts`, in every tier: a set table loads in the user
config, the project config and a sourced file, and selects nothing until a launch
names it. Only the built-in config still refuses one, by presence. Project
sites resolve through the same scope `--mount` does — `set:NAME` for the one file
that declares it, `set:ALIAS:NAME` to name the holder outright.

> ADR-0048 is the accepted design for named sets,
> [ADR-0046](../adr/0046-verified-user-config-mounts.md) the verified-file rule
> they inherit. Tool-level `mounts` and tier-local tool mount inheritance are
> [Tool-specific config mounts](#tool-specific-config-mounts).

## Tool-specific config mounts

A **full** user `[[tools]]` definition may declare `mounts`. That list is a
*selection source* for a launch of **that tool**, and for the launch of every tool
that transitively **references** it through `tools`: launching `pi`, which
references `claude`, selects Pi's own list *and* Claude's. The direction decides
which launches gain access — launching Claude does not select Pi's list. The
result is a fourth facet of the same closure that already supplies providers,
credential requests and persisted paths.

```text
defaults ──┐
           ├─ one ordered union ─ mount::prepare ─ guest
own list ──┤   (the tool facet: the launched tool's own declaration plus every
referenced │    referenced definition's, folded together in file order)
lists ─────┘
explicit --mount
```

- **Nothing overrides anything.** Declarations are unioned in that order:
  defaults, then the tool facet, then `--mount` in argv order. The tool facet is
  one merged list, not a precedence: the launched tool's own declaration and
  each referenced definition's declaration join in the order they appear in the
  file, so a referenced definition declared earlier is folded in earlier. Two
  different declarations at one guest path are refused, naming both sites.
- **A project tool's list resolves; a built-in one is refused.** A project
  `[[tools]]` entry may declare `mounts` — even `mounts = []` — and its list is
  answered through the project scope after every source has been read, so it may
  select the project's own set, the user config's, or a source's by alias. A
  built-in tool declaring one is still a load error. A project tool cannot reach
  a user mount by naming a user tool, by `*`, or transitively.
- **Presence grants nothing by itself.** Declaring a list is not access; a launch
  must select it. But presence *is* what makes the file authority-bearing, so
  `mounts = []` still requires `config.toml` to be your own regular file.
- **Sources must exist when selected.** Load never stats a declaration, so an
  unused tool's missing path cannot block a launch; selecting it fails that
  launch, naming `tools[N].mounts[I] in "<file>"`, unless an initialized `:fork`
  copy is reusable.
- **Full definitions only.** A `mounts` field never patches a shipped template: with
  no `command` the entry is the usual schema error, and a shipped template is
  never patched by a file that names it.
- **`--no-config-mounts` removes every automatic input** — the defaults *and* the
  launched tool's own and inherited lists — while `--mount`, providers,
  credential requests, persistence and every config check keep working.
- **One selector.** A tool list accepts exactly what the defaults list accepts:
  `HOST[:GUEST][:MODE]…`, project-relative hosts, and `set:[ALIAS:]NAME` (an alias
  only where the entry sits in the project config or on the command line).

### `tools` inherits mounts, including for the shell

> **A declared `shell` has no implicit wildcard.** Its `tools` list is `[]`
> unless you write one, so the mounts it carries are its own; the effective
> `default_tools` grant belongs to the bare shell route (a project entry or the
> built-in fallback), and that grant is what can expose the host paths and Pi
> fork your agent tools select. `tools = ["*"]` is refused. `tools = []` and
> `--no-config-mounts` keep their effects, and the built-in fallback's own list
> is empty.

### Complete copyable catalog

The block below is a **complete starter** catalog: it keeps every starter tool,
command, argv, credential, environment, persistence, pane hint and shell
setting, and adds one `[mount_sets]` entry plus the per-tool selections. Create
the referenced
paths (`~/.agents`, `~/.config/github-app`, `~/.pi`) or delete the leaves you do
not want — do **not** copy real secrets into a fixture to make an example
launch. A read-only mount of a credential directory is *disclosure* to the
guest: selecting `agent` is neither credential shielding nor credential
provisioning, and Pi's own `agent/auth.json` and `agent/models.json` are always
omitted from a `~/.pi:fork`.

To start from exactly your installed release's starter definitions instead, run
`agent-vm tools print` and add the `mounts` lines and `[mount_sets]` table to
the printed blocks.

<!-- tool-mount-catalog -->
```toml
# ~/.config/agent-vm/config.toml — complete starter tool catalog.
# Optional every-launch defaults go here, BEFORE any header:
default_tools = ["dsh", "pi", "codex", "opencode", "claude", "copilot"]
# mounts = ["~/reference:ro"]

[mount_sets]
agent = ["~/.agents", "~/.agents/skills:ro", "~/.config/github-app:ro"]

[[tools]]
name = "dsh"
command = "dsh"
args = ["web"]
persist = [".dsh"]
mounts = ["set:agent"]

[[tools]]
name = "pi"
network_requests = ["cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "daily-cloudcode-pa.sandbox.googleapis.com", "oauth2.googleapis.com", "pi.dev"]
herdr_agent = "pi"
command = "pi"
args = []
tools = ["claude", "codex"]
credentials = ["antigravity"]
persist = []
mounts = ["set:agent", "~/.pi:fork"]

[[tools]]
name = "codex"
network_requests = ["api.openai.com", "auth.openai.com", "chatgpt.com"]
herdr_agent = "codex"
command = "codex"
args = []
credentials = ["openai"]
persist = []
env = { CODEX_HOME = "/agent-vm-state/codex" }
mounts = ["set:agent"]

[[tools]]
name = "opencode"
network_requests = ["api.openai.com", "auth.openai.com", "chatgpt.com", "models.opencode.ai"]
herdr_agent = "opencode"
command = "opencode"
args = []
credentials = ["openai", "opencode-static"]
persist = []
mounts = ["set:agent"]

[[tools]]
name = "claude"
network_requests = ["api.anthropic.com", "mcp-proxy.anthropic.com", "platform.claude.com"]
herdr_agent = "claude"
command = "claude"
args = ["--dangerously-skip-permissions"]
credentials = ["anthropic"]
persist = []
mounts = ["set:agent"]

[[tools]]
name = "copilot"
herdr_agent = "copilot"
command = "copilot"
args = ["--allow-all-tools"]
credentials = ["copilot"]
persist = []
mounts = ["set:agent"]

[[tools]]
name = "shell"
command = "bash"
args = ["-O", "histappend"]
persist = []
interactive_shell = true
# tools omitted deliberately: `default_tools` above grants the agents' mounts.
```
<!-- /tool-mount-catalog -->

`agy` is not in the starter; to give it the agent set, append
`agent-vm tools print agy` and add `mounts = ["set:agent"]` to that block.

Copyable launches against that file:

```bash
agent-vm pi                      # agent set + Pi fork + both tools' lists
agent-vm claude                  # agent set only
agent-vm shell                   # default_tools, so all of the above too
agent-vm --no-config-mounts pi   # nothing automatic; Pi still gets its own tools' facts
agent-vm --no-config-mounts --mount set:agent pi   # only the explicit set
```

To stop the shell exposing them, add one field to the **full** shell definition
above (the other six definitions stay exactly as they are — this is not a patch
you can append on its own):

```toml
[[tools]]
name = "shell"
command = "bash"
args = ["-O", "histappend"]
persist = []
interactive_shell = true
tools = []
```

## agent-vm's config directory is never writable from the guest

`~/.config/agent-vm` holds `credentials.yaml`, which authorizes launch secrets,
and `config.toml` `[network]`, which authorizes egress.
A guest must not be able to plant authority for a later launch. Every launch
refuses writable project, state, guest-home and extra binds that contain or
alias this directory, or a directory its lookup searches, even if no authority
file exists yet. Both raw `$HOME` and the account home are measured.

Missing state/home sources are checked too: future names compare ignoring ASCII
case, and names outside `[A-Za-z0-9._-]` or ending in `.` may match any name,
a conservative rule that can refuse safe layouts. The state root is always
absolute: a relative `AGENT_VM_STATE_DIR` is refused, and a relative
`XDG_STATE_HOME` is ignored with a note (see
[Recovering from a forward-migrated microsandbox db](troubleshooting.md#recovering-from-a-forward-migrated-microsandbox-db)).

`ro` and `:fork` are fine under this guard; a bind strictly inside the directory
is also allowed. Pi's separate policy still applies. **Launching from `$HOME` is
refused for everyone**, not just Pi users. Run from a project directory, mount
read-only or a narrower source, or relocate `AGENT_VM_STATE_DIR` when state or
guest home exposes authority. Forking a broad home copies everything, so prefer
a narrower source.

**Project configs are protected too.** Each project's config lives *inside* this
directory
(`~/.config/agent-vm/projects/<project-id>/config.toml`), where "a bind strictly
inside is allowed" would otherwise let a guest write a later launch's project
config. So `projects/` and **every** project's directory are measured as routes
of their own: a writable bind of `projects/`, of any `projects/<project-id>`, or
of the target of a symlinked entry is refused. A bind strictly inside one
project's directory (say `projects/<project-id>/sub`) is still allowed, and
`:ro`/`:fork` remain exempt.

Every launch also refuses a regular `config.toml` or `allowances.json` with
more than one hard link (or any link count other than one), even without network
settings — and every measured `projects/<project-id>/config.toml`, `pins.json`,
and `github-repos.json`. Review the file's launch-authorizing
contents, then remove its other names before launching. Non-launch verbs still
work. Because every project is measured, an unrelated project's uninspectable
route or hard-linked config also blocks launches: that is deliberate, because
leaving it unmeasured would launder it into a later launch. An entry under
`projects/` that is not a directory (a file, or a symlink to one) refuses the
launch by name — it cannot hold a `config.toml`, and only `NotFound` is silent —
so remove it. The same holds for a directory too large to measure: more than
1024 entries refuses the launch, naming the directory, because skipping any of
them would leave authority unmeasured.
`credentials.yaml` hard links remain #319; runtime races and nested mount
aliases remain #322/#321. See [ADR-0038](../adr/0038-config-dir-exposure-guard.md)
for the trusted boundary and accepted gaps.

**Two more host-only stores are guarded.** The same rule covers
`MSB_HOME` (where the runtime writes every sandbox's refusal log) and this
project's `<state root>/<hash>.sessions` directory (where `agent-vm access`
reads them). In addition, a bind **in any mode** — `:ro` and `:fork` included —
whose root is `<hash>.sessions` or lies inside it is refused, because a bind of
`refusals.json`, `refusals.lock` or a `<sid>.sock` names one refusal artefact
whatever its mode says. A `:ro`/`:fork` bind of a *strict ancestor* is still
allowed: it can read the records, which hold no payloads, but cannot write them.
See [ADR-0064](../adr/0064-read-only-refusal-feed.md) and
[Moving the state root](troubleshooting.md#moving-the-state-root).

## Host Pi credential files are never mounted

Two host files must never reach the guest: `~/.pi/agent/auth.json` (Pi's
provider credentials) and `~/.pi/agent/models.json` (its provider
configuration). `agent-vm` keeps host-imported Pi credentials host-side and
gives the guest placeholders, so a mount that handed over the real file would
defeat that for the one tool agent-vm is about to launch.

- A **live bind** (`ro`, `rw`, `follow-links`, and every bind `follow-links`
discovers) that would expose either file — directly, through an ancestor such
as `$HOME` or `/`, through a remapped guest path, through a symlink alias, or
through a hardlink — is **refused**. Nothing is masked: a live bind is a window
onto bytes written *after* boot, and `pi auth login` on the host can create
`auth.json` inside it, so masking cannot cover the dangerous case at all. The
refusal prints the exposed file's canonical path and the mount root's, so a
`/tmp/…` spelling does not read as a different directory.
- `:fork` is different in kind — a one-time copy made host-side — so it is
allowed: the protected files (`auth.json`, `models.json`, and
`antigravity-accounts.json`, which holds `pi-antigravity`'s account tokens) are
**omitted** from the copy, with a notice, and everything else is copied. Their
containing directory stays, and the host files are untouched.
- The **remedy in a refusal depends on what was mounted**, because `:fork` is
not always one. A root at or inside `~/.pi` gets the `:fork` recommendation; a
regular file (the credential itself) cannot be mounted at all and no `:fork` is
suggested; a root *above* `~/.pi` — `$HOME`, `/` — is told to mount a narrower
path, with `:fork` explicitly named as *not* a substitute, because forking it
would copy everything else under it into writable project state.
- A mount **at or inside `~/.pi`** (for example `--mount ~/.pi/extensions:ro`)
is allowed but warns twice: that a live bind of host Pi state should be a
`:fork`, and that host Pi extensions and installed packages may be built for
this host's OS/arch and may not run in the Linux guest.
- **Launching from `$HOME`, `~/.pi`, `~/.pi/agent`, or any ancestor of them is
refused with no `--mount` at all**, because the project bind is the
canonicalized cwd: `cd ~ && agent-vm shell` would hand the guest the whole host
`$HOME`. A cwd **elsewhere inside `~/.pi`** (say `~/.pi/extensions`) exposes no
credential file, so it is allowed — and warns, twice, for the same reasons a
mount there does.
- **`$HOME` unset loses nothing.** The launch's home is `$HOME` when it is set,
otherwise the home recorded for your uid in the account database
(`getpwuid_r`), so a daemon, CI, or `env -i` launch still runs the checks above
— including against the project bind. Only when *neither* names a home is a
launch that declares a `--mount` refused, because the Pi home cannot be
located.

When `~/.pi` does not exist, none of the **Pi** refusals apply (the config-directory guard above still applies): there is nothing to
leak today, so the same routes produce a one-line advisory instead (the
residual risk is installing Pi *and* logging in during a live session). Known,
accepted gaps, all in [`docs/adr/0020`](../adr/0020-protect-host-pi-credential-files.md):
a hardlink to the file inside an otherwise-unrelated live bind; a filesystem
whose inode identity is unreliable *and* whose alias is not a path containment;
and a copy you made yourself.

`follow-links` (unchanged) walks `HOST` on the host and bind-mounts each
resolved directory target at its real absolute path, so links that leave
`HOST` resolve in the guest. A resolved target outside `$HOME` is a hard
error; a symlink to a file or a dangling symlink is skipped with a warning.
At most eight warning lines are printed per launch, across every
`:follow-links` bind; a tree with more ends the list with
`==>   … and N more follow-links warnings not shown (the walk still ran and its
binds are unchanged; only these warning lines are hidden)`. The cap covers both
warning shapes, `skipping …` and `not mirroring symlink …`, and hides text
only: what the walk bound, and what it declined to bind, is the same either
way.
`follow-links` implies `:ro`.

Tool arguments go to the tool verbatim: `agent-vm claude -p "say hi"`;
the shell tool runs its arguments as one command: `agent-vm shell cargo test`.

Env-var knobs (all opt-in), in three shapes. A row that lists an
accepted-value set is a boolean switch: its value is parsed — trimmed and
ASCII-case-insensitive — and only a listed value turns the knob on, so a
typo leaves it off. A row that stands in for a flag taking an argument
(`RUST_LOG`, `AGENT_VM_IMAGE_TAG`, `AGENT_VM_MEMORY_GIB`/`AGENT_VM_CPUS`,
`AGENT_VM_ROOT_DISK_GIB`)
uses its value as-is. Everything else is presence-only: any value, empty
included, enables it.

| var | what |
|---|---|
| `RUST_LOG` | tracing filter; default `warn`. e.g. `RUST_LOG=agent_vm=debug`. Once an invocation selects the *default* boot image, dependency events are suppressed (the image stack would log the record-sourced reference); explicit-image invocations are unchanged |
| `AGENT_VM_PROFILE` | print per-phase wall-time (create/run/stop/remove) |
| `AGENT_VM_DEBUG_CONFIG` | dump the SandboxConfig JSON before boot |
| `AGENT_VM_NO_CHROME_MCP` | disable Chrome MCP auto-configuration for a Chrome-capable image |
| `AGENT_VM_NO_ACCESS_PROMPT` | don't ask about refusals in the terminal (accepted: `1`/`true`/`yes`/`on` turns it off; `0`/`false`/`no`/`off` leaves it on. Any other value leaves it on and prints one launch warning) |
| `AGENT_VM_NO_NOTIFICATIONS` | don't post macOS notifications for refusals (accepted: `1`/`true`/`yes`/`on` turns them off; `0`/`false`/`no`/`off` leaves them on. Any other value leaves them on and prints one launch warning) |
| `AGENT_VM_NOTIFY_TERMINAL` | terminal a notification click opens: `terminal` (default), `ghostty`, `wezterm` or `alacritty`. Any other value opens Terminal and prints one launch warning |
| `AGENT_VM_IMAGE_TAG` | override the OCI image (same as `--image`; outranks any config `image`; an empty value counts as unset) |
| `AGENT_VM_MEMORY_GIB` / `AGENT_VM_CPUS` | same as `--memory` / `--cpus`; an invalid environment-sourced value is refused without being shown |
| `AGENT_VM_ROOT_DISK_GIB` | same as `--root-disk`; an invalid environment-sourced value is refused without being shown |
| `AGENT_VM_ROOT` | same as `--root` (accepted: `1`/`true`/`yes`/`on`) |

`AGENT_VM_BASE_IMAGE`, `AGENT_VM_LAYER` and `AGENT_VM_YES` are not read at all.
They are ordinary unread environment variables, and a launch that exports one
boots normally.
