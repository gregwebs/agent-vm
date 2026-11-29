# ADR-0081: Sets are inert declarations in every tier

## Status

Accepted for [#738](https://github.com/gregwebs/agent-vm/issues/738). Release:
**0.8.7**. Renumbered from 0080 by
[#780](https://github.com/gregwebs/agent-vm/issues/780): that number was already
[the guest's virtual-memory overcommit](0080-guest-allows-virtual-memory-overcommit.md),
which landed 21 minutes earlier. Supersedes the user-config-only set rules of
[ADR-0048](0048-named-mount-sets-and-tier-local-tool-references.md) and
[ADR-0076](0076-sources-tables-trust-and-allow.md) (the rule the #738 plan
tracked as R3); amends
[ADR-0018](0018-machine-checked-boundary-contracts.md) (the regrammared
`selector_kind`, the `path_spelling`/`guest_spelling` postconditions, and
`set_scope::resolution`),
[ADR-0046](0046-verified-user-config-mounts.md),
[ADR-0059](0059-user-tool-requests-as-egress-authority.md) (resolution scope and
attribution),
[ADR-0073](0073-host-managed-project-config.md) (the #738 deferral note) and
[ADR-0074](0074-flat-config-sources.md) (the project-error-first promise, for the
rows in decision 9).

## Context

`[mount_sets]` and `[egress_sets]` were the default user config's alone, refused
by presence in a project config and in every sourced file. Two consequences the
stack could not carry:

- A checkout could not name its own filesystem or egress policy for its own
  launches, and a file the user already trusted could not contribute the sets it
  already declared. Every set had to be copied into the user config or written out
  as literals at each site.
- The presence refusal made a declaration an authority claim, which is the
  opposite of what a set is: a selector. The tier a file occupies already decides
  what its top-level keys may do
  ([ADR-0076](0076-sources-tables-trust-and-allow.md) decision 3), so a second
  gate on one key shape taught a rule about authority that the rest of the schema
  does not follow.

At the same time the reference grammar had two meanings for one text. A valid set
name written bare was a set; with project-relative hosts legal it would also be a
path. `set:agent:ro` was refused as a mode modifier, which made an alias-plus-name
lookup unwritable.

## Decision

1. **A set is an inert declaration in every tier, and only an authorized route
   grants anything.** The user config, the project config, an `allow = true`
   source and an `allow = false` source may each declare `[mount_sets]` and
   `[egress_sets]`. Declaring one mounts nothing and grants no traffic; a launch
   gains a set's leaves or allowances only by selecting it from top-level
   `mounts`, a tool's own `mounts`, `[network] allow_egress`, another set's
   entry, or `--mount`/`--allow-egress`. An `allow = false` source's top-level
   `mounts` and `[network]` stay inert, but its set tables are declarations and a
   qualified `set:ALIAS:NAME` still selects them — naming the holder is the
   project's decision, which is why `allow` does not gate it. The compiled-in
   catalog is the one tier that still refuses either table, by presence, because
   its presence would ask for authority it may never have. Reason: presence was
   doing double duty as authority, and only a selecting site is a request.

2. **One reference grammar: `set:NAME` and `set:[ALIAS:]NAME`.** The `set:` prefix
   folds case; the name is exact. Two colons after `set:` always mean alias plus
   name, never a modifier: `set:agent:ro` is source `agent`'s set `ro` when the
   project declares that source, and three colons (or a leading, trailing or
   empty body) are malformed and refused with no lookup. One kernel decides the
   shape for both kinds and every site — a mount list, a `[mount_sets]` or
   `[egress_sets]` entry, `[network] allow_egress`, `use_mounts`/`use_egress`,
   `--mount` and `--allow-egress` — so the two grammars cannot disagree about
   `set:a:b:c`. Reason: the old grammar gave one text two meanings, and two
   parsers would give one text two answers.

3. **A bare host word has no meaning: it is refused with a migration sentence,
   never reinterpreted.** `mounts = ["agent"]`, a bare value in an `[mount_sets]`
   entry, and `--mount agent` are refused — "a bare word is not a mount
   declaration; write `set:agent` for the set, or `./agent` for the path" (the
   CLI names an absolute path, since it accepts no relative host). It is never
   read as the set (the pre-0.8.7 rule) and never as `<ProjectDir>/agent`. A host
   is a relative path only when its spelling starts with `.` or contains `/`,
   and it is not `/`-led, `~/`-led or `$`-led; a bare name is none of those, and
   there is no stat and no fallback. `--mount` keeps
   its historical bytes for every spelling it already refused as a path; only a
   bare name gains the new sentence. Reason: once project-relative hosts are
   legal, one text has two candidate meanings, and either silent choice drops a
   mount or mounts a directory the user never named. One grammar, and an
   ambiguous spelling has no meaning — not a deprecation window.

4. **`./` and every lexical relative host expand against the captured project
   directory; a guest path is never expanded.** In a parsed config file, a host
   that is not `/`-led, `~/`-led or `$`-led and whose spelling starts with `.` or
   contains `/` is `<captured ProjectDir>/<spelling>`, kept lexical: `..` is not
   normalized at load, and preparation measures the
   result, so `../x` names a directory outside the project and needs an explicit
   guest. `~/` expands by concatenation, `/` stays literal, and a `$`-leading
   host stays refused: the sentence names the two spellings that work (`~/`, and a
   project-relative path that starts with `.` or contains `/`) and says that
   environment variables are not expanded. The guest grammar
   is a separate type with no project arm, so `HOST:./g` cannot be
   project-expanded by construction; a relative guest is refused as "must be
   absolute". The CLI accepts no relative host at all. Reason: a config file has
   a project to be relative to and no shell to expand a `$`; a guest path has
   neither.

5. **A sourced file's references resolve strictly inside that file.** At every
   parsed site of a sourced file, `set:NAME` resolves against that file's own
   table. A qualified spelling is refused there, its own alias included, because
   a sourced file's table is its own holder and no scope lookup exists on that
   path. A same-named set in another file is therefore unreachable, so a decoy
   cannot change what a source grants. Reason: a sourced file's bytes are what
   the reader approved; letting one of its references reach a third file would
   let it decide from content the reader never saw — the reason ADR-0048 scoped
   tool references to their own file.

6. **A project reference settles in one order.** The project's own name first (a
   bare name the project declares is a local graph edge and wins), then the
   project's `use_mounts`/`use_egress` choice, then the one source that declares
   the name, and otherwise a conflict naming every candidate and both ways to
   settle it. A qualified `set:ALIAS:NAME` never consults a local name and never
   falls back; an undeclared alias is refused naming the aliases the project
   declares, and a present-but-unverified holder is refused with its captured
   verdict before its table is read. Local edges join the project file's own
   cycle walk at parse, so a forward local name cannot bind to a source, a local
   cycle is refused before a pending pin, and a foreign leaf is not an edge, so
   no cycle can escape one file. One kernel decides for both kinds. Reason:
   local-first makes a project's declaration mean what its author expects; the
   choice exists because a second file may legitimately declare the name; a
   conflict is the one answer that never guesses; and a reader who wants a stable
   holder writes the holder.

7. **`use_mounts`/`use_egress` settle a lookup in the CLI too; `use_tools` does
   not settle a launch verb.** A project choice settles a bare `set:NAME` in the
   project config and on `--mount`/`--allow-egress`, because a set reference is a
   lookup any number of files may make and settling one takes nothing away from
   another file. `use_tools` settles only which declaration a bare
   `default_tools` entry means ([ADR-0079](0079-declaration-is-the-launch-authority.md)),
   because a launch verb is a route one file owns: a choice that moved a typed
   word from one file's definition to another's would change what a command
   means. The asymmetry is deliberate; do not "fix" it into symmetry.

8. **Egress identity is `(resolved file, exact name)`; display keeps the
   first-use spelling and `doctor` keeps every author's.** A reference is one row
   per identity: `set:corp` and `set:home:corp` that reach one file are one row
   with two authors, and one name in two files is two rows. Notices and the proxy
   refusal render the first-use spelling, so every single-file launch keeps its
   bytes; a name two or more identities share renders `ALIAS:NAME` for a source
   holder and the bare `NAME` for the project's, because under decision 6 bare
   `NAME` is exactly what resolves to the project's set. `doctor` prints each
   persisted row under the file that wrote it, in that file's own first-use
   order, naming the holder when it is not the author; a row two files wrote
   prints under each. Reason: equality on the written spelling splits one set
   into two rows and folds one row into two for a cosmetic difference.

9. **Only lookup, claim and merge work defers past the source reads.** Project
   syntax, schema, set-name and entry parsing, direct-path normalization and the
   direct-to-direct claim keep their parse-time positions. What moved is
   resolving `set:` references and merging those lists, which happens after every
   source is read and after the pending-pin check. So a pending pin reports
   before a project reference it would gate (resolving against unapproved bytes
   would decide access from unapproved content); a source's read, parse or verify
   error reports before a project lookup; a later same-file schema error reports
   before that file's own lookup; and same-file stage order inside a source is
   unchanged. A list with no reference is final after its early pass, which is
   why a direct–direct conflict is still decided and charged where it was. Reason:
   detection order decides, and moving anything else would change which error a
   broken config reports first.

## Alternatives rejected

- **Keep the presence refusal and land only the `set:` prefix.** A checkout would
  still be unable to name its own policy, and the trusted file the user already
  approved would still be unusable for the purpose it was approved for. The
  refusal also taught a rule about authority that the schema does not follow.
- **Keep user-config-only sets and add a qualified spelling for a project.** A
  project `set:home:agent` could select the user's leaves but could not declare
  its own, so a repository's policy would live in the user's file; and a
  `set:` lookup in the project would still have no local name to find.
- **Reinterpret a bare word as the project-relative path.** Silently mounts a
  directory the user never named, and the meaning depends on the checkout. The
  set reading is worse: it drops the mount. With `./NAME` available there is no
  spelling left for the bare word to mean.
- **Read a bare word as a set only when no directory of that name exists.** A
  stat at parse time makes a config's meaning depend on the host's filesystem,
  which is the ambiguity, not a fix for it.
- **Give a sourced file a "use your own alias" exception.** One refusal for every
  qualified spelling inside a sourced file is uniform, so no wiring change can
  turn one into a cross-file lookup.
- **Resolve a project reference before the source reads.** Then a reference would
  be decided against bytes whose trust verdict had not been captured, so an
  unapproved file could decide access.
- **Symmetry between `use_tools` and `use_mounts`/`use_egress`.** A route has one
  owner and a lookup does not; ADR-0079 rejected the verb half for the same
  reason and nothing about sets changes it.
- **Key egress identity on the written spelling.** `set:corp` and
  `set:home:corp` reaching one file would be two rows, and the reconciliation
  between them would have to reconstruct an identity it already had.
- **Normalize `..` at load.** The console copy and the fork identity would then
  disagree with the spelling the user wrote, and normalization before the
  checkout boundary is a decision about which directory, not about text.
- **Keep three resolvers.** The project's binder, `mount_selection::explicit_set`
  and `egress_reference::resolve` each re-derived the same alias/name/conflict
  decision; a second kind of reader and a second holder is where they would
  start to disagree. One `set_scope` serves both kinds and every surface.

## Superseded and amended

- **ADR-0076's `set:NAME` rule** (Decision 4's `[network]` bullet, "stays the
  default user config's alone until #738"; the plan's R3): superseded. A
  `[network]` reference in the project config resolves through the project scope
  and on both flags; one in a sourced file resolves inside that file.
- **ADR-0076 Decision 5's second paragraph and the accepted gap** ("`[mount_sets]`
  and `[egress_sets]` remain refused by presence in the project config and every
  non-default source until #738"; "remain default-user-config-only until #738"):
  superseded. Both tables are declarations in every tier; only the built-in
  catalog refuses them.
- **ADR-0048's user-config-only scope**: its Context ("Mount declarations and
  named mount sets belong only to user configuration; project configuration
  cannot declare or select them"), its bare-reference rule ("A set reference is a
  bare name: `agent:ro` … refused"), its host rule ("Configured host paths accept
  absolute paths and `~/` expansion, not other relative paths or environment
  variable expansion") and its `--mount agent` examples — superseded by
  decisions 1–4. ADR-0048's design record, its native-evidence rows and its
  #394/#396 receipts stay as run; only its worked examples were corrected to the
  shipped spelling.
- **Every ADR sentence that said a project may not declare or select a set**:
  ADR-0073's "(Amended for #748: … `[mount_sets]` and `[egress_sets]` stay
  refused until #738)" and its "#735/#736/#738/#739 are not implemented here"
  note; ADR-0074's G4 ("a CLI `set:NAME` reports the existing 'no user config
  file was found' … #738's selector work owns it"); ADR-0059's "resolution
  against the user file's own `[egress_sets]`" and its single-author `doctor`
  block; ADR-0046's "an explicit `--mount NAME` still selects its set".
- **ADR-0074's "A configuration with errors in both tiers now reports the
  project's error first"**: narrowed by decision 9. The project's own syntax and
  schema still report first; a source's read/verify error may now report before a
  project *lookup*, and a pending pin does.
- **What still stands.** The compiled-in catalog refuses `[mount_sets]` and
  `[egress_sets]` by presence. Presence is still what makes a file
  authority-bearing — the default user config through ADR-0040's verified read, a
  source through its own route — and a sourced file still refuses every qualified
  spelling.

## Accepted limits and consequences

- **A bare word has no meaning, so every existing bare-name config must
  migrate.** `mounts = ["agent"]` in any tier, a bare `[mount_sets]` value and
  `--mount NAME` are refused, with `set:agent` (or `./agent`) as the fix. There
  is no deprecation window. A tool's name is not a set: `--mount pi` was a set
  lookup and is now a refusal, and no tool's leaves are ever reached this way.
- **A collision renders `ALIAS:NAME` for a source and the bare `NAME` for the
  project.** One view showing a name two or more identities share prints
  `home:corp` and `corp`; the project's bare label is exactly what resolves to
  its set. Every single-file view keeps its current bytes, and `doctor` labels a
  holder the same way only where it names one.
- **A bare name that reaches no holder is `Unknown`, and no user verdict is
  consulted.** `set:missing` is refused as `no file this project reads declares
  mount set "missing"`; egress uses the value-free `no file this project reads
  declares an egress set of that name`. "No user config at all" and "no such set
  name" are one refusal. Only a name that *reaches* a holder asks that holder's
  captured verdict — so a tools-only unverified user config refuses
  `set:home:N` with its verdict, while a valid `team` holder still answers
  `set:team:N` in the same load. Do not restore a user-verdict refusal for the
  first case.
- **A conflict names every candidate and both settlements.** The mount sentence
  lists the holders in `[[sources]]` order with `set:ALIAS:NAME` spellings and
  offers one settlement, naming the default user's alias when it holds the name
  (`use_mounts = ["home:NAME"]`). The egress sentence stays value-free,
  writes a literal `NAME` in its settlement examples and still names both holder
  aliases: an alias is not a secret, and the user needs it to settle the
  conflict.
- **The mount expansion budget is charged on first visits, and a repeated
  foreign child is skipped before traversal.** One shared 65,536 leaf visits
  covers the whole load and catalog build. A list with a reference is re-walked
  by its late merge; each distinct foreign child is charged there on its first
  visit in that list, and a repeat contributes nothing and costs nothing. The
  project's own direct leaves were charged at the early claim.
- **`Charge::Exempt` stays bounded with foreign entries.** The top-level defaults
  merge spends no budget, and each distinct foreign closure it names is traversed
  once per list; that closure's size was charged when its holder compiled it, so
  the exempt work never exceeds work the load already admitted. A defaults list
  naming a large foreign set therefore adds no second budget — the load's used
  count is the holder compile's charge alone.
- **Precedence is detection order, not a global rule.** A later source's read
  error still beats an earlier source's collected pending pin. Only the pairs in
  decision 9 moved, and a project's own syntax or schema error keeps its place.
- **A project's consumers bind after its table exists.** The project's top-level
  `mounts`, each tool's `mounts` and `[network]` bind through the `LaunchScope`
  that `SourceScope::launch(project)` returns, so a project tool's list is
  validated against the project's own `[mount_sets]` and a refusal names the
  project config, not a source. A project tool is a draft until `finish_tools`
  supplies its list, so an unfinished draft cannot reach the catalog.
- **A project-local cycle is reported where the walk closes it, not at the
  entry that starts it.** The walk visits the set names in order, so
  `a = ["set:b"]`, `b = ["set:a"]` is `mount_sets[1][0]: mount-set reference
  cycle` (and `egress_sets[1][0]` for the egress twin), decided before any
  pending pin. `[0][0]` would be an off-by-one, not a different rule.
- **A qualified reference inside a sourced file is refused, its own alias
  included.** There is no "use your own alias" exception, because a source's
  table is its own holder and a scope lookup does not exist on that path.
- **An undeclared alias is named, not guessed.** The refusal lists the aliases
  the project declares, in `[[sources]]` order, so a renamed default user
  answers to its own alias and `set:home:N` names `dot` when that is what the
  project declares.
- **`--mount`'s preparation context names every holder file**, in selection
  order and deduplicated; one holder renders today's bytes.
- **`doctor` prints a two-file reference under each author.**
  A row two files wrote appears under both, so the project's rows can print in an
  order that differs from the `[[sources]]` order — a holder's own `[network]`
  registers its row when that file is read. A row count is not a contract.
