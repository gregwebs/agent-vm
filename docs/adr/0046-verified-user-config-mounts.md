# ADR-0046: Verified user config mounts

## Status

Accepted for [#394](https://github.com/gregwebs/agent-vm/issues/394), and
implemented. **Reconstructed from that issue**: the approved conversation's
working-tree Markdown was never committed, so this file records the decisions the
issue carries, checked against the implementation that landed. It builds on
[ADR-0040](0040-persisted-user-network-authority.md)'s verified read, extends
[ADR-0038](0038-config-dir-exposure-guard.md)'s exposure guard, and adds rows to
[ADR-0018](0018-machine-checked-boundary-contracts.md). Additive release:
**0.7.4**. The native enforcement rows now have a recorded pass; see
[Verification](#verification).

**Amended by [ADR-0075](0075-explicit-tool-authorization.md)**: a tool's `mounts`
is now one *facet* of an authorization rather than user-tier authority. A project
or sourced tool's `mounts` is legal and inert until `allow_tools` authorizes the
tool, the compiled-in defaults are the only tier that may not carry one, and one
`ExpansionWork<MountPolicy>` spans the whole load instead of a per-parser counter
(since #882 the engine owns the counter; the mount adapter lends it to every stage). The
verified read, the defaults parser and every mount-set rule below are unchanged.

**Amended in 0.8.6 by [ADR-0079](0079-declaration-is-the-launch-authority.md):**
a `[[tools]]` declaration is the authority, so a project or sourced tool's
`mounts` is live on that tool's launch. The compiled-in tier still may not carry
one, and a declared `mounts` on the shell affordance merges with the effective
`default_tools` grant under the same one-claim-set rule.

**Amended in 0.8.7 by [ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md):**
set tables and top-level `mounts` belong to no one tier (only the compiled-in
catalog still refuses them by presence), a set is selected as
`set:[ALIAS:]NAME` rather than by a bare name, and a config mount host may be
project-relative. Two of the rules below are superseded and are read as history:
decision 1's "only the user config accepts `mounts`" and decision 3's host table.

Two extensions have since landed and are part of the current contract, not
deferrals: **named mount sets** (#397, [ADR-0048](0048-named-mount-sets-and-tier-local-tool-references.md))
and **full user tool `mounts` lists inherited through the tier-local `tools`
closure** (#396). Canonical guidance is
[USAGE.md](../../USAGE.md#tool-specific-config-mounts). #396's own native rows are
recorded separately below; the #394 native pass is not retroactive evidence for
them, and Linux/amd64 native coverage remains outstanding.

`image refresh` was renamed `image pull` in 0.7.57 (#617, [ADR-0043](0043-image-command-group-and-daemon-import.md)); this record keeps the name it was decided under.

## Context

ADR-0040 made one user-tier field authoritative: `[network]`. A user asked for
the same thing for mounts — defaults that apply to every tool launch, without
repeating `--mount`.

The planting threat is the same shape and **worse in one dimension**. A planted
`[network]` table widens egress for later launches. A planted `mounts` list hands
host files to a guest: the attacker chooses which host directory appears inside
*every project the victim launches afterwards*, with the mode that suits them.
With `:rw` it is a write primitive against the victim's home; with `:ro` it is
disclosure of anything readable by the user — including repositories and
credentials the launch's own project never had access to. The blast radius is
every later project, and the effect is not confined to the network.

So the design constraint is the one ADR-0040 already accepted, applied to a
field whose contents *are filesystem access*:

```text
P1 (untrusted repo) → writable bind on ~/.config/agent-vm      → plant mounts
P1 → symlink ~/.config/agent-vm/config.toml → project-writable target
P1 → hard link to config.toml
        ↓ at the next launch, in project P2
every declared host path is bound into P2's guest
```

| Route | Boundary |
|---|---|
| Writable bind contains the config directory or an ancestor | ADR-0038 exposure guard (unchanged) |
| The final `config.toml` component is a symlink | Read-time refusal, because `mounts` is present |
| Another hard link to `config.toml` | Read-time one-name rule and ADR-0038's launch-time linkcount check |
| Foreign owner, or group/other-writable file or immediate directory | Read-time owner/mode checks |
| Project or built-in tier declares `mounts` | Refused at config load, empty list included |
| Writable ancestor controlled by another local user | Accepted gap, inherited unchanged from ADR-0040 |

## Decision 1: One top-level user-tier list

> **At the time (0.7.4):** only `~/.config/agent-vm/config.toml` accepted a
> top-level `mounts` array of strings, and the project tier refused the key
> **including `mounts = []`**. **Since 0.8.7 (ADR-0081) the project and every
> sourced file may declare one; only the built-in catalog still refuses it.**
> Presence, not contents, is what asks for authority, and an empty list is the
> cheapest thing to plant — which is why a project's list is adopted only from
> its own verified read.

**Historical (#394 scope, since superseded).** That release accepted direct path
specifications only; named mount sets and per-tool `mounts` fields were out of
scope. #397 then added names as an additive selector, and #396 added full **user**
tool `mounts` lists resolved through the same shared closure. Both are
implemented; neither reinterpreted an existing spelling.

TOML assigns a key to the most recent `[table]` header, and that is a real
hazard here, so the behaviour is characterized rather than left to be
discovered:

| File text | Result |
|---|---|
| `mounts = [...]` before any header | top-level, verified, selected |
| `[network]` then `mounts = [...]` | lands in the network table; refused with `[network]: mounts is not a network setting; a top-level mounts list must be written before the first table header` (`[network]` presence has already asked for verification) |
| `[[tools]]` … then `mounts = [...]` | that full **user** tool's own list: verified and parsed (#396). A project or built-in tool declaring one — empty, wrong type or not — is refused by presence; a full user definition that is otherwise malformed is still the fixed schema-repair paragraph |
| `[tools.env]` with `mounts = "~/private:ro"` | **accepted**: an ordinary environment variable named `mounts`. It is not a mount list and does not ask for authority |
| `[mounts]` (table form) | top-level and present, so verified, then `mounts: must be an array of strings` |

The `[tools.env]` row is deliberately not banned. It cannot be an authority
bypass, because nothing in it reaches the mount planner, and refusing it would
break a legitimate variable name.

## Decision 2: The ADR-0040 verified read, one gate per file

`mounts` is authority-bearing exactly like `[network]`, so it reuses ADR-0040's
read: one `O_NOFOLLOW` open supplies both the bytes and the descriptor `fstat`
facts, and a present authority field must show a regular file, reached directly,
with one hard link, owned by the effective user, not group/other-writable, in an
immediate directory owned by that user and not group/other-writable. Since #396
"a mount field" means **any** of them — the top-level `mounts` list, `[mount_sets]`,
or any full tool's own `mounts` — aggregated by one OR kernel
(`config_authority::mount_authority_present`) before any mount text is parsed. A
refusal caused by a tool field and no top-level list is prefixed with that field's
numeric site, e.g. `tools[0].mounts: mounts requires config.toml to be a regular
file…`, so the reader can find the list they must review.

The decision was extracted, not copied. `config_authority::verify` is the only
producer of the `AuthorizedConfig` token, and every authority-bearing parser
takes that token as an argument, so a second, laxer read cannot appear without
contradicting the module. `authority_required` decides **whether the check runs
at all**, from presence alone:

```text
authority_required({network, mounts, mount_sets}) == (network || mounts || mount_sets)
mounts == (top_level_mounts || tool_mounts)      # #396
```

One gate per file, not one per field: a file declaring both `[network]` and
`mounts` is verified once, and the refusal names the fields that are present.

What is deliberately **not** claimed, unchanged from ADR-0040:

- mode `0600` is not required (`0644` is fine; group/other-*writable* is not);
- an immediate parent directory that is itself a symlink is followed — only the
  file's own final component is refused;
- ancestors, ACLs, replacement races and a nested host mount alias below an
  existing bind root are not checked.

A tools/image-only symlinked config keeps working; adding `mounts` to it stops
working until the link is replaced with the file itself, after reviewing its
contents.

## Decision 3: Host spelling is HOME text, and it is preserved

The declaration grammar is `--mount`'s: `HOST[:GUEST][:MODE]...`, the same modes
(`ro`, `rw`, `fork`, `follow-links`, fork-only `exclude=REL`), the same
guest-path rules (absolute, not `/`, no `..`, `:`, `;`, `,` or control bytes),
and the same downstream checks.

`HOST` gains forms the CLI does not accept, because a config entry can be read
against a known home and a known project directory:

| Config text | Accepted | `source_spelling` |
|---|---|---|
| `~/ref` | yes | `$HOME` bytes + `/ref` |
| `~/` | yes | `$HOME` + `/` |
| `/abs/$HOME/x` | yes, literally | `/abs/$HOME/x` |
| `/abs/ref/` | yes | unchanged, trailing `/` kept |
| `~`, `~user/x`, `rel`, `$HOME/x`, `${HOME}/x` | **no** | — |
| `./ref`, `../ref`, `a/b` | **yes since 0.8.7** ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)): expanded against the captured project directory, `..` kept lexical. They were refused at 0.7.4. | the declared text; `source_spelling` keeps it |

A bare word (`rel`, or a set name) is refused since 0.8.7 with a migration
sentence: `set:NAME` for a set, `./NAME` for a project path. At 0.7.4 a bare
word was the named-mount-set spelling (ADR-0048) — that rule no longer exists.

`~/` is replaced by the `$HOME` **text**, byte for byte, which is exactly what an
unquoted `--mount ~/ref` expands to in `bash`/`zsh`. That is why a config entry
and the equivalent CLI entry are the *same* declaration: identical
`source_spelling` means the same `same_declaration` verdict and the same
`fork_id`, so one fork serves both. A `$HOME` ending in `/` therefore produces
`//`, as the shell does.

Nothing canonicalizes the spelling. `source_spelling` is identity, manifest text
and diagnostic text; live-bind sources are canonicalized later for the bind
alone, as they are for `--mount`. Rewriting it here would silently give a config
entry a different fork from the CLI entry it means to match.

_Amended by [#530](https://github.com/gregwebs/agent-vm/issues/530)._ `GUEST`
gains the same form: a guest segment starting with `~/` is a guest path and
expands to the **host** `$HOME` text by the same concatenation, under `--root`
too (it means "your host home", not the guest's). It expands before guest
normalization and claiming, so `~/x` and `<home>/x` are one declaration and one
fork. No usable `$HOME` refuses either field with one sentence; bare `~` stays
refused; `--mount` stays absolute-only, and when the segment right after `HOST`
is a `~/…` its unknown-mode refusal hints at the absolute spelling. A guest
refusal that depends on the expansion quotes the entry and shows
`(expands to "…")`; other refusals keep their bytes. One verified classifier,
`mount::path_spelling`, decides both fields.

## Decision 4: One selection seam, one claim rule, no override

A launch has three declaration sources, in this order: the verified user
config's top-level `mounts` defaults, then the launched tool's own `mounts` plus
those of every definition in its tier-local `tools` closure (#396, resolved into
one facet by `config`), then argv `--mount`. `mount_selection::select` is the
only place that decides which sources a launch asks for, and one
`config_mounts_selected` call gates both automatic inputs. It performs no I/O:
whether a selected source exists is a launch-time question, which is what lets an
unselected declaration name a missing path without blocking a launch, `doctor`
or `--help`.

The claim rule is the one `--mount` already had (`claim_decision`), now
adjudicating across sources:

| Same normalized guest path | Outcome |
|---|---|
| identical declarations (spelling, host, `ro`, `follow`, `fork`, exclusions) | merged, first origin kept |
| different declarations | **refused**, naming both origins |
| different guest paths (including parent and child) | distinct claims, both prepared |

There is no last-wins and no CLI-override mode. A differing pair is refused
whatever its sources — config/config at load, config/CLI and CLI/CLI at launch —
so a repository cannot replace the user's declaration by declaring the same
guest path. Guest spellings are normalized before the comparison
(`/g//./x` is `/g/x`); host spellings are not, so `~/ref` and `~/ref/` at one
guest path conflict exactly as two such `--mount` arguments do today. The seam is
one function and a typed request list. Named sets and per-tool selections were
added as further sources to that same claim rather than as second resolvers:
`config_mounts::parse_selector` is still the only classifier, and a tool's list is
parsed, normalized and set-expanded at load by the same code as the defaults list.

## Decision 5: `--no-config-mounts` suppresses selection only

`--no-config-mounts` is a launch option, so it precedes the route
(`agent-vm --no-config-mounts shell`); after the tool verb it is a forwarded
tool argument. It disables **every** automatic mount selection and preparation —
the defaults *and* the launched tool's own and inherited lists — and nothing else:

- explicit `--mount` is still parsed, claimed and prepared;
- credentials, `persist` paths, agent-vm's own project/state/home mounts,
  protected-file protections and `[network]` authority are unchanged;
- every load-time check still runs — a broken or untrusted `mounts` config fails
  the launch before the flag can be consulted, because that failure is a
  `config::load` error;
- it is a usage error on a built-in verb, like every other launch option.

Without any config mount selection the flag is a no-op and prints nothing. A
file whose *only* automatic access is a tool's list is **not** a no-op: the notice
reports the skipped count, because the reader has to be told that a launch which
would have mounted host paths did not.

## Decision 6: Preflight boundaries

Two boundaries, and the split is what makes the flag safe:

| Check | Where | Relative to effects |
|---|---|---|
| `mounts` presence → verified read | `config::load` → `config_authority::verify` | before credential capture, runtime identity and all of `run::launch` |
| `mounts` schema, entry grammar, `~/` expansion, guest normalization, intra-config claim | `config::load` (`config_mounts`) | same; no mount-source access |
| project/built-in `mounts` refusal | `config::load` | same |
| argv `--mount` grammar | `mount_selection::select` | unchanged position (after credential capture and runtime identity) |
| config-vs-CLI claim, core collision, Pi/config-directory protections, source kind, file read-write rule, follow-links, fork preflight, `validate_plan` | `mount::prepare` | before fork publication and all launch state |
| persisted guest-HOME collision | `mount::prepare`, after `validate_plan` | **moved here** so it precedes `prepare_forks` |

The last row is a correction the review found, not new behaviour: the check used
to run in `run.rs` *after* `prepare` returned, so a `persist` path shadowed by a
mount could be refused only once a fork had already been published. It now runs
inside `prepare` over the complete normalized core + explicit + followed
destinations, for config **and** CLI declarations, with its message bytes and its
unwrapped error unchanged.

## Trusted versus proved

[ADR-0018](0018-machine-checked-boundary-contracts.md) records the new and moved
decisions as contracts: `config_authority::authority_refusal` (moved and renamed,
body unchanged), `authority_required`, `mount::path_spelling`,
`mount::segment_is_guest_path`, `mount::declarations_equivalent` and
`claim_decision`, and `mount_selection::config_mounts_selected`. What stays trusted is the usual shell:
the `O_NOFOLLOW`/`fstat` measurement, `$HOME` capture, `str`/`Path` splitting and
formatting, `normalize_guest`, `same_declaration`'s field reads, notices, and all
filesystem, sandbox and runtime behaviour. Neither the proofs nor the boot-free
tests establish that a VM enforces a bind mode; only the native CM rows do, run
per [CONTRIBUTING](../../CONTRIBUTING.md#config-mounts-live-check).

The native rows passed on the #397 candidate: CM-N1, CM-N2, CM-N3a/b, CM-N4 and
CM-N5 with their host oracles ran in the same 18/18 run as the named-set rows —
candidate `agent-vm 0.7.13 (8e24b2cfc57a0c53e434261ccc741d3fd6202a44)`,
digest-pinned image
`localhost:32937/agent-vm-base@sha256:dfff451db9182c3c5d30798d65c52e5cf1f21639720cf1988e8f4079a81b15f2`,
evidence `/tmp/avm-397-native/evidence-run2`. [ADR-0048's native
evidence](0048-named-mount-sets-and-tier-local-tool-references.md#native-evidence)
records the command, the rows, the harness observation-race caveat and what the
rows do not show. Read narrowly: they show the bind semantics observed in a
guest — `:ro` refuses a write, `:rw` writes through to the host, `:fork` keeps
the guest's own writes and never synchronizes, `--no-config-mounts` removes the
defaults while the project mount still works, and an equivalent `--mount` reuses
the config fork's identity. They do not show general mount safety, and the
owner-mode refusals remain unit-level only.

## Accepted gaps

- **Every-project exposure is the feature.** A config mount reaches repositories
  you have not read, which is why `:ro`/`:fork` are preferred and why the
  verified-file rule exists at all. There is no per-project opt-out besides
  `--no-config-mounts` on that launch.
- **Repo-scan parity.** A mounted root's git remotes widen the GitHub allow-list
  for that launch exactly as `--mount`'s do. That is deliberate consistency, and
  it also means a config mount contributes to the allow-list of every project.
- **Parent and ancestor assumptions** are ADR-0040's, unchanged: the immediate
  parent is checked by path after the read, ancestors are not, ACLs are not, and
  the check is meaningful only under the stable-route assumption. ADR-0038 still
  refuses the exposing launch.
- **No mount-source inspection at load.** A config can name a path that does not
  exist; the launch that selects it fails, an opt-out launch does not.
- `setup`'s verification guest ignores config mounts (as it ignores `[network]`
  grants, #303), and `image refresh` boots no guest.

## Alternatives rejected or deferred

- **Last-wins or CLI-overrides-config.** Rejected: a silent override is exactly
  how an ambient declaration loses its meaning without a word, and it would let a
  config entry appear to work while an argv entry replaced it. Refusing names
  both origins instead.
- **Verify every user config.** Rejected for ADR-0040's reason: it breaks the
  tools/image-only dotfile symlink that is a supported setup today. Presence of
  `mounts` is the trigger.
- **Environment expansion (`$HOME/x`, `${HOME}/x`).** Rejected: a config file
  with variable interpolation has an implicit evaluation context, and its bytes
  would no longer match the shell-expanded CLI spelling that fork identity
  depends on.
- **Canonicalize the host path.** Rejected: it changes `source_spelling`, which
  is fork identity, and would make a config entry and its equivalent `--mount`
  two different forks.
- **Per-tool `mounts` or named sets now.** Historical: this ADR scoped them out,
  and selection was left a seam so they could be added without a second claim
  rule. Both landed later — named sets in #397 and user tool-level `mounts` in
  #396 — through that seam, [`ADR-0048`](0048-named-mount-sets-and-tier-local-tool-references.md)
  keeping the one selector and one claim rule.
- **A positional ban on `mounts` keys** (refuse the *file* if `mounts` appears
  under any table). Rejected: `[tools.env]` may legitimately declare a variable
  named `mounts`, and the table-scoped failures above are already diagnosed by
  the schema and the `[network]` key check with actionable text.

## Verification

The verified-file policy, the presence-not-contents rule, the `~/` spelling, the
claim rule and the selection decision are pinned by unit tables, integration
tests through the real CLI and prepared sandbox volumes, and mutation controls
(`config-mounts-*`); the authority kernels carry ADR-0018 contracts. Native
enforcement is the CM row set in
[CONTRIBUTING](../../CONTRIBUTING.md#config-mounts-live-check); boot-free
fake-`msb` runs are never counted as that evidence.

## Amendment: named selectors and a namespace (#397 / ADR-0048)

> **Superseded in part in 0.8.7 by
> [ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md) (#738):** a
> `mounts` entry is `set:[ALIAS:]NAME` or a path, never a bare set name; `./x`,
> `../x` and `a/b` are accepted project-relative hosts in a config file; and the
> project config may declare its own `mounts` and set tables. Only the built-in
> catalog still refuses them. The #397 records below are kept as run; read them
> with those three changes.

Named **mount sets** ([ADR-0048](0048-named-mount-sets-and-tier-local-tool-references.md))
land on top of this decision without changing what it was about. The load/launch
split, the verified-file rule, the preserved source spelling, the shared claim
rule and the "no source inspection at load" rule are still inherited verbatim.

Two of the rules this section once listed as inherited have since changed, so
they are recorded here as history rather than as current behaviour:

- the **`~/`-only host spelling** was the 0.7.x rule; since 0.8.7 a config host
  may also be project-relative (`./x`, `../x`, `a/b`, expanded against the
  captured project directory, `..` kept lexical), while `/` stays literal and
  `~`/`$`-led spellings keep their refusals;
- **"a bare set name is a selector"** was the 0.7.13 rule; since 0.8.7 a bare
  word is refused with a migration sentence, and a set is selected as
  `set:NAME` or `set:ALIAS:NAME`.

[ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md) states the current
rule for both; nothing in this section overrides it.

What this ADR's own rows keep saying:

| row | still true |
|---|---|
| `mounts` schema, `~/` expansion, guest normalization, intra-config claim | same, now over selectors: the defaults list is merged after every declared set's closure was validated |
| project/built-in `mounts` refusal | at the time: same, and `[mount_sets]` is refused beside it. Since 0.8.7 only the built-in refusal stands ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)) |
| no mount-source access at load | same, and it is what makes an unused set's missing source harmless |
| config-vs-CLI claim, protections, fork identity | same kernel, same identity inputs; a set name, nesting, origin or traversal order enters none of them |

What is new, and recorded in ADR-0048 and USAGE rather than re-derived here:

- `[mount_sets]` is a second authority-bearing field, so presence alone puts the
  file under ADR-0040's gate (ADR-0040 carries the amendment).
- A bare name in `mounts` or in `--mount` was an exact set lookup; `["ref"]` was
  therefore no longer a host-spelling refusal but `mounts[0]: unknown mount set
  name`. Since 0.8.7 it is a **bare-word refusal** — write `set:ref` or `./ref`
  — and `~/`, `~user/x` and `$HOME/x` keep their bytes while `./x` and other
  lexical relative spellings became paths
  ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)).
- Every declared set's transitive closure is validated at load (decision A2),
  with a global leaf-visit budget that turns a pathological config into a
  value-free error (decision R1). Both are maintainer decisions recorded in
  ADR-0048.
- `--no-config-mounts` withholds the automatic defaults list; an explicit
  `--mount set:NAME` still selects its set, and every schema, reference, cycle and
  authority check still runs. (#396 widened the suppressed half to *every*
  automatic input — see the amendment below; an explicitly selected set is still
  outside it.)

Status: the named-selector half landed in #397 and is natively evidenced. The
same run re-verified this ADR's ten #394 rows (CM-N1…N5 with their host oracles)
on a clean candidate, and CM-S1–S4 passed on guest-printed output; see [ADR-0048's
native evidence](0048-named-mount-sets-and-tier-local-tool-references.md#native-evidence)
for the candidate identity, the pinned image digest, the evidence directory and
the two caveats (a first attempt's harness observation race; prerequisites that
were solvable rather than absent). So the #394 portion this file specifies is
implemented: the verified read, the one claim rule, opt-out of selection only,
and source existence deferred to launch. The rows measure bind semantics as
observed in the guest, not general mount safety, and the owner-mode refusals stay
unit-level.

## Amendment: full user tool `mounts` in the same closure (#396)

[#396](https://github.com/gregwebs/agent-vm/issues/396) adds `mounts` to a
**full user** `[[tools]]` definition. Every rule above is inherited unchanged;
what changes is which lists a launch selects and where the presence gate looks.

| row | now |
|---|---|
| authority trigger | `(top_level \|\| tool_field)`, aggregated before any mount text is parsed; an empty list on an unused tool is enough |
| where it is accepted | user tier only; project and built-in tool fields are refused by presence, by numeric pointer `tools[N].mounts`, and keep network → top-level mounts → `[mount_sets]` precedence before them |
| selection sources | defaults, then the launched tool's own list plus its transitive same-file `tools` closure, then `--mount`. No source overrides another |
| the closure | the *same* visited mask that supplies providers, requested credential names, `persist` paths, `env` and `network_requests`; all six facets fold over it (#749) |
| shell | the declared `shell`'s own list plus the effective `default_tools` grant; the built-in fallback has no list of its own and receives the grant |
| opt-out | suppresses defaults **and** the whole tool facet; explicit paths and set names still apply; providers, credential requests, persistence and every check stay active |
| identity | `MountOrigin::UserTool` is diagnostics only; the same expanded declaration reached by a tool list, a set, the defaults or `--mount` is one claim and one fork |
| resource bound | one leaf-visit budget continues from verified parsing into catalog construction; retained lists hold shared leaf handles |

Deliberately excluded: partial tool overrides, mounts-only attachments to shipped
tools, automatic agent classification, project mount authority of any kind, new
modes or a mode/guest/exclusion override on a set name, and inheritance of `env`,
`network_requests` or required-provider facts.

Canonical guidance, including the complete copyable catalog and the warning that
`tools` now exposes those host paths through a declared shell, is
[USAGE.md](../../USAGE.md#tool-specific-config-mounts). #396's native rows are
CM-T1…T11; see [CONTRIBUTING](../../CONTRIBUTING.md#config-mounts-live-check).
They now have their own recorded pass on macOS arm64 — 45/45 rows on candidate
`0.7.15 (5778128b…)` against the digest-pinned local image, in a run separate from
this ADR's #394 facts; the candidate, runtime, image and evidence-directory
receipts are in
[ADR-0048's native evidence](0048-named-mount-sets-and-tier-local-tool-references.md#396-tool-mount-rows-cmt1t11-a-separate-later-run).
Linux/amd64 remains outstanding.

## Amendment: one mount section

Decision 6's notice half is display only, and it changed: a launch prints one
`==> Mounts:` section instead of a config count line near the banner, per-bind
lines later and a fork's lifecycle line in between. The header carries the count
and provenance (the file, the `[mount_sets]` names that supplied a declaration,
`--mount`, and what `--no-config-mounts` withheld); up to three binds are named
individually, and past three one pointer (`agent-vm msb inspect`) replaces the
list. A fork always prints its lifecycle line, and only that one — the stored
copy it names is not derivable from the declaration, while a second,
bind-shaped line for the same fork was the redundancy the grouping removed.

What did not change: selection, claiming, preflight order, trust, the merge
rule, fork identity, and every load-time refusal. A sets-only file still prints
no section, and the opt-out's `skipped N` count is still the distinct guest paths
of the automatic inputs. Set names are read off the declarations' own
`MountOrigin::UserSet` origins rather than a second expansion, so a nested set
names itself and the name a list used to reach it is not reported. The rendering
contract is [USAGE](../../USAGE.md#config-mounts-user-config).
