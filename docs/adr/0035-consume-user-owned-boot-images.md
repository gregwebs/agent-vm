# ADR-0035: Consume user-owned boot images

## Status

Accepted. Implementation decision for [agent-vm #259](https://github.com/gregwebs/agent-vm/issues/259),
slice 2 of [agent-vm #257](https://github.com/gregwebs/agent-vm/issues/257);
the retained-default decision below is [agent-vm
#261](https://github.com/gregwebs/agent-vm/issues/261), slice 4 (amended, see
*Decision*). Explicit replacement is implemented by [#262](https://github.com/gregwebs/agent-vm/issues/262).
Amended for **all-source approval** by [agent-vm
#390](https://github.com/gregwebs/agent-vm/issues/390) and
[ADR-0047](0047-host-wide-oci-image-approval.md): every OCI selection is now
pinned, a changed pin needs candidate-scoped consent, and launches consume only
approved child content. That approval is per **project** since #532
([ADR-0063](0063-project-scoped-oci-image-approval.md)).
Amended by [ADR-0074](0074-flat-config-sources.md): the project config `image`
(its own reference, or an `ALIAS:image` source selection) is preferred over the
`:trust` user config `image`. Amended by
[ADR-0076](0076-sources-tables-trust-and-allow.md) (#748): that fallback is now
the first `allow = true` source in `[[sources]]` order that declares an `image`,
which is the implicit `home` source (the user config) only when the project
config declares no earlier allowed source with one. A non-default fallback is
provenance `source <alias> (allow = true)`.
Its `setup` scope is amended in **0.8.8** by [ADR-0083](0083-no-compiled-in-runtime-tools.md): there are no shipped
defaults to verify, and a config that cannot be built verifies nothing and fails
the run in its own words.
Supersedes [ADR-0003](0003-project-tooling-layers.md),
[ADR-0019](0019-tool-free-base-and-per-tool-layers.md) and
[ADR-0028](0028-explicit-image-flag-beats-the-other-environment-variable.md).
It also superseded ADR-0029 to ADR-0034, six records of a launcher-owned image
composition system that was never built; those files are removed and
[the appendix below](#appendix-the-abandoned-layer-composition-design) keeps why
each was not taken. Amends [ADR-0015](0015-config-driven-tools.md) and
[ADR-0022](0022-dsh-tool-layer.md).
Amended in **0.7.35** by [ADR-0061](0061-explicit-launch-builds.md) (#527): an
explicit `--dockerfile FILE` launch builds that Dockerfile and boots the result,
with no pin. The launcher still builds nothing implicitly — no environment
variable, config key or catalog field can start a build.
Amended in **0.8.22** by [ADR-0087](0087-project-config-dockerfile-pin.md) (#846):
an approved project config `dockerfile` also builds; nothing a repository, an
environment variable or the user config declares can start a build.
Amended in **0.7.47** by [ADR-0067](0067-project-default-boot-image.md): an
established **project** keeps its own default; `image set-default` changes only
the host's starting choice; `image refresh` asks nothing, and `--yes` is removed
from both verbs.

`image refresh` was renamed `image pull` in 0.7.57 (#617, [ADR-0043](0043-image-command-group-and-daemon-import.md)); this record keeps the name it was decided under.

## Context

The image a session boots was a **consequence of the tool catalog**. Whenever a
catalog's declared tool-layer sequence differed from the shipped one — even one
custom tool with no `layer` — the launcher selected the tool-free base and
composed layers onto it, starting Docker builds and a confirmation prompt. A
runtime tool declaration could therefore change the image, and a project could
trigger multi-minute local builds. That coupling is the defect this ADR removes.

[#257](https://github.com/gregwebs/agent-vm/issues/257) states the ownership
boundary that resolves it: agent-vm owns launching and supervision, image
*selection*, acquisition and import, runtime tool declarations, credentials,
mounts, networking and state; users own their image's software, accounts and
updates. Under that boundary the launcher only ever **consumes** a finished
image.

The Layer DAG those records proposed was never implemented — no code ever
composed a DAG, stitched images, or maintained current tags. What *is* implemented is the
image production pipeline: committed recipe/version pins, lockfiles and the
source-integrity gates, now retained at the independent [image owner](https://github.com/gregwebs/agent-vm-images). #263/#264 implemented source maintenance/publication; #265 moves
the contributor gitlink and launcher recommendation, without a runtime source dependency.

## Decision

- **Ownership boundary.** agent-vm owns launch/supervision, image
  selection/acquisition/import, runtime tool declarations, credentials, mounts,
  networking and state. Users own their image's software, accounts and updates.
- **Tools are runtime declarations and never install software.** A tool names a
  guest command, its default argv, credential providers, available tools,
  persist paths and env — nothing about how the image is built.
- **`setup` verifies exactly the declared tools, and treats every one as
  required on any image.** **Amended in 0.8.8 by [ADR-0083](0083-no-compiled-in-runtime-tools.md):** the scope is the
  resolved configuration catalog — the declared tools, never shipped defaults,
  which no longer exist as a catalog. A config that declares no tool (an
  image-only user file included) leaves zero targets and is not a failure; a
  config that cannot be built leaves zero targets and **is** one, reported with
  its own error after the boot; an undeclared command is not checked at all. The synthesized
  `shell` fallback is a launch affordance, not a declaration, so it is not a
  verification target. There is no per-command or per-image severity downgrade:
  a declared command is fatal on the default boot image and on any image the
  user selected.
- **One image per session**, chosen independently of the launched tool, by the
  precedence:
  `--image` > `AGENT_VM_IMAGE_TAG` (empty = unset) > project config `image` >
  user config `image` > the default boot image.
  (Reordered by [ADR-0074](0074-flat-config-sources.md): the host-managed project
  config authorizes the image, and the user image is its fallback.) `run`, `image refresh`, `setup` and
  `doctor` all resolve through one function (`boot_image::select`).
- **Every OCI selection is host-approved (#390, amended).** Selection precedence
  is unchanged, but winning is not authorization. Each of the six tiers is keyed
  by its canonical OCI reference plus the measured host Linux platform, and a
  launch or `setup` consumes the approved host-platform **child** digest
  (`repo@child`), never the selected tag or index. The first pin is established
  only after successful acquisition and validation and **before** the SDK create;
  a changed pin requires candidate-scoped consent (escaped source, full old/new
  digests, default No) from `--yes` on either `image refresh` or
  `image set-default`, or from an interactive terminal on both ends of either
  verb. The approval store is per **project** ([ADR-0063](0063-project-scoped-oci-image-approval.md))
  in `$HOME/.config/agent-vm/image-pins.json`, independent of the cache and of
  `AGENT_VM_STATE_DIR`. A digest selection keeps its stated identity —
  mismatching content is an integrity failure, never an approvable replacement —
  while a multiarch index may resolve to its verified child. Equivalence for “no
  replacement needed” is native guest content (verified config digest plus
  ordered layer diff IDs), so an alternate digest algorithm does not disturb the
  stored approval. See [ADR-0047](0047-host-wide-oci-image-approval.md).
- **The default is a retained, user-scoped selection (#261, this ADR).** The
  bootstrap/digest fallback is a **retained default**: an immutable OCI
  reference (`repo@sha256:…`) in the user-scoped
  `$HOME/.config/agent-vm/default-image.json` (a sibling of `config.toml`, not a
  key in it, so the user *config* tier cannot displace the project tier). A
  launcher carries an **initial recommendation** (a compiled-in immutable
  reference) offered only when no record exists; `select` reads the record
  lazily and writes nothing, and the record is **adopted only after the image
  was successfully acquired** (success-before-adoption), write-once under an
  exclusive `flock` so concurrent first launches cannot overwrite each other. The
  first pin follows the same success-before-adoption rule for every tier:
  acquisition success, not boot success, establishes it. A
  failed initial acquisition therefore leaves no record, so a later compatible
  recommendation (e.g. a multiarch release) can rescue the host instead of
  stranding it. A retained record is never silently replaced; replacing a
  *working* one requires explicit `image set-default --image REF [--yes]` (#262): native target
  acquisition, canonical manifest pin acquisition, complete pinned-cache and
  host-Linux config validation precede replacement/initialization under the same
  lock and journaled transaction. Same-pin success preserves record bytes. Only
  future default sessions change; overrides, running sessions and previous cache
  remain intact. A
  missing/corrupt/unreadable record fails the verbs that need the default with a
  fixed reason and an escaped path; it is never auto-reset. The record is not a
  download cache: msb owns the bytes, so cache loss, `AGENT_VM_STATE_DIR` or a
  new project does not move the selection. It also stays digest-only: the source
  tag is not retained here (#392).
- **Config-file images are OCI references only.** A config `image` that the SDK
  would classify as a host path (`/`, `./`, `../`, `.`, `..`) is rejected, so a
  repo-supplied `.agent-vm/config.toml` cannot boot the host root filesystem as
  a writable guest rootfs. `--image`/`AGENT_VM_IMAGE_TAG` keep their existing
  permissive pass-through (a local rootfs or disk image is still bootable from
  the command line, where the user typed it).
- **No launch ever invokes Docker/buildx**, and an acquisition failure never
  falls back to a build. A registry acquisition failure for an explicit mutable
  tag prints an import hint; it is text, never an action (ADR-0043).
- **No legacy detection or shims.** The removed `--layer`, `--base-image` and
  the *old* build/global `--yes`/`-y`, the removed `layer` config field,
  `.agent-vm/layers/` discovery and the
  `AGENT_VM_BASE_IMAGE`/`AGENT_VM_LAYER`/`AGENT_VM_YES` variables are gone, not
  migrated and never restored. #390 adds a different, nested `--yes` on exactly
  `image refresh` and `image set-default`; it is consent to replace one resolved
  digest, not a launch/build/composition flag, and no launcher build prompt
  returns. The opt-in launch update check (`--update-check`,
  `AGENT_VM_UPDATE_CHECK`) and its banner/marker were removed outright under the
  same no-shim rule: before the tool verb an unknown option is a usage error
  (status 2), after it the token is forwarded to the tool.
- **Ordinary Docker `FROM`/multistage is the customization mechanism.** A user
  extends the default boot image with a Dockerfile, imports it, and selects it
  with `--image`/`image =`.

## Consequences

- Removed: `--layer`, `--base-image`, the old build/global `--yes`/`-y`, the
  `layer` field,
  `.agent-vm/layers/` discovery, the legacy `.agent-vm/layer` check,
  `AGENT_VM_BASE_IMAGE`/`AGENT_VM_LAYER`/`AGENT_VM_YES`, `DEFAULT_BASE_IMAGE_REF`,
  the launcher's `include_dir!` image embed, the composition machinery
  (`layer.rs`, `layer/contract.rs`, `tool_layer.rs`), and (from #390) the
  launch-time update check with `--update-check`, `AGENT_VM_UPDATE_CHECK`, its
  banner and its pulled-digest marker. Importing over an *alias* does not approve
  it; from #391 an explicit build/import approves its own named result reference
  (see the [ADR-0043 amendment](0043-image-command-group-and-daemon-import.md)).
- **`setup` verifies declared tools only, and is fatal on any image.** The
  verification targets are exactly the tools the configuration declares (the
  synthesized `shell` fallback is not among them); a command the configuration
  does not name is never checked. Every declared
  target is required, on the default boot image and on any image the user
  selected, because the configuration says the command must work and `setup`
  never installs software. `--version` stays the gate, and a failure is
  classified as no entry found on the guest `PATH` (a bare command name) or at
  the configured path (a command that names one), present but not a runnable
  executable (a non-executable file or a directory), or present-and-executable
  but `--version` failed. A presence/executability-only
  mode may be offered later as an alternative to the version probe; it is not
  implemented. `--no-verify` skips the step. Launch still fails for a missing
  program.
- ~~A project can recommend an image but cannot override the user's selection
  (the user tier outranks the project tier, exactly as it does for tool
  declarations, ADR-0015).~~ **Superseded by
  [ADR-0074](0074-flat-config-sources.md)** (0.8.1, #734): the project image
  outranks the user image, because the project config is host-managed (ADR-0073)
  and `ALIAS:image` is an explicit delegation. The project still cannot bind host
  paths through `image`.
- Retained from the abandoned ADR-0034 design: independent image versioning
  and integrity verification principles. Withdrawn by this ADR: same-repository image sources,
  archive-only distribution, a shared launcher composer, and a launcher-fixed
  image selection; release and distribution work moves to
  [#263–#265](https://github.com/gregwebs/agent-vm/issues/263).
- The committed recipe/version pins and source-integrity gates are retained
  in the independent image repository, not in launcher Cargo tests,
  independent of the unimplemented Layer DAG.
- **#261 fulfilled.** The default boot image is a retained, user-scoped,
  digest-pinned selection with success-before-adoption; the compiled-in value is
  the v0.1.3 multiarch standard index as of #265, pinned alongside contributor
  sources at `087f8bad3de624a5dad38f1669e7dea96996371a`. Native acquisition
  chooses the host child, but first adoption preserves the index ref. Real
  installed registry/archive joins are manual, not CI container evidence.
  #265 remains incomplete until native joins exist on both architectures;
  launcher release is held pending amd64 evidence and maintainer image
  promotion or explicit risk acceptance. Merge is not image promotion.
- **#262 fulfilled.** Explicit replacement remains separate from write-once
  automatic adoption, and from #390 on it is a revision-checked
  compare-and-swap with candidate consent. See
  [USAGE](../../USAGE.md#setting-this-projects-boot-image).
- **#390 fulfilled.** Every OCI tier is pinned host-wide; warm launches are
  registry-free; cache loss reacquires the approved digest; refresh is the only
  operation that moves an approval. The retained default stays digest-only (#392),
  and import/build can approve nothing but the result reference they name (#391,
  [ADR-0043](0043-image-command-group-and-daemon-import.md)). Native behaviour and
  live-guest observations are manual evidence; boot-free checks cannot prove
  guest execution. See
  [USAGE](../../USAGE.md#project-scoped-approval-of-oci-image-content).
  **Amended by [ADR-0078](0078-project-config-writer.md):** `image set-default`
  is no longer a movement check at all. It acquires, compares the acquired child
  with an observed approval, and saves the project config's root `image`; it
  writes no approval and no host record.
- Follow-up evidence: [#265](https://github.com/gregwebs/agent-vm/issues/265)
  (native installed consumption on both architectures).

## Alternatives

- **Finish the Layer DAG** (the abandoned ADR-0029–0033 design, see
  [the appendix](#appendix-the-abandoned-layer-composition-design)). Rejected:
  it keeps the image a consequence of the catalog, which is the defect, and none
  of it was built.
- **Keep `--base-image` as a development knob.** Rejected: it preserves a second
  image-selection system and a local-build path on every launch.
- **Let the project tier outrank the user tier for `image`.** Rejected: a cloned
  repository could then silently replace the user's chosen image, and the
  tool-config merge already makes the user tier authoritative. **Superseded by
  [ADR-0074](0074-flat-config-sources.md)** (0.8.1, #734): the premise changed —
  the project config is host-managed, so the repository no longer chooses, and
  `ALIAS:image` makes the delegation explicit.
- **Allow local paths in the config `image`.** Rejected as a sandbox escape: a
  repo-supplied `image = "/"` would boot the host root filesystem.
- **Keep image-provenance-based `setup` severity.** Rejected: provenance cannot
  tell a user what must work. The configuration declares the required commands,
  so the declared set — not which tier named the image — is the honest scope,
  and a declared command is fatal on every image.

## Accepted explicit build/import decision (#260)

`agent-vm image build` explicitly runs a user-owned Dockerfile with bounded native
buildx arguments, exports one anonymous host-Linux image with attestations off,
then imports the completed archive under one mutable result reference. Docker
owns semantics and caching; launch still consumes finished images only.
The ambient SDK backend supplies the cache, including persisted redirects.
Native materialization precedes sequential reference publication. The loader
also publishes archive-supplied names; on failure only the requested tag is
restored (amended by [ADR-0043](0043-image-command-group-and-daemon-import.md)).
No separate catalog persistence follows the native import. First launch normally
persists cached metadata into the catalog. Build never selects/adopts a default
or writes tool configuration. The obsolete standalone importer/base-link tag is
removed, without deleting existing user cache or Docker data.

OCI driver support and daemon-only parent visibility are native limitations,
not automatic parent transport/push/fallback mechanisms. Finished Docker-save/OCI
archives and Docker-daemon images are imported with
`agent-vm image import` (ADR-0043); `msb image load` remains a passthrough.
See [USAGE](../../USAGE.md#explicit-builds-and-archive-import) for the canonical
option surface and trust boundary. Docker, async ingestion and I/O are not
formally proved by the small result-reference acceptance kernel.

## Appendix: the abandoned layer-composition design

Six records removed from this directory — ADR-0029 to ADR-0034 — and
`docs/specs/image-composition.md` described a launcher-owned image composition
system: layers built `FROM` a declared parent, stitched into a new OCI manifest,
keyed on their inputs, versioned by current tags in the image cache, and released
as archives from a shared composer. None of it was ever built. The files were
removed rather than kept as history because every clause describes machinery the
launcher does not have; what is kept is why each was not taken.

**The shared reason.** All of it existed to make the boot image a consequence of
the tool catalog — the coupling this ADR removes. Each mechanism was sound only
inside that frame, and each carried a cost the frame does not justify: a
launcher-owned OCI manifest writer, a second content-addressed store with no
garbage collection and a ~18 s non-incremental ingest, and image versions moved
by a cache whose deletion resets them. Users get the same capability from an
ordinary Dockerfile `FROM`/multistage, `image import` and `--image`.

**ADR-0029 — stitch independently built layer images into a DAG.** Each layer
built `FROM` a declared parent; the launcher concatenated their layers into one
manifest and drove `buildx bake` per group. Not taken: outside that frame nothing
needs it, and it is where the launcher-owned OCI writer and the second store come
from. Its simpler alternative had already been rejected before it: a `COPY
--link` merge build needs a per-tool filesystem footprint, and the hand-written
table was wrong twice for shipped tools.

**ADR-0030 — tool versions as identity inputs, moved by a mutable current tag.**
Not taken: upgrades lived in the image cache, so deleting the cache reset every
upgrade and any launcher recipe edit reset them again. Version truth is the image
owner's — committed pins and exact installs — and moving it is an ordinary image
replacement.

**ADR-0031 — a T1–T7 / S1–S4 contract over every layer image, checked at stitch
time.** Not taken: most clauses mean something only to a stitcher. The overlap
refusal exists because stitching silently loses one writer's file; the file-list
reader and symlink resolver exist only to detect that. What a booted-verbatim
image can be held to is what the guest can answer: the
[boot image contract](../../USAGE.md#boot-image-contract) and `setup`'s
`--version` probe over the declared tools.

**ADR-0032 — one layer kind, everything stitched, accounts declared rather than
appended.** Not taken: it simplified a design that was itself abandoned, and it
billed costs of its own. A declared account sat at the composition root, so
changing one rebuilt every layer above it, and a *shipped* layer declaring an
account needed CI to bake it into the published template.

**ADR-0033 — default to rebase, preserving build provenance.** Not taken: it
accepted runtime/ABI breakage on a base update with a warning as the only
mitigation, to avoid reinstalling agents. Reinstalling is not the launcher's cost
once the launcher builds nothing.

**ADR-0034 — versioned image releases instead of a continuous registry.** Not
taken as written, and not a dead end: independent versioning, committed
recipe/version pins and source-integrity gates survived into the
[image owner](https://github.com/gregwebs/agent-vm-images), which is what this
ADR retains. Explicitly withdrawn: same-repository sources, archive-only
distribution, a shared launcher composer and launcher-fixed selection.

**The composition spec.** It was a `/breakdown` handoff assembling those six into
interfaces and acceptance criteria, for a design with no implementation and, once
this ADR landed, no owner. Its interfaces never existed. The live replacements
are [selecting the boot image](../../USAGE.md#selecting-the-boot-image),
[ADR-0047](0047-host-wide-oci-image-approval.md) and the image repository.
