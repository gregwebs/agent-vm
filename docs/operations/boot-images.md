# Boot images

Selecting, approving, inspecting, and building the boot image.

## Pulling in-use images

`image pull` is not `docker pull`:

| | `docker pull REF` | `agent-vm image pull` |
|---|---|---|
| store | Docker daemon | agent-vm's image cache; Docker never runs |
| target | any `REF`, positional | bare: the ambient boot operation and recorded Boot/Output holders; `--image REF`: one reference already in use, without changing selection or adopting a default. No positional `REF`. A project `dockerfile` is a build, not a reference: a bare pull prints `launch build: nothing to pull` and refreshes only the held references |
| side effect | none beyond the store | approves each pulled child digest (image pin); a bare pull may establish or adopt the project default |
| new reference | pulled | refused; `setup --image REF --no-verify` acquires a new one |

An image that exists only in Docker becomes launchable by `image import`,
not by a pull.

Every pull invocation freezes its worklist before any registry request: the
ambient next-launch operation plus every record holding the Boot or Output role
in this project on this host platform, deduplicated by canonical reference. A
retained approval holding no role is not a target just because it is retained.
The ambient operation runs first, the rest follow in canonical reference order.
Each operation resolves its own source once, renders its own change, and saves
its own approval: there is no batch transaction.

When this project's next launch builds its config's `dockerfile`
([the project config `dockerfile`](#the-project-config-dockerfile)), the ambient
operation is that build — so a bare pull prints
`==> pull: project config dockerfile <path>: launch build: nothing to pull` and
plans only the held references. It selects no other image, establishes or adopts
no project default, and never contacts `agent-vm.invalid`. `image pull --image REF`
treats the build as no ambient reference, so only a reference already recorded as
held is a member. If the project config cannot load while its own document
declares `dockerfile`, the pull refuses with that load error — even with
`AGENT_VM_IMAGE_TAG` or `--image` — unless the filtered reference is independently
proven held.

One result row is printed per planned operation, then a summary:

```text
==> pull [1/2] registry.example/app:dev (linux/arm64): changed sha256:OLD -> sha256:NEW; default=unchanged
==> pull [2/2] the latest output image (linux/arm64): unchanged sha256:DIGEST; default=unchanged
==> image pull: 2 succeeded, 0 failed
```

Rows use the escaped reference for an explicit target, the fixed
`the default boot image` label for the ambient default-tier operation, and the
fixed role labels `the recorded boot image`, `the latest output image` or `the
recorded boot/output image` for holders. Digests are always full
`algorithm:hex`. Exit status is 0 when every planned operation succeeded, 1 when
any failed or the command refused before the worklist, and 2 for a usage error.

Successful approvals remain committed if another operation fails; pull does
not roll the batch back. Failure preserves only that operation's approval, roles
and project-default transaction, not the whole invocation's effective boot
choice or content. A successful sibling can change that state: exit 1 can
accompany a committed adoption of H followed by failure pulling held D, or a
failed adoption followed by successful independent pull of still-selected D.
The sole documented host-authority exception is ADR-0067 D9: a
recommendation-sourced first operation writes the measured host seed before its
pin save, so that seed may remain if the pin save fails; the operation's project
default, approval and roles stay unchanged. A default-selection, adoption-offer
or initial-health failure before the worklist is frozen refuses the unfiltered
command before registry requests or authority writes, with no per-target rows; a
filtered held reference needs no host-default read. "Nothing was acquired or
approved" is a pre-worklist refusal, never a batch-failure promise. A
build/import failure still preserves the previous active output set.

To acquire and approve a reference not yet in use, run
`agent-vm setup --image REF --no-verify`; this records a Boot use. Explicit
`image build` and `image import` approve and record their own output. Build
inputs are not tracked yet (#544/#545).

A closed report sink does not turn completed approvals into failures: the rows
that could not be written are lost and one fixed warning is attempted. A consent
render that cannot be written still refuses its own operation before any save,
with `the image approval change for this pull operation could not be shown;
this operation committed no approval or project-default change` — even when a
sibling already committed.

`--image REF` targets only references currently in use by this project on the
host platform; a reference outside that set is refused before any registry
request (status 1), naming no value:

```text
`agent-vm image pull --image REF` targets only references currently in use by this project on the host platform; the requested reference is not in that set. To acquire and approve a new boot reference, run `agent-vm setup --image REF --no-verify`; `image build` and `image import` approve their own output references. Nothing was acquired or approved.
```

`image set-default` deliberately saves this project's boot-image reference (below),
with acquisition before publication. Pull and set-default accept
only OCI references; a local rootfs/disk path is rejected with advice to launch
it explicitly (`agent-vm --image PATH <tool>`). Local-path **launches** remain
supported. `setup` enforces the same OCI-only acquisition rule for an acquired
image (local-path launches are still fine), while its optional verification
guest is separate and unchanged. A project config `dockerfile` is neither: it is
a launch build, so `setup` builds and verifies it and a bare pull reports it as
nothing to pull. A bare `image pull` with no override reacquires
your retained digest, not the tag it was originally selected from.

Bare `image pull` performs the ambient boot operation plus recorded
boot/output holders, with the adoption substitution described above; its
`--image` is a target filter, not a selection override.
`agent-vm setup` acquires the selected image — or builds the project config's
approved `dockerfile` — and, unless `--no-verify` is given,
boots a throwaway sandbox and verifies **every tool your configuration
declares** by running its `command` with `--version` (a direct argv exec,
never a shell string). A command your configuration does not name is not
checked at all (the built-in `shell` fallback is a launch affordance, not a
declaration, so it is not verified). **Every declared tool is required — on the
default boot image
and on any image you selected** (`--image`, `AGENT_VM_IMAGE_TAG`, or a config
`image`): if a declared command is missing, or its `--version` exits non-zero,
`setup` fails, because agent-vm never installs software. Every tool is expected
to answer `--version`; a presence/executability-only check may be offered later
as an alternative, but is not available today. A failing probe is diagnosed as
one of three cases: no entry found on the guest `PATH` (for a bare command
name) or at the configured path (for a command that names one), present but not
a runnable executable (a non-executable file or a directory), and present and
executable but `--version` failed.
`setup` executes the configured commands inside the
throwaway VM — the
same trust as running any agent-vm command in a directory: the commands come
from your own host-managed config, never from the repository.
A broken config verifies **no** tool: `setup` warns, skips verification, and
still acquires and boots the image its settings select, so a config typo never
blocks the acquire/boot half. A configuration that cannot be loaded at all
leaves no configured tier readable, so the image comes from
`--image`/`AGENT_VM_IMAGE_TAG` or is the default; one whose catalog cannot be
built keeps its configured image. Either selection stays provisional and
establishes no project default, and the run then fails with the config error
instead of reporting success.

`agent-vm` keeps its sandbox registry under a private `MSB_HOME` —
`~/.local/state/agent-vm/msb-home` on Linux, `~/.agent-vm-msb` on macOS
(shortened so per-sandbox Unix-socket paths stay well under macOS's
104-byte `sun_path` limit; override either with `AGENT_VM_STATE_DIR`) —
so a separately-installed `msb ls` won't show the sandboxes agent-vm
launched — it reads the default `~/.microsandbox` instead. `agent-vm msb
ls` (and any other `agent-vm msb <args...>`) forwards to the bundled
`msb` with `MSB_HOME`/`MSB_PATH` already pointed at agent-vm's own
state, so it sees the same sandboxes agent-vm does.

## Image release cadence

The independent [image repository](https://github.com/gregwebs/agent-vm-images)
publishes one standard image, `ghcr.io/gregwebs/agent-vm-standard`, containing
Debian facilities and all six agents (dsh, pi, codex, opencode, claude, copilot).
Image versions are independent of launcher versions. There is no hourly or
`latest` recommendation and no launcher-version promotion floor. The tool-free
base is a local source building block, not a public product.

This launcher recommends the v0.1.3 multiarch index:

```text
ghcr.io/gregwebs/agent-vm-standard@sha256:04701db70ef6c2c75078ca39a85ce4b4c15b04cacfea47836c2e5d113c4d42de
```

Native msb selects its Linux host-platform child. Successful default acquisition
retains the **index** reference; `image set-default` saves its explicit reference
in the invoking project's config. Existing records are unaffected.
Matching per-architecture GitHub Release archives are for explicit import, never
a registry-failure fallback. See the [image owner's release contract](https://github.com/gregwebs/agent-vm-images/blob/main/docs/standard-image-releases.md)
for authentication and publication policy. A source rebuild need not reproduce
published bytes. Compatibility is the [boot image contract](#boot-image-contract),
not an image-side version stamp.

## Selecting the boot image

One image per session, chosen **independently of the tool you launch** (the tool
catalog never changes it). First present source wins:

| source | how |
|---|---|
| launch build | `--dockerfile FILE` (builds and boots; cannot be combined with `--image`; outranks `AGENT_VM_IMAGE_TAG`, config `image` and the default) |
| command line | `--image REF` |
| environment | `AGENT_VM_IMAGE_TAG=REF` (an empty value counts as unset) |
| project config | top-level `image = "REF"` in `~/.config/agent-vm/projects/<project-id>/config.toml`, `image = "ALIAS:image"` naming a [config source](configuration.md#sources), or `dockerfile = "PATH"` — a launch build of that approved file; never both |
| fallback source | the top-level `image = "REF"` of the **first `allow = true` source in `[[sources]]` order** that declares one — by default the implicit `home` source, `~/.config/agent-vm/config.toml`; used only when the project config sets no image |
| default | this project's own default once established (see [Project default boot images](#project-default-boot-images)); before that the host's retained digest (see [The retained default](#the-retained-default)), or the initial recommendation when nothing is retained |

`agent-vm shell`, `agent-vm claude` and `agent-vm mytool` all boot the same
image. `image pull` acquires that same selection without booting;
`setup` acquires it and optionally boots a verification guest. A project
`dockerfile` is the one selection that is built rather than acquired:
`setup` builds and verifies it, and a bare `image pull` reports it as nothing
to pull.

**Config-file `image` values are OCI references** — with one exception, the
project config's `ALIAS:image` source selection. The runtime treats a
leading `/`, `./`, `../`, `.` or `..` as a host rootfs bind or disk image, so a
config file with `image = "/"` would boot the host root filesystem as a
writable guest rootfs. agent-vm refuses such a value
with an error naming the file (never echoing the value).

A project image that is exactly `ALIAS:image` is a **source selection**, not an
OCI reference: it selects the `image` that source declares, and the project config
authorizes it. An alias the project config does not source is an error rather than
a pull of `docker.io/library/ALIAS:image`. To use an image that really is tagged
`image` on Docker Hub, spell it with its registry
(`image = "docker.io/library/NAME:image"`).
`--image`/`AGENT_VM_IMAGE_TAG` keep their permissive pass-through, so a local
rootfs or disk image is still bootable **from the command line**, where you
typed it.

**No launch builds an image or runs Docker, except for an explicit
`--dockerfile FILE` launch build and a project config `dockerfile` that wins this
selection.** Selection and acquisition otherwise only. An image that fails to
acquire is a launch failure — there is no fallback image and no implicit local
build. A typed `--dockerfile FILE` builds the Dockerfile with context set to its
parent directory, publishes it to agent-vm's native cache under an internal name,
and boots the resulting image without an approval pin. The project config's
`dockerfile` builds the file it read, after approving its exact bytes (see
[the project config `dockerfile`](#the-project-config-dockerfile)).

**A missing program fails; agent-vm never installs it.** If the selected image
does not contain the tool's `command`, the launch prints a contract diagnostic
and exits 127.

### Project-scoped approval of OCI image content

Every OCI image you select — `--image`, `AGENT_VM_IMAGE_TAG`, user or project
`image`, or the default tier — is **approved once per project and platform**.
agent-vm keeps those approvals in:

```text
$HOME/.config/agent-vm/image-pins.json   approvals (private, version 2)
$HOME/.config/agent-vm/image-pins.lock   coordination
```

One entry binds a **project**, the canonical OCI reference and the host Linux
platform (`linux/arm64`, `linux/amd64`) to the approved host-platform manifest
**child** digest. A project is the canonical working directory of the command,
not its Git repository: worktrees and subdirectories are distinct projects, and
symlink aliases of one directory are the same project. It is captured once when
the command starts, so renaming the directory mid-command does not split the
approval. Another project's approval for the same reference is never consulted:
a fresh project's first launch resolves the reference afresh.

The store is host-managed and shared by every project on the host, exactly like
`$HOME` itself, but each record belongs to one project. It is independent of the
microsandbox cache, of `AGENT_VM_STATE_DIR` and of project files, so a shared
cache is still shared — only the approval is not. Approvals are never written
into `config.toml`. Selection precedence is unchanged (table above): a pin never
chooses the image; it fixes what an already-selected reference may resolve to.


**Acquisition precedes the guest, approval precedes create.** On the first
selection of a reference, agent-vm acquires and validates the image, commits
the first pin, and only then hands `repo@approved-digest` to the SDK. The pin
therefore records measured content, not a successful boot: a later builder,
credential or runtime failure leaves it in place, and no launch consumes bytes
it did not approve. A first pin asks nothing. `setup` prepares an acquired
selection the same way; its verification guest boots the approved child (or the
first pin it just committed), and `--no-verify` stops after preparation without a
VM. A project `dockerfile` is built and published first, and its verification
guest boots the published digest cache-only (see
[the project config `dockerfile`](#the-project-config-dockerfile)).

What this buys:

- **Warm launches are offline and registry-free.** An existing approval is
  consumed as `repo@child`; the mutable tag is never queried. A registry
  outage, a moved tag or a tag deleted upstream does not change a warm launch.
- **Clearing cache cannot upgrade content.** With the cache or state root
  gone, the approved digest is reacquired from its registry. If that content is
  unavailable the launch fails; it never falls back to whatever the tag serves
  now. The approval lives outside every cache and state root: cache clearing never
  loses it; justified active-set retirement, moving `HOME` or resetting the
  store removes approval authority.
- **Retained approvals do not move during launch/setup.** `agent-vm image
  pull` re-resolves and approves its in-use targets; `image set-default`
  resolves its target only. Retired references have no approval and use the cache-first
  first-pin path; on a cache miss launch/setup can therefore resolve changed
  registry content.
- **Host checks are not guest compatibility.** Platform, manifest and digest
  validation say which bytes are approved; they do not promise the applications
  inside them work. That remains the [boot image contract](#boot-image-contract).

A digest you type yourself keeps its stated identity: mismatching content is an
integrity failure, never an invitation to approve the replacement. A multiarch
**index** selection may resolve to its verified host-platform child, and the
approval names that child; equivalent guest content reached under a different
manifest digest or digest algorithm keeps the stored approval and asks nothing.

Local rootfs directories and disk images are launched but never pinned: a local
path passes through unchanged and touches neither the store nor the cache
barrier. `image pull` and `image set-default` reject local paths as targets.

#### Replacing an approval

An explicit `image pull` that resolves different content for an existing
mutable pin replaces it and prints the change on stderr:

```text
Replacing the approved image for ghcr.io/owner/app:dev (linux/arm64) in this project:
  old: sha256:<full old digest>
  new: sha256:<full current digest>
```

Nothing is asked and stdin is never read, with or without a terminal. Running
the command **is** the consent: it authorizes exactly the candidate it resolved,
and the change is printed before it is committed, so the old and new digests are
always in the log. The exact validated candidate is frozen once resolved: a
registry that moves again before the commit cannot substitute content. The
approval binds that candidate's digest plus the pin revision and digest that were
displayed; a concurrent writer that moved the pin first fails the
compare-and-swap and asks you to retry, rather than silently authorizing the
wrong predecessor. An approval's revision is an opaque global allocation, used
with its key and digest for predecessor checks. Insertions and replacements draw
from the persisted HOME-wide write sequence, not current revision + 1.
Metadata-only changes preserve that approval's revision; old revisions remain
valid. Retiring and reapproving identical content does not authorize a stale
operation against its earlier approval.

A first pin or an unchanged digest has no precommit replacement render; pull
still prints its result row. Invoking the pull is its consent. To avoid
replacing an approval's content, do not run `image pull` for that reference,
or select it by digest (`repo@sha256:…`), which is an integrity failure if it
ever resolves to different content. That preserves the content, not the record:
once both slots are resolved in a scope, any successful claim there retires the
approvals that hold no role (see [Active image set](#active-image-set)).

`image build` and `image import` work the same way, and are the verbs that
approve the bytes they were asked to publish: they render the old/new digests,
never ask, and approve exactly their own result reference. There is no
`--yes` on any verb; passing it is a usage error.
Declining is done by not running the command. See
[Retained default and staging boundaries](#retained-default-and-staging-boundaries).

#### Project default boot images

Each project keeps its own **default boot image** once it has one, recorded with
its approvals in `image-pins.json`. The host's retained default is only the
*starting choice* when no higher-precedence image source wins. `image set-default`
saves a higher-precedence project-config reference; it does not change either
default record.

A project establishes its default on its first **default-tier** preparation — a
launch, `setup`, or `image pull` — from whichever starting choice it used
(the host's retained digest, or the initial recommendation when the host has
none). It is write-once: a launch, `setup`, or `image set-default` never moves it
afterwards. Only an explicit `image pull` in that project moves it, to the
host's existing retained default, and running that command is the consent.

`image set-default --image REF` writes `image = "REF"` in this project's
host-managed config, so that reference wins over the project default and retained
default at the next selection. It does not establish, adopt, move, or approve a
default. To let the default tier select again, change the project
config's root `image` in `agent-vm config edit`, or remove the whole project
config with `agent-vm config rm`.

- A pull adopts only a host record that **exists**. With none, it re-verifies
  the project's own default and adopts no bookmark, so a launcher upgrade whose
  initial recommendation changed never moves a project default. Its ordinary
  result rows still print full digests, and independently held Boot/Output
  references are still pulled.
- A host record that names the project's own default adopts no bookmark and
  renders no adoption notice. The row still prints the verified digest, and
  independently held references still pull.
- Only the bare ambient default-tier operation establishes or adopts a project
  default. Adoption supersedes unheld D without re-resolving it; a still-held
  previous default is pulled independently. An explicit filter, even equal to
  the default, never establishes or adopts. Outcome preservation and exit status
  follow [Pulling in-use images](#pulling-in-use-images), not an
  invocation-wide promise to keep the previous default on failure.
- An adopting pull says so. `Adopting the host's default boot image
  (<platform>) in this project:` with the old and new digests goes to stderr,
  `==> this project now uses the host's default boot image` goes to stdout
  before the operation's row, and the row reads
  `default=adopted sha256:<old> -> sha256:<new>`.
- To re-verify a project default, make it the ambient selection
  (`AGENT_VM_IMAGE_TAG="$(agent-vm image show | sed -n 's/^Image: //p')" agent-vm
  image pull`); typing it as `--image` only works while it is also the
  ambient selection or a recorded holder.
- A bare `image pull` whose tool configuration cannot be read **fails**
  (status 1) instead of falling through to the default tier, because that fall
  through could establish a default the project never chose:

  ```text
  configured image settings could not be read; image pull does not fall back to the default boot image while the configuration is unreadable, so nothing was acquired or approved; fix it (agent-vm doctor reports what is wrong), set AGENT_VM_IMAGE_TAG to the intended boot reference, or pass --image REF for a recorded in-use reference
  ```

  Two recoveries still work, and each warns once and establishes/adopts
  nothing: `AGENT_VM_IMAGE_TAG` naming the intended boot reference, or
  `--image REF` for a recorded holder. A readable `image` field inside an
  otherwise broken catalog is not membership evidence; an arbitrary `--image`
  value stays refused.

  ```text
  ==> WARNING: configured image settings could not be read; pulling only references proven in use, without establishing or adopting a project default
  ```
- A `setup` whose tool configuration cannot be read still warns and falls back,
  but it does not establish the project's default; the next default-tier use
  with a readable configuration does.
- `agent-vm image show` reports `Source: project default` with
  `File: $HOME/.config/agent-vm/image-pins.json` when the project's own default
  won, and `doctor` prints a `project default:` row.
- Nothing here requires a reset or a migration: a project's first
default-tier use establishes its default from the retained digest it already
followed, so it boots the content it booted before.

See [ADR-0067](../adr/0067-project-default-boot-image.md).

#### Active image set

A project's **active image set** holds its last successfully acquired OCI
launch/setup selection plus the output of its latest successful `image build`
or `image import`. Build and import share one output slot and never claim the
boot role; a later launch of the same mutable reference still boots whatever
content that reference is then approved for. Roles are tracked per Linux
platform; config and project-default bookmarks are separate.

A one-off `--image X` switches the recorded boot selection only after X is
acquired and the authority save succeeds, before SDK create. Later create or
guest-verification failure does not undo that acquisition. Failed acquisition
or save leaves the previous roles. Local-rootfs/disk and `--dockerfile` launch
builds stay unpinned and leave the last OCI roles untouched.

**Unknown is not absent.** A scope's boot role is unresolved until its first
successful launch/setup claim; its output role is unresolved until its first
successful build/import claim. Each first claim resolves that single-holder
slot for the whole project/platform scope. Claiming an old approval as output
does not prove it was not the old boot selection, or vice versa. A pin can be
removed only when both roles are known not to need it. A displaced approval
protected by an unresolved role survives until that role is claimed once in
the scope; it need not itself be that claim's target. A fresh scope used only
for one kind of operation can therefore still accumulate protected approvals.

A successful build/import replaces the output role atomically with its
approval and justified retirement. A command that reports failure preserves
the previous output set, even if cache publication already occurred. Once the
authority rename commits, the command succeeded: failure to report a test
checkpoint or completion notice produces a success warning when possible,
**exit status 0**, and no rollback. Do not retry that warning as a failed
publication. A killed process may provide no status; inspect authority rather
than assume it rolled back. Archive aliases get no role; external build-input
tracking remains deferred (#544/#545).

Retirement removes approval authority, not shared cached bytes. Returning
acquires and validates the selected source cache-first, or resolves its
current registry content on a cache miss. **The old approval is not restored.**
The new acquisition may supply the same digest or different content, including
newer mutable-tag content without a pull. A retained approval still consumes
only its approved child, offline when cached and by child digest after cache loss.

Revisions are opaque **global approval tokens**, allocated from the pin store's
monotonic write sequence, not per-reference replacement counts. A new approval
need not start at 1 or increase by exactly 1; other approvals and metadata saves
can intervene. Equal/equivalent content and role-only saves keep an existing
approval's revision. The global high-water survives retirement. Old stores are
read without migration; the next real save allocates above their highest live
revision and persists the sequence. Sequence exhaustion fails closed.

A pull includes the ambient boot operation and recorded boot/output holders,
without claiming a role, resolving a slot or retiring an approval. A no-role
historical approval is not a pull target merely because it is retained.
Default adoption substitutes H for unheld D; a held D remains a target. Adoption
moves the bookmark; launch/setup subsequently records the newly acquired Boot
choice. An inactive new pull approval is protected by any unresolved role.
Once both slots are resolved, it is known-inactive and can be retired by the
next successful claim in that scope. A pull itself performs no retirement.

Only the two current holders remain immediately after a claim with both roles
resolved. This is not a universal two-record bound: unresolved approvals and
pull-created inactive records can still fill the store. No approval is
evicted to make room and no reset/migration is required.

`image show` reports the ambient next-launch selection, not recorded use.
`image pins` lists this project's approvals and role uncertainty across all
platforms; `doctor` adds a host-platform active-images summary. See
[Inspecting approved images](image-pins.md#inspecting-approved-images).

See [ADR-0068](../adr/0068-active-image-set.md).

#### If an approved image is reported unavailable

An approval names one digest, and a launch reads exactly that digest out of the
cache. Another publication can write the same digest-spelled name — an imported
archive that carries `repo@<digest>` among its own names does — so agent-vm keeps
**content evidence** for every entry it has validated: the first pin a launch
makes from a warm cache, a publication's read-back and an explicit pull all
leave one, and a launch whose digest key no longer holds the approved content
restores that key from it and boots offline.

An approval that carries no content evidence has none until a launch validates
its content again: if something overwrites that digest key before then, nothing
on this host recorded what the key held and it cannot be repaired. The launch
then stops with `the approved image content is not available` and tells you to
fetch the digest or restore the cache; it never falls back to the tag. When the
registry refused a tag selection, it also prints `agent-vm image import --docker
REF --tag REF`: re-importing a local image approves the content Docker holds now
in place of the lost digest.
Reacquiring the approved digest (or moving the cache back) is the only recovery
for that case; afterwards a launch records the evidence and the same overwrite
is repairable.

#### Damaged or reset approvals

A damaged store (wrong schema, unknown field, duplicate key, oversized,
non-UTF-8, symlink, FIFO, unreadable, or a lock that is not a regular file) is
a hard error, never "no approvals yet". OCI launches, setup and updates fail
until it is repaired, because silently re-pinning would authorize content
nobody approved. The damaged bytes are left in place. Recovery: restore the
file from a backup; or, to deliberately **reset approvals**, move
`image-pins.json` aside and leave the cache alone. A reset is per file, so it
drops every project's approvals: the next selection of each reference is a first
selection again, and it re-approves whatever that reference resolves to at that
moment. Never delete approvals to work around a cache problem: cache records
have their own restore/reacquire recovery, and an approval is not cache
evidence.

#### Retained default and staging boundaries

The [retained default](#the-retained-default) keeps its digest-only
storage: `default-image.json` never records a source tag, platform or tool
metadata; `image set-default` writes the project config instead
([ADR-0078](../adr/0078-project-config-writer.md)).
Establishment is per project (see
[Project default boot images](#project-default-boot-images)): an absent host
record is initialized only from the initial recommendation, after successful
acquisition, and an existing record is never moved by a launch, a `setup` or a
project default.

`image build` and `image import` approve exactly the one **result reference**
they name — a build's `--tag`, or an import's `--tag` or its inferred `--docker`
source — at the content they published, for this host's platform, with no
prompt (issue #391), as `image pull` does (ADR-0067). The command
that supplied the bytes is the consent, so a
rebuild or a re-import is immediately what the next launch of that reference
boots. The change is rendered on stderr before it is committed:

```text
Approving the image published as docker.io/library/app:dev (linux/arm64) for this project:
  old: sha256:<full old digest>
  new: sha256:<full new digest>
```

A first approval shows `old: none`. Republishing content that is already
approved — the same digest, or the same verified config and ordered layer diff
IDs under another manifest digest — neither rewrites the approval nor renders an
approval change. Unchanged content renders no digest change and keeps its
approval revision. A build/import can still save role/resolution/retirement
changes and advance the store sequence. Cache aliases never approve content. Both verbs still print their usual completion sentence on
stdout.

Names the archive itself carries are published to the cache but **never**
approved: an alias creates no approval, and it replaces none. That is not a
promise that an earlier approval of the named reference survives — once both
slots are resolved, any successful claim retires an approval that holds no role,
and the alias this import published is then what that reference's next pin
acquires cache-first (a changed valid cache alias can supply different content;
no historical approval is restored). Neither verb moves a retained default or a project default
— the store's own journal recovery, below, is the one exception —
and a default-tier launch keeps booting its own digest (issue #392).

Because approval is part of the operation, both verbs need a usable `HOME` and a
readable approval store, checked before Docker runs and before anything is
published: a damaged store fails the command with nothing built and nothing
imported. A published result that cannot be validated for this host — a
foreign-architecture config, for instance — exits nonzero and says the image was
published to the cache but its approval was not updated, so a launch keeps
booting the content approved for it before. A daemon-only image may not be
available from a registry, so no pull can reach it; the import itself
is the supported way to get it into the cache.

At most 4096 pins, independently 4096 project defaults and 4096 scope records,
share a 4 MiB encoded-file budget, including role, resolution and sequence
metadata. Sources retain the 4096-byte bound. Count and bytes are checked after
justified retirement. No unresolved pin is evicted. A proposed oversized save is
full; an oversized file on disk is damage.

### Inspecting the selected boot image

`agent-vm image show` prints the image a launch in this project would select,
and where it came from, without acquiring or booting anything:

```console
$ agent-vm image show
Image: registry.example/env:dev
Source: AGENT_VM_IMAGE_TAG
```

It accepts no options except `--help`. In particular there is no `--image`:
`image --image REF show` and `image show --image REF` are rejected.

`Image:` is the full selected reference, escaped for the terminal (`\` is
doubled, `"` is escaped, other control and non-ASCII bytes become `\xNN`),
exactly as the selector holds it — never trimmed, resolved or normalized.
`Source:` is one of six fixed labels, and `File:` appears only for the winning
file-backed source, escaped the same way:

| `Source:` | `File:` |
|---|---|
| `AGENT_VM_IMAGE_TAG` | — (not a file) |
| `user config` | `~/.config/agent-vm/config.toml` |
| `project config` | `~/.config/agent-vm/projects/<project-id>/config.toml` |
| `project default` | `$HOME/.config/agent-vm/image-pins.json` |
| `retained default` | `$HOME/.config/agent-vm/default-image.json` |
| `initial recommendation` | — (nothing was read) |

These are the [selection table](#selecting-the-boot-image) rows in the same
order; `AGENT_VM_IMAGE_TAG=""` counts as unset, exactly as for a launch.

A project `dockerfile` selection is the seventh form, because it names the file
rather than a fixed label, and it adds a `Pin:` row — the Dockerfile pin's state
as this command observed it:

```text
$ agent-vm image show
Image: agent-vm.invalid/dockerfile/9f2c…:latest
Source: project config dockerfile /work/app/docker/Dockerfile
File: /home/me/.config/agent-vm/projects/3f9c…/config.toml
Pin: approved sha256:5b1e…
```

`Pin: not checked (overridden)` means an override wins this selection, so no
pin was read; `Pin: not checked` means the command has no selection to check
(`config show`).

`Image:` reports the selected **source**, not the approved guest content. The
digest a launch would actually consume is a separate project approval and is not
printed here.

The command is read-only and offline. It consults no cached image, Docker,
msb, registry, keychain or VM, and creates no record, lock, configuration
directory, cache or runtime state; it needs neither an installed runtime nor
image sources. It therefore makes no claim about whether the selected image
exists, can be downloaded or can boot. When the default tier is the observed
source, the report depends on a healthy pin store and a bounded shared-lock
read — for a project default that is its own record, so a damaged host record
does not affect it; the store's journal defines the host's logical fallback. A
damaged store fails that observation safely while a higher explicit source still
prints.

Failures use the diagnostics selection already has, on stderr with an empty
stdout. An unreadable or invalid configuration is fatal **even when the
environment would win**, and a damaged retained record is fatal only when the
fallback is actually needed: a valid environment/user/project image succeeds
without reading it. `agent-vm doctor` remains the verb that reports such state
without failing early.

Unlike every other output, the two explicit inspection surfaces —
[`image show`](#inspecting-the-selected-boot-image) and
[`image pins`](image-pins.md#inspecting-approved-images) — deliberately reveal what they were
asked for, including private registry names and digests. Their own logs stay
silent, and `doctor`, launch notices, the `AGENT_VM_DEBUG_CONFIG` dump and
acquisition errors keep redacting as before. Log output captured while running a
successful `agent-vm image show` or `agent-vm image pins` can therefore contain a
private registry name; only their stdout does.

### The retained default

The host's **starting choice** for the default row of the precedence table is a
**retained default**: a bookmark you acquired once, kept in the user-scoped file
`$HOME/.config/agent-vm/default-image.json`. A project that already has its own
default does not read it (see
[Project default boot images](#project-default-boot-images)):

```json
{"version":1,"image":"ghcr.io/gregwebs/agent-vm-standard@sha256:04701db70ef6c2c75078ca39a85ce4b4c15b04cacfea47836c2e5d113c4d42de"}
```

It *names exact image content* (a digest, never a moving tag); microsandbox
separately downloads and caches that content. So the default is independent of
the msb cache and of every project: clearing the cache, enabling the shared
cache, changing `AGENT_VM_STATE_DIR` or working in another directory does not
move it. An explicit `image pull` is the only operation that adopts an
existing retained default into an established project's default; `image set-default`
writes the higher-precedence project config instead.
It is deliberately a separate file from `config.toml` — writing a
top-level `image =` there would make the *user config* tier win over the
*project* tier, which is a precedence change, not a bookmark.

The launcher also carries an **initial recommendation** (an immutable
`@sha256:…` reference compiled into the binary; currently the released v0.1.3
multiarch index, and a newer release may change it). How the two interact:

- **Selection is lazy and read-only.** A higher source wins without reading the
  record; `help`, `doctor`, `--help`, `image pull --help` and `setup --help`
  never write one.
- **An absent record uses the launcher's recommendation — but only *acquires*
  it.** The record is written **only after that image was actually acquired**
  (success-before-adoption). If the acquisition fails, nothing is retained: no
  half-written record, no substitute image.
- **A failed first acquisition can still be rescued.** Because a failed attempt
  retains nothing, a later release whose recommendation your host *can* acquire
  (for example after a network failure) becomes your default on its next
  successful launch. Nothing is stranded on bytes your host cannot boot.
- **A retained default is never silently replaced.** A different recommendation,
  a launcher upgrade, a project image, a project default, or a cache loss leaves
  the retained digest alone. Automatic initialization is insert-if-absent and
  only ever writes the recommendation, under the host lock, so concurrent first
  launches cannot overwrite each other. Only an explicit `image pull` moves a
  project default to it; `image set-default` writes the higher-precedence project
  config instead.
- **The digest is also a project approval.** The default tier participates in
  the same [project-scoped approval](#project-scoped-approval-of-oci-image-content)
  as every other source: once pinned, a launch consumes the approved child and
  makes no registry contact. The record still holds only the digest (#392), so a
  pull reacquires it rather than following a tag. The project's own default is
  recorded beside that approval, in the same file and the same save.
- **The digest must resolve.** A retained digest whose content is unavailable
  (registry gone, content deleted) fails the launch with the same error a
  user-typed reference would; it is not silently redirected to another image.
  Restore network access and retry.

`image pull` acquires *the selected reference* again; it is **not** a change
of the default's identity, except for the one documented move: in a project that
already has its own default, it adopts an existing host record (see
[Project default boot images](#project-default-boot-images)). `image pull
--image REF` reacquires `REF`, approves it for this project, and establishes
nothing. Use `--image`/`AGENT_VM_IMAGE_TAG`/config `image` to boot a different
image for one session, or to point a fresh host at another one. A pull does
not boot a guest, so neither a running guest nor project state is touched; it
checks the reference's current manifest and reuses unchanged layers.

**Mutable tags vs. digests.** A mutable tag (`:latest`) names *whatever the
registry serves now*: after a cache loss a `:latest` launch may fetch different
bytes than before. A digest names exact content. That is why the retained record
and the initial recommendation are digest-pinned, and why the launcher never
polls a tag: a launch makes no registry contact beyond acquiring what an
[approval](#project-scoped-approval-of-oci-image-content) already names, and
checking for movement is the explicit `agent-vm image pull` operation's job.

**Observing and recovering.** `agent-vm doctor` prints a `default:` row with a
fixed label — `retained default` or `not selected; initial recommendation` — and
the record path, plus a `project default:` row (`established`, `not established`
or an error) and the project path; it never prints either reference itself. The default tier is host state (an
untrusted, user-writable file whose reference may name a private registry), so
notices, `agent-vm doctor`, the opt-in `AGENT_VM_DEBUG_CONFIG` dump and
acquisition errors name `the default boot image` and redact its reference rather
than echoing it. Your own `--image`/`AGENT_VM_IMAGE_TAG`/config `image` values
are unaffected: they are your inputs, and they are still shown. The deliberate exceptions are the two explicit inspection surfaces,
[`agent-vm image show`](#inspecting-the-selected-boot-image) and
[`agent-vm image pins`](image-pins.md#inspecting-approved-images), which print what you asked
for. Both are strictly observational — they create nothing. If the record is
corrupt, unreadable (a symlink, FIFO, directory, oversized or non-UTF-8 file)
or names a non-digest reference, every verb that needs the default fails and
names the escaped path with a fixed reason; nothing is auto-reset. To recover,
restore the intended digest record from backup, or deliberately move the file
aside to reinitialize from the current recommendation. That is separate from a
damaged [pin store](#damaged-or-reset-approvals), which needs its own repair or
deliberate reset.

### Setting this project's boot image

```sh
agent-vm image set-default --image ghcr.io/owner/standard:release-2
```

`--image REF` is required and accepts an OCI tag or digest, not a local path.
The target is explicit: environment/config launch images, an image option outside
this subcommand, a broken catalog, and the current recommendation do not choose
it. The command acquires and validates `REF`, then saves it as the root `image`
in this project's host-managed config:

```text
$HOME/.config/agent-vm/projects/<project-id>/config.toml
```

If that file is absent, the command creates it with `image = "REF"` and an
explicit `[[sources]]` `home` seed. An existing file keeps every original byte
outside the root `image` edit, including comments and line endings; an existing
zero-byte file receives no final newline. The reference therefore wins
at the project-config position in [selection precedence](#selecting-the-boot-image),
ahead of both default records. It affects this project only; it does not write
`default-image.json`, establish or move a project default, or change another
project. A project that declares `dockerfile` is refused before anything is
acquired or written: its selection is a build, and one slot cannot name both.

The order is deliberately:

```text
verified config preflight → acquire and validate REF → approval comparison
                         → snapshot → narrow config edit → compare-and-publish
```

The command validates and acquires but does **not** approve anything. Overrides
and approvals remain unchanged. A saved mutable tag is a reference, not a promise
that the next launch uses the child acquired here: a tag, approval, or config can
change before that launch. The launch banner prints the selected *reference*, not
the digest that boots: where an approval exists for that reference, the approved
child is what runs. If an existing approval for that reference names a
different child, the command exits 1 without saving. Re-resolve and approve the
**held reference** with `agent-vm image pull --image REF` only when that reference
is already in use by this project; otherwise, or to roll back after reacquiring,
use `image set-default` with the intended immutable digest reference
(`repo@sha256:…`). A digest does not bypass OCI authority. On success it prints:

```text
Project boot image reference saved to the project config at <path>. Overrides and approvals are unchanged.
```

A newly supplied `ALIAS:image` is refused by the argument parser (status 2),
before acquisition or a write, because that spelling would be a sourced-config
selection in the project file rather than the intended OCI reference. Runtime
refusals — acquisition, approval mismatch, or a typed save conflict — exit 1.
The parser never echoes the rejected `ALIAS:image`; runtime diagnostics redact
stored/default references except on the explicit `image show` and `image pins`
inspection surfaces. The value-free advice is:

```text
set-default saves image = "REF" in the project config, where <alias>:image selects a sourced file's image instead of naming one; spell an OCI image tagged "image" with its registry (for example docker.io/library/NAME:image)
```

Use a registry-qualified image tag such as `docker.io/library/NAME:image` when
that is the intended OCI reference.

The write is narrow, not a config repair tool. An unreadable, unsafe, oversized,
invalid-UTF-8, invalid-TOML, duplicate-key, non-string-root-image, or
mis-scoped-image config can make the command refuse without writing. A valid TOML
file with another schema/source/approval error can receive the edit, but that
successful write does not promise that the catalog loads. `agent-vm image show`
then reports the project-config reference if it wins; `agent-vm doctor` diagnoses
the config independently and may still exit non-zero.

A concurrent change makes the save refuse rather than overwrite the other edit.
Review the current project config, then repeat the command against the intended
root `image`; a typed conflict writes nothing. The command does not boot or
replace a VM, and no old image is deleted. See
[ADR-0078](../adr/0078-project-config-writer.md).

### Customizing the image

Build user-owned software with an ordinary Dockerfile, then explicitly select it.
Directory names never activate composition; see the agent-vm-images
[examples](https://github.com/gregwebs/agent-vm-images/tree/main/examples/layers).

Extend the released Debian-based standard image, or clone the independent
[image sources](https://github.com/gregwebs/agent-vm-images) and build the
tool-free base locally with an ordinary `FROM`. Source build/version maintenance
instructions belong there; installed agent-vm needs neither that checkout nor
its contributor submodule. The examples need Debian/apt/Node facilities, not just
the minimal boot contract.

#### Explicit builds and archive import

`agent-vm build` is not a verb: builds go through `agent-vm image build`, whose
completion notice goes to stdout. A configured tool may be named `build`, and
`agent-vm build …` then launches it; `image` is a reserved tool name.

```text
Dockerfile/context → image build → completed anonymous OCI archive
Docker daemon image / archive → image import ────────────────┘
                                          ↓ native cache import
                                      result reference
                                          ↓ agent-vm --image REF shell
                                       guest execution

image import (only after publication) → the same selection `image show` reports
                                      → completion guidance (read-only; no write,
                                        adopt, configuration or boot)
```

```sh
agent-vm image build --tag my-image:dev --builder native-oci .
agent-vm --image my-image:dev shell my-program
```

The bounded option surface is:

```text
agent-vm image build --tag REF [-f|--file DOCKERFILE]
  [--build-arg KEY[=VALUE]]... [--build-context NAME=PATH]...
  [--target STAGE] [--builder NAME] [--pull] [--no-cache]
  [--progress MODE] [CONTEXT]
```

`--tag`/`-t` is required: a mutable OCI reference, not a digest or local path.
Bare names use native `latest` semantics. Context defaults to `.`; file/context
paths remain relative to the caller, and build arguments are verbatim argv
values (including spaces, empty values and bare keys). Docker owns `FROM`,
multistage semantics and caching. No `BASE_IMAGE` is injected; supplying that
build argument is an ordinary user Dockerfile choice. Platform is always host
Linux architecture, with one anonymous OCI output and attestations disabled.
Unsupported buildx flags, including `--platform`, `--output`, `--load` and
`--push`, are usage errors; use an external build for other controls.

`--build-context NAME=PATH` gives the Dockerfile a named context to read with
`FROM NAME`, `COPY --from=NAME` or `RUN --mount=from=NAME` — typically a local
directory, such as a binary you cross-compiled on the host:
`--build-context helper-bin=./out/linux-arm64`. Repeat it for more. A value
with no `=`, or an empty NAME or PATH, is a usage error; every accepted value
reaches Docker byte for byte, with no trimming. A value that begins with `-`
must use the attached spelling (`--build-context=-name=path`): written
separately (`--build-context -name=path`) the option parser reads it as a flag
and rejects the line. Docker owns the rest: NAME is an image-style name it
normalizes, PATH may also be `docker-image://`, `oci-layout://` or a Git/HTTPS
URL, and a relative PATH is resolved from your current directory. agent-vm
forwards every pair and never drops one, but it does not read the Dockerfile:
Docker rejects a missing or non-directory **local** PATH, yet silently ignores a
context no instruction names, and a repeated NAME keeps its last value. Whether
a given builder or Dockerfile frontend can read a named context is Docker's own
capability negotiation; if Docker reports a failure there — an unsupported
frontend included — agent-vm surfaces it and imports nothing.

One inherited diagnostic rule in this section: a parse error on a command line
that also carries a scrub witness (`secret`, `image import`) keeps that
routine's value-free text and status, instead of the flag's own message.

An OCI-capable builder is required. Classic Docker image-store drivers may
reject OCI export. An isolated `docker-container` builder can export OCI but
may not see daemon-only local `FROM` tags. Select your builder explicitly;
agent-vm never creates/changes one, transports parents, pushes or retries a
failed build. Import a finished daemon image in one command; Docker
`image save` must succeed before anything is imported:

```sh
agent-vm image import --docker my-image:dev        # result reference = source
agent-vm image import --docker my-image:dev --tag my-renamed:dev
```

`--tag` is optional **only** with `--docker`: the source then supplies the
result reference, so the common case needs one flag. An explicit `--tag` (also
`-t`) still overrides it. Both routes cross the same parser, so an inferred
reference is exactly as strict as a typed one: a mutable OCI reference, no
digest and no local path. Docker's own source grammar is wider (a digest, an ID
or a path-like name is a valid thing to save), so a source that cannot also be
a destination needs an explicit `--tag`; agent-vm never rewrites it into
`latest`. An archive always needs `--tag`.

For the standard release, first download/authenticate the exact native v0.1.3
archive using the [image owner's public release instructions](https://github.com/gregwebs/agent-vm-images/blob/main/docs/standard-image-releases.md).
Then, for example on arm64:

```sh
agent-vm image import --input agent-vm-standard-v0.1.3-linux-arm64.oci.tar --tag my-standard:0.1.3
agent-vm --image my-standard:0.1.3 shell bash -c 'pi --version'
```

Import does not adopt a default selection. There is no automatic archive download
or fallback. A finished archive works with no Docker on PATH:

```sh
agent-vm image import --input image.tar --tag my-image:dev
agent-vm --image my-image:dev shell my-program
```

Build and import publish into the same resolved native cache launch reads,
including a persisted shared redirect or `MSB_CONFIG_PATH`. The result is not
tagged in the Docker store and may not appear in `msb image ls` until first
launch persists cached metadata.

The import publishes `--tag` **and** any names the archive itself carries —
Docker-save `RepoTags` (so `--docker SOURCE` also leaves `SOURCE` in agent-vm's
cache) and OCI `ref.name` annotations — for every image in a multi-image archive;
`--tag` names the first image. The loader commits these references one at a time.
Export/save must succeed before ingestion; if ingestion then fails, `--tag` is
restored to what it named before (or removed if new), but an archive-supplied
name may already have changed. Native blobs can remain after failed ingestion.
Rollback failure is reported with the import error. Process termination
mid-import is not covered. Two concurrent `image build`/`image import` runs do
serialize where it matters — each takes the cache's exclusive publication
barrier — but a direct SDK client or an older binary that takes no barrier is
not serialized, and a rollback can revert that writer's commit.

An approval this binary establishes carries content evidence for its digest, so a
digest key an archive later overwrites is repaired from it on the next launch; an
approval that carries none cannot repair that overwrite. See
[If an approved image is reported unavailable](#if-an-approved-image-is-reported-unavailable).

Build prints the `--image` value to launch with on stdout. Import prints the
same sentence unless the configuration already selects exactly the reference it
just published: then there is nothing to launch differently, so it prints
nothing. When a *different* image is explicitly configured — environment, user
config or project config — import adds one line suggesting
`agent-vm image show` to see the current selection. It never prints that
selected reference, its source or its file, and a broken configuration or an
invalid override cannot fail a completed import: the selection is then unknown,
which behaves like "a different image configured" (guidance plus the hint). A
retained or recommended fallback is not a configured image, so it gets only the
launch sentence.

Errors, Docker's progress and the approval change go to stderr; stdout keeps the
single completion sentence. Usage errors from `image import` do not echo
rejected values. A reference printed as completion guidance to paste back is a
shell word: a plain one prints unchanged, and one holding non-ASCII or control
bytes uses `$'…'` escapes that leave the reference unchanged. Those escapes are
read only by bash and zsh, so such a notice says `(quoted for bash or zsh)`. The
approval render is not such a word: it is display text on stderr, escaped for
the terminal (a control byte renders as `\x1b`) and deliberately not pasteable.

A registry acquisition failure for an explicit mutable tag prints an import
hint and retains the registry error chain. It does not prove the image exists
in Docker. Digests and the redacted default image get no hint; no launch runs
Docker or imports automatically, except the explicit
[launch build](#launch-builds---dockerfile).

Neither verb writes configuration or a retained default, adopts a default,
boots a guest or installs runtime tools. Each records exactly one approval, for
its own result reference in the invoking project, after the publication succeeds — nothing else
outside the cache (#391). The one documented exception is the store's own
journal recovery: any explicit image write, this one included, first completes a
retained-default intent an interrupted run left behind (#390), which restores or
removes `default-image.json` and clears the intent; neither verb ever *adopts* a
new default. See
[Retained default and staging boundaries](#retained-default-and-staging-boundaries).
Build does not consult image selection at all. Import observes it — read-only,
with the same selector and environment rule as `image show` — once, after the
native publication succeeds, and only to decide that guidance. The observation
is a snapshot: a later config edit or launch decides what actually boots.

Both verbs therefore need a usable `HOME`: it is checked, together with the
approval store, before Docker runs. A published result that cannot be validated
for this host's platform — a foreign-architecture image in the archive, for
instance — is published to the cache but not approved, and the command exits 1
saying so.
Successful import is **not** proof of the boot image contract;
`shell`/`setup` diagnose unusable software.

Allow space for the completed staged archive under private `MSB_HOME/tmp`,
native import staging, materialized content and Docker's own builder cache.
Ordinary return paths clean only this invocation's staging; interruption may
leave staging, but never imports before exporter success.

Host builds are **not credential-shielded guest execution**: trust the
Dockerfile, the context and the local directories you name with
`--build-context` (BuildKit may upload a named local context's contents to the
builder you select, as it may the main context), and the builder. Docker
inherits ordinary host environment, credentials and stdin; agent-vm does not
invoke runtime credential capture or provisioning. Avoid sensitive build CLI
values: build's ordinary clap usage errors can echo rejected values, and the
general scrub does not cover an ordinary `image build` line that carries no
scrub witness; only import, and the witness cases named above, get value-free
parse errors.

#### Launch builds (`--dockerfile`)

When you are iterating on a Dockerfile, skip the separate build step: a launch
build does both in one command.

```sh
agent-vm --dockerfile ./Dockerfile shell
agent-vm --memory 16 --dockerfile path/to/Dockerfile -- cargo build
```

It is a launch option, so it goes before the tool verb or the runner, exactly
like `--image`. The build context is the Dockerfile's own directory (`./` for a
Dockerfile in the current directory), and both paths are resolved relative to
your current directory. There is no separate context argument.

This is the one launch that runs Docker (ADR-0061, ADR-0071). Every launch
build builds, and agent-vm computes no source hash to skip work: Docker's own
BuildKit cache decides what is rebuilt. Docker first reports the built image's
digest without writing an image anywhere. If agent-vm's image cache already holds
that exact content for this Dockerfile, the launch boots it without re-sending
the image. Otherwise Docker exports the image and it is published into agent-vm's
own image cache under an internal name, `agent-vm.invalid/dockerfile/<sha256 of
the Dockerfile's canonical path>:latest`. Either way this launch boots exactly
the content it just built, not whatever that name holds later. A build that
changed shows Docker's progress twice: the digest run, then the export.

A typed launch build writes no `image-pins.json` entry and prompts for nothing:
typing the flag is the consent to build and boot that result, so there is no
approval to review and no `--yes`. The project config's `dockerfile` is the only
second trigger, and it *is* pinned (below). There is still no
`AGENT_VM_DOCKERFILE` and no catalog field, so a repository, a tool declaration
or an environment variable you inherit can never start an unrequested build.

`--dockerfile` and `--image` cannot be combined: that argv is a usage error
(status 2). `AGENT_VM_IMAGE_TAG`, a user or project config `image`, and the
default boot image are ignored rather than conflicting, since `--dockerfile`
outranks every one of them. `setup` does not accept the typed flag; it builds a
project config `dockerfile` of its own instead.

Docker's own progress and its build output go to **stderr**, and the launcher's
stdout is untouched, so `agent-vm --dockerfile F run build >out.log` keeps
`out.log` free of build chatter. Docker's stdin is `/dev/null`, which leaves your
own input for the guest — `echo hi | agent-vm --dockerfile F -- cat -` still
feeds `cat` on the guest side.

A failed build or a failed publication is the launcher's own failure, never a
guest exit status: a direct command exits **125** and a tool launch exits 1,
regardless of Docker's own exit code. Because the build runs before the session
provisions state, a failed build leaves no session directory behind — with one
exception it inherits from the mount layer: a `:fork` mount seeds its
project-scoped copy during mount preparation, which runs first, so a failed
build can leave that copy behind.

What a launch build deliberately cannot do:

- **No build options.** No `--build-arg`, `--build-context`, `--target`,
  `--builder`, `--no-cache`, `--progress` or `--pull`; use
  `agent-vm image build` (which accepts them) plus `--image`, or an ordinary
  `docker buildx build` you run yourself. Docker still honours `BUILDX_BUILDER`
  and `DOCKER_HOST` from your environment, so a builder
  chosen that way applies to every launch build you run.
- **No reusable name and no pruning.** Superseded launch-build content stays in
  the cache, exactly as `image build` output does; only the current digest of a
  given Dockerfile is booted. Use `image build --tag` for content you want to
  keep, share or prune deliberately.
- **Never pulled by name.** If the built content is missing from the cache when
  this launch reaches the guest, the launch fails instead of pulling: agent-vm
  never contacts `agent-vm.invalid`, on this host or anywhere else. (Your
  Dockerfile's own `FROM` images are a separate matter — Docker pulls those as
  usual during the build.)
- **No `-` Dockerfile.** Stdin is `/dev/null` by design, so `--dockerfile -` is
  not a way to pipe a Dockerfile in; pass a file.

A Dockerfile in `$HOME` makes your whole home directory the build context, and a
remote builder would receive it — with a `COPY . .` line, so would the image. Keep
the Dockerfile in a project directory. A launch build runs Docker before
credentials are resolved, so a missing credential is reported after the build.
The build is also **not** credential-shielded guest execution: Docker inherits
ordinary host environment and credentials, so trust the Dockerfile and its
context exactly as you would for `image build`.

#### The project config `dockerfile`

A project can declare its own launch build in its host-managed config:

```toml
# ~/.config/agent-vm/projects/<project-id>/config.toml
dockerfile = "docker/Dockerfile"
```

Nothing else in the config may declare it: it is refused in the user config, in
every config source and in the compiled-in catalog, and it cannot be combined
with a root `image` (one slot, two answers). A mount or egress set may not be
named `dockerfile` either — that name is reserved to the root key; rename the
set.

**Which file.** The path obeys the [source](configuration.md#sources) route rules:
`~/` expands; a relative spelling is anchored at this project's root and must
stay inside the checkout, while a file outside it needs an absolute or `~/`
spelling; no trailing `/`, `/.` or `/..`; the final component may not be a
symbolic link (a link in the route is followed); the file must be regular
UTF-8 text, at most 1 MiB, and (inside a checkout) not hard-linked. Every
declared pinned file — the Dockerfile plus each declared source, `trust = true`
and `trust = false` alike — shares a 4 MiB budget. A missing, unreadable or refused Dockerfile makes the project
config fail to load for *every* command that loads it: there is no fallback
image. `config edit` still saves such a file and reports it as unloadable.

**The Dockerfile pin.** The file's exact bytes are a pin in the same store as
[source pins](configuration.md#reviewing-a-source-whose-digest-needs-approval),
recorded under the alias `:dockerfile`. A changed or never-approved file stops a
launch exactly as a changed `trust = false` source does: a foreground direct or
tool launch shows the review and asks; you can also review and approve it
without launching:

```sh
agent-vm config diff :dockerfile
# One --expect per declared pin: the Dockerfile-only form is
agent-vm config approve --expect :dockerfile=sha256:HEX
# and a project with pinned sources too needs each of them named as well.
```

`config diff` includes `:dockerfile` with or without naming it, even when a
`--image` override would win the next launch; `config diff :dockerfile` reviews
it alone. `config approve --expect` must name `:dockerfile` exactly once, like
every declared pinned source, and the alias keeps a source named `dockerfile`
distinct from it. Approving the Dockerfile approves no source and vice versa:
each consent stands only for its own file. Reverting the file to an approved
version needs no review — the launch stages that version and marks it active
again. Neither `setup` nor bare `image pull` ever prompts: `setup` refuses a
pending pin, while a bare pull does not read the Dockerfile pin at all — it
reports `launch build: nothing to pull` and refreshes only the held references.

A pin approves *this file's bytes and nothing else*: the build context's contents,
`.dockerignore` and the `FROM` images are **not** approved, so a branch can still
change the image through them. Docker is handed a private copy of the approved
bytes as `-f`, with the Dockerfile's directory as the working directory and
context `.`; a later rewrite of the original path cannot change what is built.
One consequence: Docker looks for `<name>.dockerignore` beside the `-f` file it
is given, so a per-Dockerfile `docker/Dockerfile.dockerignore` is **not** found.
Put the ignore rules in the context root's `.dockerignore`, which does apply.
The review transcript and the stored snapshot are the exact Dockerfile text, so
they are not a secret-safe view (ADR-0077 D4): never put a secret in the
Dockerfile.

**Overrides.** `--image`, `AGENT_VM_IMAGE_TAG` and a typed `--dockerfile` all
win, and none of them reads or changes the Dockerfile pin. A typed
`--dockerfile` with a typed `--image` is still a usage error.

**Every command that observes it.**

| command | behaviour |
|---|---|
| launch | every launch builds the approved bytes and needs a working Docker; `==> Building project config dockerfile <path> (context <dir>)` precedes the boot |
| `setup` | builds and verifies the selection like any other image (`--no-verify` skips only the guest); a pending pin refuses, and a config that failed to load while declaring one refuses instead of falling back |
| `image pull` | bare: prints `launch build: nothing to pull` and refreshes the held references; `--image REF` filters rather than selecting a build |
| `image show`, `doctor` | report `project config dockerfile <path>` and a `Pin:` row (`Pin: approved sha256:…`, `Pin: pending …`, or `not checked` for an override) |
| `config show` | reports the Dockerfile and its pin read-only; it never reads the *Dockerfile* pin store and prints `Pin: not checked` (source approvals it does read) |
| `image set-default` | refuses a project that declares `dockerfile`, before acquiring anything |

**If you downgrade.** `pins.json` is schema v2 and records a purpose per file. A
binary older than this release rejects the store as newer and fails closed. To
recover an old client, run `agent-vm config rm` with a v2-capable binary: that
removes this project's config plus **both** its source and Dockerfile approvals.
An old binary's `config rm` leaves the config, the manifest and the snapshots
untouched.

**Accepted limits.** A Docker build runs as the host process, and the host user
is responsible for securing their own Docker setup. agent-vm's guarantee ends at
the inputs it hands over: the staged approved copy as `-f`, the held context as
the child's working directory and the staged `--metadata-file`. Which `docker`
runs, its config, credential helpers, plugins, builder, buildx state, the native
image cache and the opt-in shared msb cache are used exactly as on any other
launch build and are not checked (gap G1). After agent-vm's last staging
check, the native importer reopens the staged archive by pathname, including
while it waits for the image-cache publication lock; that window is a known gap
tracked in [gregwebs/agent-vm#851](https://github.com/gregwebs/agent-vm/issues/851)
(G2). And agent-vm's state directory must not be an alias of the checkout or the
build context: it refuses a state route that passes through either, or one under
a Linux bind mount of either's subdirectory, but it cannot detect a FUSE,
NFS/SMB-loopback or overlay re-export of one (G3). Because **every enclosing git
worktree** counts as the checkout, a worktree at `$HOME/.git` makes a state
directory under `$HOME` refuse; set `AGENT_VM_STATE_DIR` outside it. The rows that
need a privileged real-mount host — the excluded topology, a real firmlink
fixture and an injected ACL API failure — are owned by the `s1-docker` CI job
(G4); see
[ADR-0087](../adr/0087-project-config-dockerfile-pin.md#accepted-gaps).

A Dockerfile in `$HOME` makes the whole home directory the build context. Keep it
in a project directory.

## Boot image contract

Any image selected for a session (via `--image`, a config `image`, or
the default) must satisfy this contract. agent-vm **never** installs software,
substitutes another image, or runs the guest command on the host, so a breach is
a launch failure naming the image and the missing piece.

**Required:**

1. A Linux image for the host's architecture (arm64 on Apple Silicon) whose
   binaries execute there.
2. **Bash on the image's `PATH`.** Every launch runs `bash -c` with a small
   prelude: it strips IPv6 nameservers from `/etc/resolv.conf`, runs executable
   `/opt/agent-vm/seed.d/*` hooks and the supplied
   `/opt/agent-vm/seed-claude-plugins.sh` entry point when present, and sources
   the project's `.agent-vm.runtime.sh`. For a direct command with piped input
   the prelude runs with stdin at `/dev/null`; the program is the only command
   that sees the stream. Any bash that can run that prelude will do — no
   minimum version is required. The real acquired image OCI `PATH` is
   preserved, in order, on first and warm launches; the launcher's fallback
   (`/usr/local/bin:/usr/bin:/usr/sbin:/bin`) applies **only** when the image
   declares no `PATH` at all, never merely because a cold launch had no cached
   metadata. This is the per-exec *starting* `PATH`: microsandbox's agentd
   prefixes its own `/.msb/scripts` directory only when that directory is absent
   as a `:`-segment; otherwise it leaves the supplied value unchanged, and
   existing values, order and duplicates are always preserved (an image `PATH`
   without that segment therefore starts as `/.msb/scripts:<image PATH>`).
   Runtime hooks run next and can change `PATH`.
3. The selected tool's external `command` executable at its configured pathname,
   or resolvable on the final hook-modified `PATH`, and executable by the guest
   user — by default the host numeric `uid:gid` (not root, not an image account),
   so install world-readable/executable.
4. A runtime-initializable filesystem: regular `/etc/passwd` and `/etc/group`
   (default mode appends the guest identity; boot fails with
   `cannot append to '/etc/passwd'` otherwise), and root-mode dotfile links live
   under `/root`.

**Not required:** Debian, a package manager, a particular install prefix, a
fixed image account, agentd installed in the image, or
`/etc/agent-vm-image-version`.

**Behaviour to know:** microsandbox's agentd is PID 1, so the image's
`ENTRYPOINT`/`CMD` never run. Default mode overrides the image `USER`; `--root`
consistently runs uid:gid 0:0 in the sandbox bind mapping and each exec. In
default mode `$HOME` is your host home path, backed by `<state>/home`, which
**hides** whatever the image put there. Under `--root`, HOME=/root and
USER/LOGNAME=root even if the OCI `USER` or `ENV HOME` conflict; plain root HOME
files stay ephemeral while declared/config links target persistent state. TLS:
agentd adds the session CA to the system bundle
(`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt` or
`/etc/ssl/cert.pem`) and sets `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/
`CURL_CA_BUNDLE`/`NODE_EXTRA_CA_CERTS`. Client-side constraints are in
[TLS client requirements](egress.md#tls-client-requirements).

**Optional integrations** (inert when absent, ordinary image content — not
lineage/ABI/migration promises): executable `seed.d` hooks, the supplied
`/opt/agent-vm/seed-claude-plugins.sh` entry point, and the Chrome capability
marker/wrapper.

**Failures:** a missing/unrunnable Bash yields an image-contract diagnostic; a
missing selected program prints a contract message and exits **127**. There is
never an install, a fallback image, or host execution. The guarded program is
the launched tool's own `command`: for `agent-vm shell -- <cmd>` that is the
interactive shell itself, while `<cmd>` is that shell's payload, so a missing
payload command is bash's own **127**, not this contract's.

Minimal example:

```dockerfile
FROM alpine:3.22
RUN apk add --no-cache bash
COPY --chmod=0755 my-program /usr/local/bin/my-program
```

Build and launch on a macOS checkout:

```sh
agent-vm image build --tag my-image:dev --builder native-oci .
agent-vm --image my-image:dev shell
```

Or push to a registry and use its reference directly with `--image`.
