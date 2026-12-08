# ADR-0087: A project config `dockerfile`, approved by a content pin

## Status

Accepted for [#846](https://github.com/gregwebs/agent-vm/issues/846). Release:
**0.8.22**. Amends [ADR-0061](0061-explicit-launch-builds.md) (Decision 1 and its
rejected "config key" alternative, Decision 6, Decision 13),
[ADR-0035](0035-consume-user-owned-boot-images.md)'s "only a typed flag builds"
promise, and [ADR-0077](0077-pinned-config-sources.md) (the source pin store now
holds more than config sources).

The gaps in [Accepted gaps](#accepted-gaps) are accepted, not closed: host Docker
setup is the host user's responsibility and is not checked (G1); the importer's
pathname reopen of the staged archive is tracked in
[#851](https://github.com/gregwebs/agent-vm/issues/851) (G2); a non-bind
filesystem alias of the checkout used as agent-vm's state root is not detected
(G3); and the rows that need a privileged real-mount host are the `s1-docker`
job's (G4).

## Context

ADR-0061 refused a config key for launch builds because a repository-supplied
`.agent-vm/config.toml` would recreate the implicit build ADR-0035 removed.
[ADR-0073](0073-host-managed-project-config.md) has since moved the project
config to a host-managed store the repository cannot write. What a repository
still controls is the Dockerfile itself — the same shape of risk ADR-0077
already closes for `trust = false` sources with a content pin.

## Decision

1. **Project config only.** The project config's root `dockerfile = "PATH"` (a
   path string, nothing else) declares a **launch build**. The user config and
   config sources cannot declare it; build options stay deferred as in ADR-0061.
2. **Selection slot.** It occupies the project `image` slot: declaring both is a
   static refusal. A typed `--dockerfile` still outranks everything; a typed
   `--image` or `AGENT_VM_IMAGE_TAG` overrides it for that launch without
   building.
3. **Dockerfile pin.** The file's exact bytes are pinned in the **source pin
   store** under the alias `:dockerfile` (no source name can collide), wherever
   the file lives — no `trust = true` exemption. Review and approval are the
   sources' own: the foreground launch prompt, `config diff`,
   `config approve --expect :dockerfile=sha256:HEX`; an unattended launch with a
   pending pin refuses. Returning to a previously approved digest needs no review.
4. **The pin covers the Dockerfile's bytes only** — not the build context,
   `.dockerignore`, or `FROM` images (ADR-0077: a pin approves a buffer, not
   other repository files; ADR-0061 rejected hashing the context).
5. **The approved bytes are built.** The launch writes the approved buffer to a
   private temporary file and passes it to Docker as `-f`, with the original
   parent directory as context, so a swap after the check cannot build
   unapproved content. Docker's per-Dockerfile `<name>.dockerignore` is
   therefore not found; the context-root `.dockerignore` still applies.
6. **Path rules are ADR-0077's.** A relative spelling stays in the checkout; an
   outside file needs an absolute or `~/` spelling; no final-component symlink is
   followed; the bytes are charged to the shared source budget.
7. **Checked only when selected.** The pin is read and enforced only when the
   config `dockerfile` wins selection; an overriding launch boots regardless,
   while `config diff` still reports the pending change.
8. **Every launch builds**, through the existing launch-build pipeline
   (ADR-0061, ADR-0071). The result is never **image pinned**: the Dockerfile
   pin is the consent.
9. **Other commands.** `setup` runs the launch build and verifies it (a typed
   `--dockerfile` on `setup` stays rejected). A bare `image pull` reports the
   ambient operation as "launch build: nothing to pull", never falls through to
   the default tier, and never establishes or moves the project default.
   `image show` prints `Source: project config dockerfile <path>` with the pin
   state, and `doctor` adds a matching row; neither runs Docker.
10. **A missing or unreadable file** makes the project config fail to load, like
    a missing trusted source; there is no fallback image.

## Considered options

- **Keep ADR-0061's refusal.** Its premise — a repository writes the project
  config — no longer holds since ADR-0073.
- **Pin the build context too.** Rejected for ADR-0061's reason: a second, weaker
  identity than BuildKit's own cache.
- **Skip the build while the approved digest has a cached result.** Faster, but
  silently stale after a context change.
- **Let Docker read the original path.** Leaves a check-to-build swap window.
- **Reserve `dockerfile` as a source name.** Breaks existing configs that use it.
- **Refuse every launch while the pin is pending.** Blocks the override that
  sidesteps an unreviewed change, for no safety gain.
- **A separate Dockerfile approval store.** A second review surface, lock set and
  consent semantics for the same kind of approval.

## Consequences

- Every launch in such a project needs a working Docker and pays the
  launch-build probe.
- A branch can still change the image without review through the build context
  or a moved `FROM` tag; USAGE documents this.
- "Only a typed flag builds" becomes "only a typed flag or an approved project
  Dockerfile builds"; nothing a repository, an environment variable or the user
  config declares can start a build.

## Accepted gaps

Admission rests on a held directory descriptor and `fchdir`, a private staging
leaf, and a `-f` file holding exactly the approved bytes; S1 measures the last of
those on both supported hosts. Each gap says what is proved, what is not, and
who owns the remainder.

- **G1. What Docker does with the approved inputs is the host's setup.** Proved:
the build receives a private copy of the approved bytes as `-f`, the held
context directory as its working directory and the staged `--metadata-file`, and
the original Dockerfile path is never re-read. Not proved, and not agent-vm's to
prove: which `docker` and builder run, its config, credential helpers, plugins,
buildx state, native cache and the opt-in shared msb cache. The host user owns
securing those.
- **G2. The importer reopens the staged archive by pathname.** Proved: the
archive is opened no-follow, non-blocking, relative to the revalidated leaf, and
checked for regular type, owner and held identity. Not proved: that the name
still holds those bytes when the importer reads it, so the window between
agent-vm's last staging check and the import — including the wait for the
image-cache publication lock — is a byte-substitution window.
[#851](https://github.com/gregwebs/agent-vm/issues/851) owns it.
- **G3. A non-bind alias of the checkout as the state root is not detected.**
Proved: a state route through the checkout or the build context, or under a
Linux bind mount of one, is refused. Not proved: a FUSE, NFS/SMB-loopback or
overlay re-export of either is recognised as the same directory; the refusal is
by measured identity and mount position, and those re-exports can hide both.
- **G4. Real mount topologies are exercised only where a host permits them.**
Proved: the admission decision is total over measured mount facts, pinned by unit
rows over mounted, nested-on-another-device and unrelated-root mounts; S1 measures
byte identity on macOS (colima) and Linux (docker-ce), where the displaced
context's sentinel never reaches the image. Not proved here: the same rows inside
a real `unshare -m` bind topology; a case-equivalent or firmlink spelling of an
excluded root, where the fixture covers only the exact spellings the mapping
compares; and an injected `acl_get_entry`/`acl_get_perm_np` failure (both fatal
branches are reachable and read, but the binding has no seam). The `s1-docker`
CI job owns the real-mount rows and records the client and daemon it ran; the
development container is unprivileged.
[#853](https://github.com/gregwebs/agent-vm/issues/853) carries that work.
