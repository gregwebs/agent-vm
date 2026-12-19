# ADR-0063: Project-scoped OCI image approval

## Status

Accepted.

## Context

Mutable OCI tags (such as `repo:tag`) can move upstream at any time, and multi-arch manifests resolve differently per platform. Allowing silent tag movement or sharing one host-wide approval across projects lets one project's pull or an upstream tag move silently change what another project boots. Cached OCI image bytes should stay shared across the host, while approval authority must remain host-managed (never stored inside a repository or under `AGENT_VM_STATE_DIR`) and isolated per project.

## Decision

### 1. Pin key and store format

Every OCI selection is pinned by `(project, canonical_reference, host_linux_platform) -> (manifest_child_digest, revision)` in `$HOME/.config/agent-vm/image-pins.json` (version 2).

- `project` is the 64-hex lowercase SHA-256 of the canonical `ProjectDir` bytes, matching project config and allowance identities.
- `host_linux_platform` includes OS, architecture, and variant, isolating foreign-platform approvals.
- Every image-touching command (`launch`, `setup`, `image pull`, `image set-default`, `image build`, `image import`, `image show`, `image pins`, `doctor`, `clipboard`, `access`) captures `ProjectDir` once at entry so an external rename cannot split one command across two projects.

### 2. Store integrity, bounds, and refusal on damage

`image-pins.json` (`0600`, written atomically under never-unlinked `image-pins.lock`) enforces strict JSON validation, max 4 MiB encoded size, 4096 pins, 4096 project defaults, 4096 scopes, and 4096-byte references.

A store present without its lock file, a malformed scope, or a version-1 store is refused as damaged or unsupported before any authority write, registry pull, cache publication, Docker build, or VM create. Damaged or legacy stores are never silently healed or auto-migrated, preventing unauthorized re-pinning. Local rootfs/disk paths and `--dockerfile` launch builds bypass the pin store.

### 3. Cache-first first use and CAS verification

- **First use.** An unpinned reference resolves cache-first without prompting and commits its pin under `image-pins.lock` before `Sandbox::create`.
- **Subsequent uses.** Launch and `setup` compare the resolved child digest against the pinned `(digest, revision)` via compare-and-swap (CAS). An immutable digest resolving to different bytes fails as an integrity error, while a moved mutable tag refuses launch or `setup` until updated explicitly.

### 4. Prompt-free explicit consent on update verbs

`image pull`, `image build`, and `image import` are their own explicit consent. There is no terminal prompt and no `--yes` flag. Before committing any changed digest:

1. Resolve and freeze the candidate digest once.
2. Render the source label (or default-tier label), platform, and both old and new full digests to stderr. Abort with no commit if stderr rendering fails.
3. Commit via CAS on the exact revision and digest displayed.

Project defaults and active Boot/Output role tracking ([ADR-0067](0067-project-default-boot-image.md), [ADR-0068](0068-active-image-set.md)) share this same version-2 file and lock.

## Alternatives

- **Host-wide pin table or per-project pin files.** Rejected: host-wide pins leak approvals across projects, while per-project files fragment locking and cross-project capacity accounting.
- **Store approvals under `AGENT_VM_STATE_DIR` or key by 12-hex prefix.** Rejected: authority must not follow state-directory redirects or truncated hashes.
- **Auto-migrate version-1 stores or reset damaged files.** Rejected: guessing project ownership or resetting silently re-pins unmeasured content.

## Consequences

- Cached image bytes stay shared across projects while each project isolates and pins its own approved digests.
- Moving a mutable tag requires an explicit `image pull`, `image build`, or `image import` with full old/new digests shown on stderr before commit.
- Legacy version-1 or lockless stores fail closed until the operator archives or repairs them explicitly.
