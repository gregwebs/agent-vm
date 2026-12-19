# ADR-0087: A project config `dockerfile`, approved by a content pin

## Status

Accepted.

## Context

[ADR-0061](0061-explicit-launch-builds.md) keeps launch builds off repository-controlled config files so untrusted checkouts cannot trigger implicit builds. Keeping project configuration in a host-managed store ([ADR-0073](0073-host-managed-project-config.md)) isolates the configuration key, leaving only the Dockerfile bytes under repository control. Content-pinning the Dockerfile closes that gap with the same review mechanism used for `trust = false` config sources ([ADR-0077](0077-pinned-config-sources.md)).

## Decision

1. **Project config root `dockerfile` key.** Only the project config's root `dockerfile = "PATH"` string declares a configured launch build. User configs and sourced files cannot declare it, and build options remain deferred.
2. **Selection slot and overrides.** `dockerfile` occupies the project `image` slot, so declaring both is a static refusal. Typed `--dockerfile` still outranks everything, while `--image` or `AGENT_VM_IMAGE_TAG` overrides `dockerfile` for that launch without building.
3. **Content pin under `:dockerfile`.** Exact Dockerfile bytes are pinned in the project pin store ([ADR-0077](0077-pinned-config-sources.md)) under alias `:dockerfile` (schema v2 `purpose`, no `trust = true` exemption). Review and approval share the source pin UX (foreground prompt, `config diff`, `config approve --expect :dockerfile=sha256:HEX`), while unattended pending launches fail closed. Returning to an already approved digest needs no re-approval.
4. **Dockerfile bytes only.** The pin approves only the Dockerfile buffer, not the build context, `.dockerignore`, or `FROM` images.
5. **Private `-f` build input.** Launch writes the approved buffer to a private temporary file and passes it as `-f` with the original parent directory held as the build context, preventing post-check file swaps. Consequently, Docker uses the context-root `.dockerignore` rather than a per-Dockerfile `<name>.dockerignore`.
6. **Path rules and selection gating.** Path resolution follows [ADR-0077](0077-pinned-config-sources.md) (checkout-scoped relative paths, absolute or `~/` for outside files, no final-component symlink, charged to the shared source-byte budget). Pin enforcement runs only when `dockerfile` wins image selection, though `config diff` still reports pending changes.
7. **Every launch builds with no image pin.** Selected launches run the launch-build pipeline ([ADR-0061](0061-explicit-launch-builds.md), [ADR-0071](0071-launch-builds-skip-an-unchanged-export.md)) without creating an OCI image pin.
8. **Command behavior.** `setup` builds and verifies the Dockerfile image. Bare `image pull` reports a launch build with nothing to pull. `image show` and `doctor` display `dockerfile` and its pin state without running Docker. Missing or unreadable files fail project config loading with no fallback image.

## Alternatives

- **Continue refusing `dockerfile` in project configs**: rejected because host-managed project configs no longer grant repository write access.
- **Pin the entire build context or skip builds on cached digests**: rejected to avoid weakening BuildKit's cache model or booting stale images after context changes.
- **Pass the original Dockerfile path directly to Docker**: rejected because it leaves a check-to-build swap race.
- **Reserve `dockerfile` as a source name or use a separate pin store**: rejected to avoid breaking existing configs and duplicating lock/consent semantics.

## Consequences

- Projects using `dockerfile` require Docker on every launch and pay the launch-build probe.
- Only a typed flag or an approved project `dockerfile` can start a build. Build context changes and moving `FROM` tags can still alter outputs without a pin prompt.

### Accepted limits

- **G1 (Host Docker setup)**: `agent-vm` guarantees that Docker receives the private `-f` copy, held context descriptor working directory, and staged `--metadata-file` without re-reading the original path. Securing `docker`, builders, credential helpers, plugins, and caches rests with the host user.
- **G2 (Staged archive pathname reopen)**: the importer opens the staged archive by pathname (`O_NOFOLLOW | O_NONBLOCK`, verifying regular type, owner, and held identity), leaving a byte-substitution window between the last staging check and import across the cache-lock wait.
- **G3 (Non-bind checkout aliases)**: bind mounts and routes passing through the checkout or build context are refused, whereas FUSE, NFS/SMB-loopback, or overlay re-exports used as the state root are not detected.
- **G4 (Real mount topologies)**: unit tests cover mount-admission logic and S1 exercises real Docker builds on macOS (`colima`) and Linux (`docker-ce`), while unprivileged `unshare -m` bind topologies, case/firmlink spellings of excluded roots, and injected ACL errors rely on the privileged `s1-docker` CI job.
