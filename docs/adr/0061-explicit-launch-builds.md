# ADR-0061: Explicit launch builds

## Status

Accepted.

## Context

Amends [ADR-0035](0035-consume-user-owned-boot-images.md) and [ADR-0043](0043-image-command-group-and-daemon-import.md). Requiring `agent-vm image build -t T` followed by `agent-vm --image T` made Dockerfile iteration cumbersome, while implicit builds triggered by repository files or catalog declarations would violate [ADR-0035](0035-consume-user-owned-boot-images.md). Users need an explicit launch-time build flow alongside host-managed project `dockerfile` pins ([ADR-0087](0087-project-config-dockerfile-pin.md)) that skips redundant archive exports when build outputs are unchanged ([ADR-0071](0071-launch-builds-skip-an-unchanged-export.md)).

## Decision

1. **Explicit triggers only.** `--dockerfile FILE` is a launch-only option (rejected on `setup`). No environment variable, user config key, or tool declaration can start a launch build. The only config-based launch build is a content-pinned `dockerfile` entry in the host-managed project config ([ADR-0087](0087-project-config-dockerfile-pin.md)).
2. **Precedence.** Combining `--dockerfile` with a typed `--image` is a usage error (exit `2`). `--dockerfile` overrides `AGENT_VM_IMAGE_TAG`, configured `image`, and the default tier.
3. **Context, internal tag, and cache-skip probe.** The build context is the Dockerfile's typed parent directory, with stdin bound to `/dev/null` so piped commands still reach the guest. Exports publish under `agent-vm.invalid/dockerfile/<sha256(canonical path)>:latest` (`.invalid` never resolves or triggers plain-HTTP pulls). Every launch runs [ADR-0071](0071-launch-builds-skip-an-unchanged-export.md)'s digest probe first and skips OCI export when that digest is already cached.
4. **No image pin, digest-pinned boot.** Typed `--dockerfile` writes nothing to `image-pins.json` or project defaults, because typing the flag is consent. Publication acquires the exclusive cache barrier briefly, releases it, reads back the tag under the shared barrier, verifies its digest matches the loader result, and boots that immutable `repo@digest` with `PullPolicy::Never` and no `.insecure()`. Concurrent builds changing the tag fail the launch cleanly rather than booting mismatched content.
5. **Early execution and diagnostics.** Builds run after mount and preflight checks and before session state, banners, SecretSpec, or credential capture. Failed builds exit `125` (direct) or `1` (tool) with no leftover session state. Diagnostics render `--dockerfile <typed>`. `image show` and inspection verbs reject typed `--dockerfile` selections (project-config `dockerfile` selections remain inspectable per [ADR-0087](0087-project-config-dockerfile-pin.md)).

## Alternatives

- **Environment variable or repository-writable config key.** Rejected because it recreates implicit builds.
- **Hold the exclusive publication barrier across the entire Docker build.** Rejected because it stalls all other image operations on the host.
- **Hash build inputs in Rust instead of invoking Docker.** Rejected because it misses `.dockerignore`, out-of-tree context semantics, and BuildKit caching.
- **Use a `.local` or user-visible tag.** Rejected because `.local` invites mDNS pulls and user tags risk collisions.

## Consequences

- Users iterate directly on a Dockerfile without managing temporary tags or hitting approval prompts.
- Superseded build layers remain in the cache without automatic pruning, and placing a Dockerfile in `$HOME` sends `$HOME` as the Docker build context.
