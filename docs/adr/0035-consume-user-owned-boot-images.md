# ADR-0035: Consume user-owned boot images

## Status

Accepted.

## Context

Previously, changing the declared tool catalog could make the launcher select a
tool-free base image and compose layers onto it locally, starting unrequested
multi-minute Docker builds. Tool configuration and image creation were coupled.

`agent-vm` draws a strict ownership boundary: `agent-vm` owns launch
supervision, image selection, acquisition, import, runtime tool declarations,
credentials, mounts, networking, and state, while users own image software,
accounts, and updates. Standard image recipes live in the independent
`agent-vm-images` repository.

## Decision

- **Finished images by default:** Launches consume finished OCI images through
  one selection function (`boot_image::select`), independently of the launched
  tool.
- **Tools are runtime declarations only:** A `[[tools]]` block names a guest
  command, default args, credentials, same-file `tools` dependencies, `persist`
  paths, `env`, `mounts`, `network_requests`, `ignore_egress`, and
  `herdr_agent`. Tools never install software or drive image layers.
- **Selection precedence:** First present source wins:
  1. `--dockerfile FILE` (explicit launch build,
     [ADR-0061](0061-explicit-launch-builds.md))
  2. `--image REF`
  3. `AGENT_VM_IMAGE_TAG` (empty counts as unset)
  4. Project config `image` (`REF` or `ALIAS:image`) or pinned project
     `dockerfile` ([ADR-0087](0087-project-config-dockerfile-pin.md))
  5. `image` from the first `allow = true` source in `[[sources]]` order
     (defaults to the user config)
  6. Project default ([ADR-0067](0067-project-default-boot-image.md)), else host
     retained default in `$HOME/.config/agent-vm/default-image.json` (write-once
     under `flock` after successful acquisition), else the compiled-in initial
     recommendation
- **Explicit build paths only:** Only `--dockerfile FILE`
  ([ADR-0061](0061-explicit-launch-builds.md)), an approved project config
  `dockerfile` ([ADR-0087](0087-project-config-dockerfile-pin.md)), or
  `agent-vm image build`
  ([ADR-0043](0043-image-command-group-and-daemon-import.md)) invokes Docker. No
  environment variable or tool field triggers a build, and registry acquisition
  failures never fall back to building.
- **Config-file images are OCI references only:** Any `image` in config that
  resolves as a host path (`/`, `./`, `../`, `.`, `..`) is rejected so a
  configuration cannot boot the host root filesystem. `--image` and
  `AGENT_VM_IMAGE_TAG` keep permissive local-path pass-through.
- **Project-scoped OCI approval:** Every selected OCI image is pinned per
  `(project, canonical_ref, linux_platform)` to its verified host-platform child
  digest in `$HOME/.config/agent-vm/image-pins.json`
  ([ADR-0063](0063-project-scoped-oci-image-approval.md)). Launches boot
  `repo@approved_digest` directly without touching a registry when cached,
  [except for images pulled with credentials](../operations/image-pins.md#images-cached-before-microsandbox-v08).
- **`setup` verifies declared tools:** `setup` runs `--version` against every
  tool declared in the resolved catalog (excluding the synthesized `shell`
  fallback) and treats missing or non-executable commands as fatal on every
  image. A broken configuration fails `setup` with its own error.

## Alternatives

- **Launcher-owned layer composition (DAG stitching):** Rejected. Building and
  stitching per-tool layer images inside `agent-vm` kept images coupled to the
  tool catalog, required a launcher-owned OCI manifest stitcher and a second
  content store without garbage collection, reset tool versions whenever the
  cache was deleted, and risked ABI mismatches when rebasing layers. Users
  customize images with ordinary `Dockerfile` `FROM` or multistage builds,
  `image build`, `image import`, or `--dockerfile`.
- **Keep `--base-image` or legacy `--layer` flags:** Rejected. Maintaining a
  second image-selection and composition path preserves the coupling this
  boundary removes.
- **Allow local host paths in config `image`:** Rejected. A config setting
  `image = "/"` would boot the host root filesystem as a writable guest rootfs.
- **Vary `setup` failure severity by image source:** Rejected. The
  configuration declares which tools must work, so every declared tool is
  required on any boot image.

## Consequences

- Users extend the boot image with standard Dockerfiles and select it with
  `--image`, `image =`, `dockerfile =`, or `image build` / `image import`.
- Warm launches are deterministic per approved child digest, and registry-free
  [except for images pulled with credentials](../operations/image-pins.md#images-cached-before-microsandbox-v08).
- `setup` and launches fail fast with actionable diagnostics when a declared
  tool binary is missing from the selected image.
