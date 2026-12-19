# Boot images

Each `agent-vm` session boots one image, selected independently of the tool you launch.

## Selecting the boot image

First present source wins:

| Priority | Source |
|---|---|
| 1 | `--dockerfile FILE` (build and boot; cannot combine with `--image`) |
| 2 | `--image REF` |
| 3 | `AGENT_VM_IMAGE_TAG=REF` (empty counts as unset) |
| 4 | Project config `image = "REF"`, `image = "ALIAS:image"`, or `dockerfile = "PATH"` |
| 5 | `image` from the first `allow = true` source in `[[sources]]` order (defaults to user config) |
| 6 | Project default, else host retained default, else built-in initial recommendation |

Config-file `image` values must be OCI references (or `ALIAS:image` in project config to use a source's `image`). Local rootfs or disk image paths are accepted only via `--image` or `AGENT_VM_IMAGE_TAG`.

Launches never run Docker unless you pass `--dockerfile` or the project config selects an approved `dockerfile`. If a selected tool's command is missing from the boot image, launch fails with exit 127. `agent-vm` never installs software into images.

### Inspecting the selection

Run `agent-vm image show` to see which image a launch in the current directory would select and where it came from. It runs offline and touches no cache or registry. For a project `dockerfile`, it also shows the current pin state (`approved`, `pending`, or `not checked`).

## Project-scoped OCI approvals

Every selected OCI image is approved once per project and host platform (`linux/arm64` or `linux/amd64`) in `$HOME/.config/agent-vm/image-pins.json`.

- **First use:** `agent-vm` acquires and validates the image, records its resolved child digest, and boots `repo@digest`.
- **Later launches:** `agent-vm` boots the approved digest directly without re-resolving tags. If a locally imported Docker image's approved digest is evicted from the cache, the failure hints the `agent-vm image import --docker` command to re-import and approve Docker's current content.
- **Per-project scope:** A project is the canonical working directory. Worktrees and subdirectories are separate projects with separate approvals while sharing cached image layers.
- **Project default:** On a project's first default-tier launch, `setup`, or `image pull`, the project records its own default boot image (seeded from the host's retained default in `$HOME/.config/agent-vm/default-image.json`, or the initial recommendation). Later launcher updates do not change an established project's default.

To save a specific boot image for the current project:

```sh
agent-vm image set-default --image ghcr.io/owner/standard:release-2
```

This writes `image = "REF"` to the project config after validating the reference. It does not change approvals or other projects, and it refuses projects that declare `dockerfile`.

See [Approved images](image-pins.md) to inspect approvals with `agent-vm image pins`.

## Pulling in-use images

`agent-vm image pull` re-resolves and approves OCI references this project already uses without booting a VM or running Docker:

```sh
agent-vm image pull                    # pull active boot image and recorded boot/output images
agent-vm image pull --image REF        # pull one specific in-use reference
```

- `image pull` approves updated digests for mutable tags and prints the old and new digests.
- A reference not yet used by this project is refused. Acquire a new boot reference with `agent-vm setup --image REF --no-verify`.
- If the project selects a `dockerfile`, a bare `image pull` prints `launch build: nothing to pull` and refreshes only held OCI references.
- Partial success is kept: if one reference fails to pull, approvals for references that succeeded remain committed.

### Verifying with `setup`

`agent-vm setup [--no-verify] [--image REF]` acquires the selected image (or builds an approved project `dockerfile`). Unless `--no-verify` is passed, it boots a throwaway VM and runs `<command> --version` for every tool declared in your configuration. Every declared tool must exist and succeed; `setup` never installs missing tools.

## Building and importing images

Build a custom image with Docker into the `agent-vm` cache:

```sh
agent-vm image build --tag my-image:dev --builder native-oci .
agent-vm --image my-image:dev shell my-program
```

Supported options: `-t`/`--tag REF` (required mutable OCI tag), `-f`/`--file DOCKERFILE`, `--build-arg KEY[=VALUE]`, `--build-context NAME=PATH`, `--target STAGE`, `--builder NAME`, `--pull`, `--no-cache`, `--progress MODE`, and optional `CONTEXT` (default `.`). Docker handles `FROM`, multistage builds, and build caching.

Import a finished image from your local Docker daemon or a tar archive:

```sh
agent-vm image import --docker my-image:dev
agent-vm image import --docker my-image:dev --tag my-image:local
agent-vm image import --input ./image.tar --tag my-image:dev
```

Both `image build` and `image import` approve their result tag for the current project automatically.

### Launch builds (`--dockerfile`)

`agent-vm --dockerfile FILE <tool>` builds `FILE` using its parent directory as build context and boots the result directly without creating an approval pin.

- Build options (`--build-arg`, `--target`, etc.) are not accepted on launch builds; use `agent-vm image build` + `--image` instead.
- If the build produces a digest already in the cache, `agent-vm` boots the cached image directly without re-exporting.
- Keep Dockerfiles in a project directory; passing a Dockerfile in `$HOME` sets `$HOME` as the Docker build context.

### The project config `dockerfile`

A project config can declare its own launch build:

```toml
# ~/.config/agent-vm/projects/<project-id>/config.toml
dockerfile = "docker/Dockerfile"
```

- Allowed only in the project config and mutually exclusive with `image`.
- Content-pinned under the `:dockerfile` alias: review changes with `agent-vm config diff :dockerfile` and approve with `agent-vm config approve` (or interactively on launch).
- Launches build from a staged copy of the approved bytes so later edits cannot alter the build silently. Put ignore rules in the build context's `.dockerignore` (per-Dockerfile `<name>.dockerignore` files are not seen by the staged copy).
- The pin covers only the Dockerfile bytes, not build context files, `.dockerignore`, or `FROM` images.
- `--image`, `AGENT_VM_IMAGE_TAG`, and `--dockerfile` override the project `dockerfile` without touching its pin.

## Boot image contract

Any image you run must provide:

- A Linux rootfs for the host architecture (`amd64` or `arm64`) with `/bin/sh`, Bash on `PATH`, and standard core utilities.
- Each configured tool's `command` on guest `PATH` (or at the configured path).
- Standard `/etc/passwd` and `/etc/group` and a writable guest `$HOME`.

Optional capabilities are advertised through files and labels rather than image names:

- **Chrome DevTools MCP:** `/etc/agent-vm-capabilities/chrome-devtools-mcp` or `/usr/local/bin/agent-vm-chrome-mcp`.
- **Image network notices:** OCI labels under `org.agent-vm.network-requests.image.<component>` or `org.agent-vm.network-requests.agent.<agent>`.

## Standard image releases

The maintained standard image `ghcr.io/gregwebs/agent-vm-standard` (Debian + Claude Code, Codex, OpenCode, Copilot, Pi, and `dsh`) is published independently in [agent-vm-images](https://github.com/gregwebs/agent-vm-images). To customize it, write a Dockerfile starting `FROM ghcr.io/gregwebs/agent-vm-standard:<version>` and build or import it with `agent-vm image build`.
