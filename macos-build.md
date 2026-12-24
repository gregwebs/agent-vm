# Building `agent-vm` on macOS

Supported on Apple Silicon Macs (`arm64`, M1 or newer). Intel macOS is not supported.

## Prerequisites

Install Xcode Command Line Tools, `rustup` with Rust 1.100.1, and Docker Desktop (Docker compiles the Linux guest agent; Apple's `container` CLI is also supported for building the firmware kernel):

```bash
xcode-select --install
brew install rustup
brew install --cask docker
rustup-init -y
source "$HOME/.cargo/env"
rustup toolchain install 1.100.1
```

Start Docker Desktop, initialize the `vendor/microsandbox` submodule, and verify the toolchain:

```bash
docker info
git submodule update --init --recursive vendor/microsandbox
RUSTUP_AUTO_INSTALL=0 rustup run 1.100.1 rustc --version
RUSTUP_AUTO_INSTALL=0 rustup run 1.100.1 cargo --version
```

The build selects Rust 1.100.1 explicitly without changing your global default toolchain and does not require `just`.

For the firmware kernel build, set `LIBKRUNFW_BUILD_BACKEND=auto|container|docker` (`auto` prefers Apple's `container` CLI, then Docker). If Apple's `container` runtime cannot resolve mirrors, pass an explicit IPv4 resolver: `LIBKRUNFW_BUILD_BACKEND=container LIBKRUNFW_BUILD_DNS=1.1.1.1 ./script/build/macos.sh`.

## Build the macOS bundle

```bash
./script/build/macos.sh
```

This checks prerequisites, builds and signs `agent-vm`, `msb`, `libkrunfw.5.dylib`, and the Swift notification helper (`lib/AgentVMNotifier.app`), verifies arm64 architecture and Hypervisor entitlements, and writes:

```text
target/macos/
├── bin/
│   ├── agent-vm
│   └── msb
└── lib/
    ├── AgentVMNotifier.app -> .AgentVMNotifier.gen-1.app
    ├── .AgentVMNotifier.gen-1.app/
    └── libkrunfw.5.dylib
```

Re-running `./script/build/macos.sh` is safe and reuses Cargo, Docker, and firmware caches. Compiled firmware is cached per firmware gitlink under `$XDG_CACHE_HOME/agent-vm/firmware/` (or `~/.cache/agent-vm/firmware/`) so additional git worktrees skip the slow kernel build. Pass `MSB_FORCE_FIRMWARE_REBUILD=1` to force a clean firmware rebuild.

### Notification helper (`lib/AgentVMNotifier.app`)

Built with `swiftc` (from Xcode Command Line Tools) and ad-hoc signed with bundle identifier `dev.agent-vm.notifier`. Each rebuild publishes a new `.AgentVMNotifier.gen-<n>.app`, swaps the relative symlink, retires old generations, and registers the new bundle with LaunchServices.

No notifications are posted over SSH, under `sudo`/root, on Linux, in `--single-binary` builds, or from bare `cargo run` (stderr hints and `agent-vm access` remain available).

## Fast development build

Use `--dev` while iterating on Rust code:

```bash
./script/build/macos.sh --dev
./target/macos-dev/bin/agent-vm --no-git shell uname -m
```

This builds `agent-vm` and `msb` with Cargo's debug profile into `target/macos-dev/` (leaving `target/macos/` untouched) and reuses cached `agentd` and firmware artifacts. Do not benchmark or ship from `target/macos-dev/`.

## Build a single binary

```bash
./script/build/macos.sh --single-binary
```

Produces a standalone `target/macos-single/agent-vm` embedding signed `msb` and `libkrunfw` (~30 MB larger, no `swiftc` required, no macOS notification helper). On first run it unpacks to `~/.cache/agent-vm/runtime/<id>/` (or `$XDG_CACHE_HOME/agent-vm/runtime/<id>/`). Deleting old runtime directories when idle is safe. Cannot be combined with `--dev`.

## Import and boot a local image

Import an arm64 image from Docker or build a Dockerfile directly:

```bash
./target/macos-dev/bin/agent-vm image import --docker my-image:dev
./target/macos-dev/bin/agent-vm --no-git --image my-image:dev shell uname -m

# Or build directly:
./target/macos-dev/bin/agent-vm image build --tag my-image:dev --builder native-oci .
./target/macos-dev/bin/agent-vm --image my-image:dev shell my-program
```

## Verify registry setup

Run `setup` from a normal macOS Terminal (not `sudo` or a restrictive sandbox wrapper):

```bash
./target/macos/bin/agent-vm setup
```

## Troubleshooting

### Inspecting the bundle

```bash
lipo -archs target/macos/bin/agent-vm target/macos/bin/msb target/macos/lib/libkrunfw.5.dylib
codesign --verify --strict target/macos/bin/msb
codesign -d --entitlements - --xml target/macos/bin/msb | plutil -p -
target/macos/lib/AgentVMNotifier.app/Contents/MacOS/AgentVMNotifier --check-bundle
```

All binaries must report `arm64` only, and `msb` must carry `true` for `com.apple.security.hypervisor` and `com.apple.security.cs.disable-library-validation`.

### `VmSetup(VmCreate)` on launch

`msb` is missing Hypervisor.framework entitlements. Never run Cargo's raw `vendor/microsandbox/target/release/msb`; always build through `./script/build/macos.sh`.

### `Not authorized` against `index.docker.io`

An unqualified image name like `my-image:dev` resolves to Docker Hub (`index.docker.io/library/...`) if not imported into the active `msb` cache. Check `--image` and `AGENT_VM_IMAGE_TAG`, use a fully qualified reference (`ghcr.io/gregwebs/agent-vm-standard:v0.1.3`), or import the local Docker image with `agent-vm image import --docker my-image:dev`.

### Missing or corrupted Rust 1.100.1 toolchain or Cargo

```bash
rustup toolchain install 1.100.1
# Or restore Cargo only:
rustup component add cargo --toolchain 1.100.1
```

On rustup 1.29 for macOS, if channel sync fails with `invalid peer certificate ... OSStatus -26276`, retry once with the curl backend (do not export it permanently):

```bash
RUSTUP_USE_CURL=1 rustup toolchain install 1.100.1
# Or:
RUSTUP_USE_CURL=1 rustup component add cargo --toolchain 1.100.1
```

If Cargo's Git transport fails TLS, pass `CARGO_NET_GIT_FETCH_WITH_CLI=true`.

### Registry TLS fails with `OSStatus -26276`

Run `agent-vm setup` from a normal Terminal. macOS Security.framework requires `com.apple.trustd.agent`, which restrictive sandbox profiles block.

### Docker certificate failures or stopped firmware backend

```bash
SSL_CERT_FILE=/etc/ssl/cert.pem ./script/build/macos.sh

# Or start the selected firmware backend:
container system start
LIBKRUNFW_BUILD_BACKEND=container ./script/build/macos.sh
# Fallback:
LIBKRUNFW_BUILD_BACKEND=docker ./script/build/macos.sh
```

### Sharing the OCI cache with Homebrew `msb`

See [Shared microsandbox image cache](docs/operations/troubleshooting.md#shared-microsandbox-image-cache).
