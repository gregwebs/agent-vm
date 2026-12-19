# agent-vm

Run AI coding agents inside per-project [microsandbox](https://docs.microsandbox.dev/) microVMs (`libkrun`), booting in about 2 seconds.

## What it provides

- **Filesystem isolation.** Bind-mounts the working directory at its host path. Add extra directories as read-only, read-write, or copied forks (`:fork`). Linked Git worktree metadata mounts read-only by default (`--git-mount=ro|rw|off`).
- **Default-deny egress.** Guest network access is denied unless you allow the public internet, LAN, host loopback, or specific IPs, CIDRs, or TLS hostnames.
- **Non-root guest.** Runs as your host user UID and GID without `sudo`. Pass `--root` when a workload requires root inside the VM.
- **Credential shielding.** A host-side TLS-intercept proxy in [microsandbox](https://github.com/gregwebs/microsandbox) injects real credentials on outbound requests. The guest sees placeholders only. Supports API keys and Claude/Codex/Antigravity OAuth refresh.
- **Built-in tool templates.** Starter configs for Claude Code, Codex, OpenCode, Copilot, Pi, DeepSeek Harness (`dsh`), and Antigravity CLI (`agy`). Run agents with `--yolo` or `--dangerously-skip-permissions` while the VM enforces the boundary.
- **Per-launch GitHub repository allow-list.** Auto-detects repositories from `.git/config` and `.gitmodules` (with host approval) and accepts `--repo OWNER/NAME`. Off-list `gh` and `git push` calls get `403` at the proxy.

Planned features not yet implemented: MCP gateway and SSH agent socket forwarding.

## Similar tools

**Docker Sandbox** targets similar security guarantees, and `agent-vm` shares parts of its credential YAML format. Differences with `agent-vm`:

- Open source, no login required, and no standalone daemon.
- Uses native host virtualization through microsandbox (`libkrun`).
- Supports `:fork` mounts, direct `run` commands, and interactive shells.
- Includes Docker inside the VM only if your image provides it.
- Does not write secrets to plain files in headless CI mode.

**NVIDIA OpenShell** is an enterprise sandboxing tool with a gateway-based architecture geared toward datacenter and cloud setups.

## Status

`agent-vm` relies on microsandbox for VM isolation and inspects changes for security, but it still needs a formal security review. If you currently run coding agents directly on your host, `agent-vm` is a major step up. Try it and report feedback, but do not rely on it for untrusted workloads yet.

## Requirements

- **Linux:** `/dev/kvm` (read/write) and membership in the `kvm` group. Node 18+ for the npm package.
- **macOS (Apple Silicon):** Build a signed bundle or single binary from source. See [macos-build.md](macos-build.md).
- **Docker:** Needed only to build custom images (`agent-vm image build`, `--dockerfile`, or a project `dockerfile`), not to run registry images.

## Quick start

```bash
# Clone and build from source
git clone https://github.com/gregwebs/agent-vm
cd agent-vm
git submodule update --init --recursive vendor/microsandbox
cargo build --release

# Write the starter tool config (only for a new file)
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml

# Pull the boot image and verify configured tools
agent-vm image pull       # pull only, no VM boot
agent-vm setup            # pull and verify tools in a guest

cd ~/your-project
agent-vm --allow-internet-egress claude
```

If `~/.config/agent-vm/config.toml` already exists, append individual tools with `agent-vm tools print <name> >> ~/.config/agent-vm/config.toml` instead of overwriting it. See [Generating your tool config](USAGE.md#generating-your-tool-config).

### Direct commands

Run any executable inside the guest without a tool declaration:

```sh
agent-vm run make test
agent-vm -- make test
printf hello | agent-vm run cat
agent-vm -T run build.sh > out.log
```

Piped stdin forwards to the program and closes on EOF. Use `-t` to force a PTY or `-T` to force streaming I/O. See [Direct commands](USAGE.md#direct-commands).

### Custom images

Build or import your own image, or pass `--dockerfile FILE` to build and boot directly:

```sh
agent-vm image build --tag my-image:dev --builder native-oci .
# Or import from Docker: agent-vm image import --docker my-image:dev
agent-vm --image my-image:dev shell my-program
```

You can also declare `dockerfile = "path/to/Dockerfile"` in a project config. See [Boot images](docs/operations/boot-images.md).

## Documentation

- [USAGE.md](USAGE.md): Commands, launch options, configuration reference, networking, credentials, and troubleshooting.
- [docs/operations/](docs/operations/): Task-focused user guides for boot images, configuration, mounts, credentials, egress, refusals, direct commands, resources, and troubleshooting.
- [macos-build.md](macos-build.md): Building on Apple Silicon macOS.
- [CONTRIBUTING.md](CONTRIBUTING.md): Building from source, testing, CI, and releases.
- [ARCHITECTURE.md](ARCHITECTURE.md): System design, subsystem internals, and ADR index.
- [CONTEXT.md](CONTEXT.md): Project domain glossary.
- [CODING_STANDARDS.md](CODING_STANDARDS.md): Coding, bash, documentation, and security standards.
- [Open issues](https://github.com/gregwebs/agent-vm/issues?q=is%3Aissue%20is%3Aopen): Planned work and known limitations.
