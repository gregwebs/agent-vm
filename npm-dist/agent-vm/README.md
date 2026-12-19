# @wirenboard/agent-vm

Run AI coding agents (Claude Code, Codex CLI, OpenCode, Copilot, Pi, DeepSeek Harness, Antigravity CLI) inside per-project `libkrun` microVMs built on [microsandbox](https://github.com/gregwebs/microsandbox).

This package is a thin launcher. Prebuilt native binaries (`agent-vm`, `msb`, `libkrunfw`) install automatically through a platform-specific `optionalDependency` (for example `@wirenboard/agent-vm-linux-x64`).

## Install

```bash
npm install -g @wirenboard/agent-vm
# or
npx @wirenboard/agent-vm <command>
```

**Requirements:** Linux with `/dev/kvm` (your user must be in the `kvm` group) and Node 18+. The npm package supports Linux only; macOS Apple Silicon users can build from source.

## Quick start

```bash
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml
agent-vm setup
cd ~/your-project
agent-vm claude
```

`agent-vm` launches only tools declared in your config (without a config file, only `shell` and `run` are available). If `~/.config/agent-vm/config.toml` already exists, append individual tools with `>>` instead of overwriting it. See [Generating your tool config](https://github.com/gregwebs/agent-vm/blob/main/USAGE.md#generating-your-tool-config).

To add `agy` (on an image that includes it):

```bash
agent-vm tools print agy >> ~/.config/agent-vm/config.toml
```

Default launches require no Docker installation. To import an offline image archive, run `agent-vm image import --input FILE --tag REF`.

Documentation and source: <https://github.com/gregwebs/agent-vm>.
