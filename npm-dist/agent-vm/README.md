# @wirenboard/agent-vm

Sandboxed VMs for AI coding agents — Claude Code, Codex CLI, OpenCode,
Copilot, Pi, DeepSeek Harness, Antigravity CLI (`agy`) — running inside per-project libkrun microVMs built on
[microsandbox](https://github.com/wirenboard/microsandbox).

This package is a thin launcher; the actual native binaries
(`agent-vm`, `msb`, libkrunfw) ship in the
platform-specific subpackage installed automatically as an
`optionalDependency` (e.g. `@wirenboard/agent-vm-linux-x64`).

## Install

```bash
npm install -g @wirenboard/agent-vm
# or
npx @wirenboard/agent-vm <subcommand>
```

Requirements: Linux with `/dev/kvm` (your user must be in the `kvm`
group) and Node 18+. macOS and Windows aren't supported yet.

## Quick start

```bash
mkdir -p ~/.config/agent-vm
agent-vm tools print > ~/.config/agent-vm/config.toml   # makes the tools launchable
agent-vm setup            # acquire the selected image, verify configured tools
cd ~/your-project
agent-vm claude           # or codex / opencode / copilot / pi / shell
```

Since 0.8.8 agent-vm launches only tools a config file declares: without one you
get `shell` and `run`, not the agents. The `tools print` line above writes the
starter, and `>` is the new-file form. On a machine that already has
`~/.config/agent-vm/config.toml`, append only the names it lacks with `>>`
instead — see
[Generating your tool config](https://github.com/gregwebs/agent-vm/blob/main/USAGE.md#generating-your-tool-config).

The starter leaves out `agy`, which prints only by name; add it (on an image
that ships it) with
`agent-vm tools print agy >> ~/.config/agent-vm/config.toml` before
`agent-vm setup`.

The compiled immutable standard-image recommendation is retained after successful
first acquisition; launcher upgrades preserve existing selections. Default launches
need no Docker or image-source checkout. Archives are explicitly imported through
`agent-vm image import --input FILE --tag REF`, never a download fallback.

Full docs, subcommand reference, and source:
<https://github.com/wirenboard/agent-vm>.
