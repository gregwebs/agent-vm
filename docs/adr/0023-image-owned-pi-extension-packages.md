# ADR-0023: Image-owned Pi extension packages

## Status

Accepted.

## Context

Image-baked Pi extensions such as `pi-claude-bridge` (which registers
`claude-bridge/*` models by spawning Claude Code via the Claude Agent SDK) need
an `npm` dependency tree and Claude Code's credentials. Running `pi install`
during image build or mutating `settings.json` writes into `$HOME/.pi/agent/`,
which is shadowed by per-project guest state
([ADR-0021](0021-project-scoped-pi-home-and-wrapper-parity.md)), and
`PI_CODING_AGENT_DIR` would relocate auth and sessions.

## Decision

- **Dedicated npm tree under `/opt/agent-vm/pi-packages/`.** Install
  image-owned npm extension packages under root-owned, world-readable
  `/opt/agent-vm/pi-packages/` using `npm ci --legacy-peer-deps --omit=optional
  --ignore-scripts` from a committed `package-lock.json`. Keep
  `/opt/agent-vm/pi-extensions/` for bare, dependency-free `.js` files such as
  `guest-credential-warning.js` and `agent-vm-codex.js`.
- **Existence-checked wrapper activation.** The Pi wrapper
  ([ADR-0012](0012-stable-pi-image-customization-seam.md)) passes `--extension
  /opt/agent-vm/pi-packages/node_modules/pi-claude-bridge/src/index.ts` when
  readable and `AGENT_VM_PI_NO_BRIDGE` is empty. Unlike the fail-closed
  mandatory warning, an absent optional package disables only the bridge rather
  than `pi`.
- **Reuse the image's Claude Code binary and tool provisioning.**
  `--omit=optional` drops the SDK's ~197 MiB per-platform native binary, and
  first-boot `seed.d/20-pi-claude-bridge` points
  `provider.pathToClaudeCodeExecutable` at `/opt/agent/.local/bin/claude`. In
  tool config templates, `pi` declares `tools = ["claude"]` (keeping
  `credentials = []`) so `pi` provisions Anthropic placeholders and proxy
  substitution without requiring a host Claude login
  ([ADR-0017](0017-tool-declared-provisioning.md)).
- **Host launch duplicate warning.** Before provisioning the guest home,
  agent-vm reads project-scoped Pi `pi/agent/settings.json` package entries
  and `pi/agent/extensions` files. It warns when an entry duplicates an image-owned
  identity or when one user identity occurs more than once. The warning names
  the identity and a removal action. It does not change guest state or stop the
  launch.

## Alternatives

- **Seed `$HOME/.pi/agent/settings.json` or set `PI_CODING_AGENT_DIR`.**
  Rejected because mutating user settings breaks wrapper parity and creates
  re-seeding loops, while relocating `PI_CODING_AGENT_DIR` breaks `~/.pi`
  persistence.
- **Ship the SDK's optional platform binary.** Rejected to avoid shipping
  ~197 MiB of duplicate Claude Code binaries on a low image layer.

## Consequences

- `pi list` and `pi update`/`uninstall` do not manage image-owned packages.
  Upgrades ship with the boot image.
- Pinned third-party extension code runs in-process on non-subcommand `pi`
  calls, mitigated by lockfile verification, image runtime gates, and
  `AGENT_VM_PI_NO_BRIDGE`.
- The host warning uses a documented table of image-owned identities. There is
  no runtime image manifest. It can only report package sources and extension
  files that it can read and normalize.
- A duplicate can still run after the warning. Remove the user-installed copy.
  For `pi-claude-bridge`, set `AGENT_VM_PI_NO_BRIDGE=1` to disable the
  image-owned package instead.
- Because `pi` provisions `claude`, Anthropic bypass configs
  (`claude/settings.json`, `claude.json`) are written on launch and a successful
  capture overwrites guest `~/.claude/.credentials.json` with the placeholder.
