# ADR-0012: Stable wrapper seam around image-installed Pi

## Status

Accepted.

## Context

The boot image installs Pi under `/opt/agent-vm/pi/`, bare extensions under
`/opt/agent-vm/pi-extensions/`, and npm extension packages under
`/opt/agent-vm/pi-packages/`. Image customization layers may swap the Pi
installation or add extensions, while the mandatory guest credential warning
([ADR-0011](0011-pi-mixed-credential-ownership.md)) must remain independent of
project state and specific Pi build layers.

## Decision

Expose `/usr/local/bin/pi` as the stable `agent-vm`-owned wrapper seam:

- **Fail-closed mandatory warning.** For non-subcommand invocations, the wrapper
  prepends `--extension /opt/agent-vm/pi-extensions/guest-credential-warning.js`
  ahead of user arguments. Because `--no-extensions` only disables
  auto-discovery, it cannot suppress an explicit `--extension` path, and a
  missing or throwing extension aborts Pi startup before a session starts.
- **Verbatim subcommand dispatch.** Pi dispatches subcommands (`auth`, `config`,
  `install`, `list`, `remove`, `uninstall`, `update`) only at `argv[1]`. The
  wrapper checks against a subcommand list verified against `pi --help` at
  image build time and forwards subcommands verbatim without prepending
  `--extension` so `list` is not treated as a prompt.
- **Existence-checked optional extensions.** The wrapper passes `--extension`
  for `/opt/agent-vm/pi-packages/node_modules/pi-claude-bridge/src/index.ts`
  when readable and `AGENT_VM_PI_NO_BRIDGE` is empty
  ([ADR-0023](0023-image-owned-pi-extension-packages.md)), and for
  `/opt/agent-vm/pi-extensions/agent-vm-codex.js` when readable
  ([ADR-0044](0044-pi-reaches-host-codex-through-an-image-owned-provider.md)).
  Missing optional extensions disable only that provider, not `pi` itself.
- **Directory convention vs. activation.** Dropping files into
  `/opt/agent-vm/pi-extensions/` does not auto-load them. Extensions only load
  when invoked by the wrapper or another explicit mechanism.
- **Replacement contract.** Layers replacing `/opt/agent-vm/pi/` must preserve
  `/usr/local/bin/pi`, accept repeatable `--extension <path>` flags, and retain
  positional subcommand dispatch.

## Alternatives

- **Rely on extension auto-discovery in `$HOME/.pi/agent/extensions/`.**
  Rejected because `$HOME/.pi` is per-project guest state and can be suppressed
  by `--no-extensions` or modified by guest sessions.

## Consequences

- The wrapper warning is advisory, not a hard boundary: a guest calling
  `/opt/agent-vm/pi/node_modules/.bin/pi` directly or overwriting
  `/usr/local/bin/pi` bypasses it.
- `pi update self` fails on the root-owned `/opt/agent-vm/pi/` tree because the
  image owner manages Pi upgrades.
- Subcommand invocations (`pi auth`, `pi list`) omit the warning extension. At
  the pinned Pi version, `pi auth` provides only inspection subcommands with no
  `login`, leaving interactive `/login` covered.
