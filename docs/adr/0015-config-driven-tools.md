# ADR-0015: Generate CLI subcommands from resolved tool config

## Status

Accepted.

## Context

Hardcoding agent verbs in the CLI binary couples adding, renaming, or
customizing guest tools to Rust releases. Tool definitions belong in user- and
project-managed configuration ([CONTEXT.md](../../CONTEXT.md)), with the CLI
discovering launch verbs dynamically at runtime.

## Decision

- **Config-driven launch catalog.** `config::ConfigReport::catalog` yields a
  `LaunchCatalog` from host-managed config files: project config
  (`~/.config/agent-vm/projects/<project-id>/config.toml`), user config
  (`~/.config/agent-vm/config.toml`), and `[[sources]]`
  ([ADR-0073](0073-host-managed-project-config.md)). There is no compiled-in
  runtime tool catalog ([ADR-0083](0083-no-compiled-in-runtime-tools.md)).
  `cli::build_command` registers one clap subcommand per declared tool plus the
  synthesized `shell` fallback when no project `shell` claims the bare verb.
- **Single deferred load per resolution pass.** `cli::resolve` routes
  config-free built-ins first without loading config. Catalog-consuming routes
  load `ConfigReport` once and carry any load failure as data rather than
  aborting early: `--help`, `doctor`, `clipboard`, and `_intercept-hook` keep
  working, while launch verbs and `help <verb>` surface the config error (with
  did-you-mean hints only for near-miss built-ins).
- **Explicit authority and resolution rules.** Project declarations win bare
  verb names, while user and sourced tools are always addressable as
  `<alias>:<name>` ([ADR-0079](0079-declaration-is-the-launch-authority.md)).
  `default_tools` controls automatic provisioning for bare `shell` and direct
  commands (`run` / `--`). Boot image selection is independent of tools
  ([ADR-0035](0035-consume-user-owned-boot-images.md)), with no `layer` field
  on tool entries.
- **Explicit `interactive_shell` flag.** Shell `-c` argument joining keys off
  `Tool::is_interactive_shell` (default `false`) rather than string-matching
  `command == "bash"`.
- **Closure-scoped persistence (`persist`) and `setup` verification.** Tool
  `persist` paths symlink from guest `$HOME` into `/agent-vm-state/persist/`,
  migrating pre-existing guest content via same-filesystem rename on first
  launch and failing closed if the target already holds content.
  `agent-vm setup` executes every declared tool's `command --version` inside the
  verification VM as required, while `doctor` never executes tool commands.

## Alternatives

- **Keep a compiled-in fallback catalog.** Rejected because runtime verbs and
  defaults should come strictly from explicit host-managed configuration.
- **Hardcode `shell` outside the catalog.** Rejected because a config-declared
  `shell` would collide with the CLI subcommand.
- **Match `command == "bash"` for shell joining.** Rejected because alternative
  shells (`zsh`, `/bin/bash`, `sh`) would silently misbehave.

## Consequences

- Running `agent-vm` in a directory never reads in-repo
  `.agent-vm/config.toml`. Tool definitions live in host-managed config or
  approved `[[sources]]`.
- `ToolName` validation rejects whitespace, control bytes, leading `-`, `/`,
  and reserved command names so help interpolation stays safe. Unvalidated
  `command` strings are never rendered in help.
- Static shell completion generation from `Cli` cannot reflect
  user-configured verbs.
