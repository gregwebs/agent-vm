# ADR-0042: Launch options before the tool verb

## Status

Accepted.

## Context

Previously, launch options were parsed after the tool verb
(`agent-vm pi --mount ~/.pi`), sharing `argv` with the tool's own flags. Any
tool option matching a launch flag (`--root`, `--image`, `--help`) was consumed
by `agent-vm`, and passing literal `--` required double-escaping.

## Decision

- **Pre-verb launch options:** Launch syntax is
  `agent-vm [launch options] <tool> [tool arguments...]`. Every token after
  `<tool>` is forwarded verbatim to the guest tool, including `--help` and `--`.
- **Direct-command routes:**
  `agent-vm [launch options] run PROGRAM [ARG...]` and
  `agent-vm [launch options] -- PROGRAM [ARG...]` follow the same rule. At most
  one top-level `--` is consumed as the `run` route when the preceding prefix
  parses as launch options, and every token after `PROGRAM` is forwarded
  verbatim. `run` is a reserved verb name.
- **Built-in subcommands:** Built-in subcommands (`setup`, `doctor`, `image`,
  `config`, `secret`, `tools`, `access`, `clipboard`, `msb`) accept their own
  options after the subcommand and reject launch options before it.
- **Help routing:** `agent-vm --help` documents launch options and subcommands,
  while `agent-vm help <tool>` and `agent-vm help run` show launcher help for
  those targets.

## Alternatives

- **Accept launch options in both positions:** Rejected because option name
  collisions remain.
- **Warn on tool arguments matching launch options:** Rejected because
  legitimate tool flags share those names.

## Consequences

- `agent-vm <tool> --help` and `agent-vm run <prog> --help` reach the guest
  program cleanly.
- The config-free pre-runtime dispatch fast path preserves this exact boundary
  and falls back to full clap parsing on failed probes so error messages and
  exit statuses stay consistent.
