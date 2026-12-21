# ADR-0092: Remove the project runtime hook

## Status

Accepted. Amends [ADR-0036](0036-default-deny-launch-egress.md) and [ADR-0052](0052-direct-command-input-ownership.md).

## Context

Issue #804 removed the project runtime hook. Every session sourced
`<project>/.agent-vm.runtime.sh` inside the guest before
the target command. This executed untrusted repository code with writable
mounts, persisted state, provisioned credentials, and launch egress. It
conflicts with [ADR-0073](0073-host-managed-project-config.md) (host-managed
project configuration) and [ADR-0077](0077-pinned-config-sources.md)
(content pinning). Closed PR #979's opt-in, pin, and v3 store attempt added
about 3,800 lines. Security provenance: review of commit `a4555d3`.

## Decision

Remove support completely from the launcher bootstrap, harness, e2e tests, CLI
help, and docs. There is no deprecation, opt-in, pin-store bump, or
compatibility shim; the pin store stays v2. Supported customization is a pinned
project `dockerfile` with `/opt/agent-vm/seed.d/*`, or `[[tools]]`
`env`/`command`/`args`.

## Alternatives

- **Keep it with a deprecation warning.** Rejected: it still executes untrusted
  repository code.
- **Opt-in with content pin and v3 schema.** Rejected: complexity for a legacy
  prototype feature (PR #979).
- **Another per-project hook.** Rejected: it contradicts the host-managed trust
  model.

## Consequences

- Opening an untrusted project cannot execute unpinned repository shell code
  in the bootstrap shell. An existing `.agent-vm.runtime.sh` is silently
  ignored.
- ADR-0036 "Shared launch scope": "runtime hooks" now means image seed hooks
  only.
- ADR-0052 decision "Bootstrap `{ ... } </dev/null` group": the group holds IPv6
  cleanup, seed hooks, and the guard. Keeping hook exports, `cd`, and `exit` is
  historical rationale; the brace group stays because it closes Bash's saved
  descriptor before `exec`.
- ADR-0052 consequence "Accepted bootstrap limits" (hooks must avoid fds `>=
  10`; same-shell code can `cat <&10`) is **retired**: no repository code runs
  in the bootstrap shell, and seed hooks are child processes whose inherited
  descriptors `b7` pins as empty. The
  `b7_a_hook_that_names_the_save_descriptor_can_steal_input` test that pinned
  the limit is deleted with it.
- The program guards keep both `hash -r` clears byte-for-byte (`b1`), although
  no in-shell project code remains to repopulate the hash table. This is defense
  in depth that #804 deliberately kept, not a dead requirement.
