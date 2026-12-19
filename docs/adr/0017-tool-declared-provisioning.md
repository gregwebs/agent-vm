# ADR-0017: Gate provisioning on file-local tool closures

## Status

Accepted.

## Context

Provisioning host credentials unconditionally on every launch leaks capability:
a `codex` session has no reason to hold Anthropic placeholders, proxy secret
substitution entries, or OAuth refresh routes. Provisioning must depend
strictly on what the launched tool and its closure declare.

## Decision

- **File-local transitive closure.** A launch's provisioning set is the
  fixed-point union over the launched tool and its `tools = [...]` edges
  (`tools` names tools, never providers, and cycles are harmless). Every `tools`
  reference resolves strictly within the declaring config file (`ToolOrigin`
  equality, [ADR-0048](0048-named-mount-sets-and-tier-local-tool-references.md)),
  including definitions shadowed at verb selection. Cross-file references fail
  config validation. Omitted `tools` defaults to `[]` with no wildcard syntax.
- **Six folded facets.** The closure folds `credentials`, `persist`, `mounts`,
  `env`, `network_requests`, and `ignore_egress`. Bare `shell` and direct
  commands (`run` / `--`) have no tool entry and receive only explicitly
  configured `default_tools` grants
  ([ADR-0079](0079-declaration-is-the-launch-authority.md),
  [ADR-0083](0083-no-compiled-in-runtime-tools.md)).
- **Required vs. provisioned.** Only the launched tool's own `credentials` list
  forms the required set that fails before boot when a required host credential
  (`anthropic` or `copilot`) is missing. Tools pulled in via `tools` or
  `default_tools` are provisioned without inheriting hard bails.
- **Single predicate and placeholder invariant.** Membership in the
  provisioning set gates host capture, guest placeholder files, proxy secrets,
  OAuth routes, first-run bypass configs, and provider guest env. No
  placeholder is ever provisioned unless the launch registers its substitution
  entry: Copilot writes `github_token` only after capture (`COPILOT_GITHUB_TOKEN`
  gates on wiring), and a content-scoped clearer removes stale `agent-vm`
  placeholders for unwired providers without deleting guest-authored
  credentials.
- **Orthogonal features.** `--no-git` and GitHub repository egress stay
  orthogonal to tool provisioning. Guest `$HOME` dotfile links and eager state
  directories stay unconditional so ad-hoc agent use inside a shell never
  leaves real directories that break `force_symlink`.

## Alternatives

- **Provision the union of all catalog tools or allow `"*"` wildcards.**
  Rejected because sourced or unrelated tool definitions would widen
  credentials and network authority on other launches.
- **Gate guest `$HOME` dotfile symlinks on provisioning.** Rejected because
  `/agent-vm-state` is already mounted in the guest and conditional links
  create directory-vs-symlink collisions.

## Consequences

- Provisioning grants no network authority on its own. Outbound traffic stays
  default-deny ([ADR-0036](0036-default-deny-launch-egress.md)) unless allowed
  by configured grants or `network_requests`.
- A zero-provisioning launch omits the TLS overlay whenever `secrets` is empty.
- `agent-vm doctor` displays `provisions=` alongside `credentials=` so
  inherited provisioning is transparent.
