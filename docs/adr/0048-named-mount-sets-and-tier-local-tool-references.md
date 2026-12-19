# ADR-0048: Named mount sets and tier-local tool references

## Status

Accepted.

## Context

Users and projects need reusable named mount and egress lists (`[mount_sets]`,
`[egress_sets]`) and per-tool `mounts` inheritance without allowing an untrusted
sourced file to pull tools or mounts from another file's definitions.

## Decision

- **Inert set tables in every tier:** `[mount_sets]` and `[egress_sets]` are
  inert declarations accepted in user config, project config
  (`projects/<project-id>/config.toml`), and both `trust = true` and
  `trust = false` sources
  ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)). Declaring a
  set mounts nothing and grants no egress until selected via
  `set:[ALIAS:]NAME`. Only the compiled-in catalog refuses set tables by
  presence.
- **Explicit `set:[ALIAS:]NAME` syntax:** Set references use `set:NAME` or
  `set:ALIAS:NAME` across config lists (`mounts`, `[mount_sets]`,
  `[egress_sets]`, `[network].allow_egress`) and CLI flags (`--mount`,
  `--allow-egress`). Bare words are refused so they never collide with
  project-relative paths, and set-level mode modifiers (`set:agent:ro`) are
  refused.
- **File-local tool and source-set scoping:** Tool `tools = [...]` references
  resolve strictly within their declaring file before launch verbs merge
  ([ADR-0017](0017-tool-declared-provisioning.md)), preventing a sourced config
  from pulling tools from the user config. Similarly, `set:NAME` inside a
  sourced file resolves strictly inside that file (qualified `set:ALIAS:NAME` is
  refused there). Project `set:NAME` checks project-local declarations first,
  then `use_mounts`/`use_egress`, then a unique declaring source, failing on
  ambiguity.
- **Tool `mounts` closure:** A tool's `mounts` list inherits across its
  file-local `tools` closure alongside credentials, `persist`, `env`,
  `network_requests`, and `ignore_egress`. The built-in `shell` fallback
  inherits `default_tools` (wildcard `tools = ["*"]` declarations do not
  exist).
- **Bounded load-time validation:** Every declared set's transitive closure is
  cycle-checked and expanded at config load under a global leaf-visit budget,
  holding shared leaf handles without inspecting host mount sources until
  launch.
- **Reserved set names:** Top-level config schema keys (`image`, `dockerfile`,
  `default_tools`, `use_tools`, `use_mounts`, `use_egress`, `mounts`,
  `mount_sets`, `egress_sets`, `network`, `sources`, `tools`) are refused as set
  names to catch TOML table-scoping mistakes immediately.

## Alternatives

- **Restrict `[mount_sets]` to the user config:** Rejected because projects and
  shared sources could not declare reusable sets for their own launches
  ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)).
- **Allow cross-file tool references or bare set names:** Rejected because
  cross-file references let untrusted sources pull user-config grants, and bare
  names conflict with project-relative paths.
- **Allow partial tool overrides or per-set mode overrides:** Rejected to keep
  full tool declarations and leaf-level modes explicit.

## Consequences

- Repeated or nested set references deduplicate cleanly through
  `claim_decision` without changing fork identity (`MountOrigin` affects
  diagnostics only).
- **Accepted gaps:** The leaf-visit budget bounds load-time and catalog
  expansion, while launch-time preparation phases in `mount::prepare`
  (`validate_plan` deduplication and candidate checks) remain quadratic over
  selected mounts.
