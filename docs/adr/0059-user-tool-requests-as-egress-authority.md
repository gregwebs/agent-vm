# ADR-0059: Tool declarations and egress sets as network authority

## Status

Accepted.

## Context

Repeating destination endpoints by hand across `[network] allow_egress` entries is error-prone and couples every launch configuration to raw host/port lists. Tool definitions already declare `network_requests`, and users need named, reusable destination groups (`[egress_sets]`) across user, project, and sourced configurations without allowing untrusted files or ambiguous syntax to widen egress.

## Decision

### 1. Tool `network_requests` grant directly on launch

Per [ADR-0079](0079-declaration-is-the-launch-authority.md), launching a `[[tools]]` declaration grants its own closure's `network_requests` directly as exact `tcp://HOST:PORT` hostname allowances. Automatic provisioning via `default_tools` folds the same requests for `shell` and direct launches. No `allow_tools` list or `tool:NAME` reference exists (`tool:443` parses as the literal hostname `tool` on port `443`).

### 2. Egress set references (`set:[ALIAS:]NAME`)

`[network] allow_egress` and `--allow-egress` accept `set:NAME` and `set:ALIAS:NAME` to grant the compiled closure of an `[egress_sets]` entry ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)). Declaring `[egress_sets]` is inert on its own and grants nothing unless selected.

- **Tier-scoped resolution.** Inside a sourced file, `set:NAME` resolves strictly within that file's `[egress_sets]`, and qualified `set:ALIAS:NAME` is refused. In the project config or on `--allow-egress`, `set:NAME` resolves project-local first, then `use_egress`, then a unique declaring source, while `set:ALIAS:NAME` targets `ALIAS` directly.
- **Verified trust.** Using `[egress_sets]` or a CLI `set:` reference requires the holding file's trust check ([ADR-0040](0040-persisted-user-network-authority.md)) or source content pin ([ADR-0077](0077-pinned-config-sources.md)) to pass.

### 3. Machine-checked routing, cycles, and bounds

- **Disjoint prefix routing.** `egress_reference::set_reference_claim` (Verus-verified per [ADR-0018](0018-machine-checked-boundary-contracts.md)) claims case-insensitive `set:` ahead of `Allowance::parse` while excluding `set://`, so `set://host` remains a refused scheme. Set names reuse the proved mount-set name grammar (`EgressSetName`).
- **Cycle checks and bounded expansion.** At parse time, an iterative three-color DFS walks every `[egress_sets]` definition (including unreferenced ones) so cycles fail cleanly. Expansion shares one per-load budget (`MAX_EGRESS_SET_EXPANSION_WORK` = 65,536 candidate probes) and deduplicates per set.
- **Grammar re-entry.** Every expanded allowance passes back through `Allowance::parse` (enforced by structural review and source guards) and inherits [ADR-0040](0040-persisted-user-network-authority.md) host-proxy refusals.
- **Attribution.** Identity is `(resolved file, exact name)`. Launch notices, proxy refusals, and `doctor` attribute each expanded destination to its reference and author file.

## Alternatives

- **Bare set names in `allow_egress`.** Rejected because single-label hostnames are already valid allowances, creating syntax ambiguity.
- **YAML/TOML anchors or macros.** Rejected because they cannot cross files and erase the provenance shown in `doctor` and refusal notices.

## Consequences

- Tool closures and `[egress_sets]` eliminate duplicate endpoint lists while preserving file-level provenance and verified-read boundaries.
- `set:P` (even for numeric `P`) always parses as a set reference. A literal host named `set` must be written `tcp://set:P`.
- Repeated set references perform a linear scan over seen reference rows (bounded by file size, not O(1)).
