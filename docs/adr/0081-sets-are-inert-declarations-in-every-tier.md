# ADR-0081: Sets are inert declarations in every tier

## Status

Accepted.

## Context

Restricting `[mount_sets]` and `[egress_sets]` to the default user config prevented projects and trusted shared configs from declaring reusable mount or egress groups. Treating table presence as an authority claim conflicted with the tier model ([ADR-0076](0076-sources-tables-trust-and-allow.md)), where only selecting sites grant access. Meanwhile, bare set names collided with project-relative host paths, and `set:agent:ro` was ambiguous between a mount mode and an `<alias>:<name>` selector.

## Decision

1. **Sets are inert declarations in every tier.** User config, project config, `allow = true` sources, and `allow = false` sources may all declare `[mount_sets]` and `[egress_sets]`. Declaring a set grants nothing until selected by top-level `mounts`, tool `mounts`, `[network] allow_egress`, another set entry, or `--mount`/`--allow-egress`. An `allow = false` source's sets remain selectable via `set:ALIAS:NAME`. Only the compiled-in template file still refuses set tables by presence.
2. **One reference grammar (`set:NAME` and `set:[ALIAS:]NAME`).** The `set:` prefix is case-insensitive while `NAME` is exact. Two colons after `set:` always mean `ALIAS:NAME` and never a mount mode modifier. Three colons or empty segments fail parsing across all config and CLI sites via one shared `set_scope` kernel ([ADR-0018](0018-machine-checked-boundary-contracts.md)).
3. **Bare host words are refused.** `mounts = ["agent"]`, bare values inside `[mount_sets]`, and `--mount agent` fail with a migration message directing users to `set:agent` or `./agent` (CLI accepts absolute or `~/` paths only).
4. **Project-relative hosts expand lexically.** In config files, any host path not starting with `/`, `~/`, or `$` that starts with `.` or contains `/` expands to `<captured ProjectDir>/<spelling>` without normalizing `..` at load. Guest paths must be absolute, and `$` variable expansion is refused.
5. **Sourced files resolve strictly locally.** Inside a sourced file, `set:NAME` resolves only against that file's own table, and any qualified `set:ALIAS:NAME` (including its own alias) is refused.
6. **Project and CLI resolution order.** Bare `set:NAME` in the project config or on CLI flags resolves project-local first (with cycle checking across local edges), then `use_mounts`/`use_egress`, then a single matching source, failing in conflict if multiple sources match. Qualified `set:ALIAS:NAME` targets `ALIAS` directly without local fallback.
7. **Asymmetric disambiguation.** `use_mounts` and `use_egress` settle bare `set:NAME` lookups in both the project config and CLI `--mount`/`--allow-egress`, whereas `use_tools` ([ADR-0079](0079-declaration-is-the-launch-authority.md)) settles only `default_tools` and never bare launch verbs.
8. **Egress identity and display.** Egress set identity is `(resolved file, exact name)`, deduplicating `set:corp` and `set:home:corp` when both resolve to the same file. Single-file views print the first-use spelling, collisions render `ALIAS:NAME` for sources and bare `NAME` for the project config, and `doctor` prints rows under each authoring file.
9. **Deferred lookup order.** Resolving `set:` references and merging reference-bearing lists run after all source reads and pending-pin checks so unapproved bytes never govern resolution. Project syntax, schema, local cycles, and direct-to-direct mount claims keep parse-time precedence.

## Alternatives

- **Keep user-config-only sets**: rejected because checkouts and trusted shared configs could not define their own policies.
- **Reinterpret bare words via filesystem `stat`**: rejected because config meaning would depend on host checkout directory state.
- **Allow `set:OWN_ALIAS:NAME` inside sourced files**: rejected to keep sourced lookup rules uniform and free of cross-file scope machinery.
- **Make `use_tools` symmetric with `use_mounts`/`use_egress`**: rejected because launch verbs belong to one owning file while set references are multi-file lookups.

## Consequences

- Bare-word mount entries require explicit `set:NAME` or `./PATH` syntax with no deprecation window.
- Unknown bare sets report `Unknown` without consulting an unverified user config's verdict unless the lookup reaches that holder via `set:home:NAME`.
- Shared mount expansion is capped at 65,536 first-visit leaf traversals across the load (`Charge::Exempt` closures do not double-charge beyond holder compilation).
- `doctor` may print two-file shared egress rows under each authoring file rather than strictly in `[[sources]]` order.
