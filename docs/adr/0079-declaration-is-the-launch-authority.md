# ADR-0079: The declaration is the launch authority

## Status

Accepted.

## Context

Separating tool definitions (`[[tools]]`) from a separate verb enablement list forced every tool declaration to live in two places, left sourced declarations inert unless listed again, and offered no way to disambiguate colliding names in `default_tools` or bare commands. Making each `[[tools]]` block self-authorizing and giving `default_tools` and `use_tools` clear scopes eliminates duplicate authority while keeping bare launches unambiguous.

## Decision

1. **Every `[[tools]]` declaration is a launch verb.** Declaring `[[tools]]` in the user config, project config, or any source (including `allow = false` sources) activates its `command`, `args`, `interactive_shell`, `env`, `credentials`, `persist`, `mounts`, and `network_requests` as a launchable verb. There is no compiled-in tool catalog ([ADR-0083](0083-no-compiled-in-runtime-tools.md)).
2. **Bare vs `<alias>:<name>` resolution.** Every user or sourced declaration is always launchable as `<alias>:<tool>`. For the bare name `<tool>`:
   - A project declaration outranks user and source declarations.
   - Otherwise, if a single user or source declaration claims the name, it takes the bare verb.
   - If two or more claim it, the bare verb is in conflict and refused, naming both `<alias>:<tool>` spellings.
3. **Bare `shell` route belongs to the project or fallback.** A user or sourced `shell` declaration is launchable only as `home:shell` or `<alias>:shell`, never as bare `shell`, so approving a source never hijacks normal shell launches or their `default_tools` grant.
4. **Declaration carries verification state.** Unverified tools-only user configs still load, but launching any tool they declare fails at launch (`an_unverified_user_configs_tool_cannot_launch`). Unapproved `trust = false` sources fail before parsing ([ADR-0077](0077-pinned-config-sources.md)).
5. **`default_tools` provisions bare `shell` and authored direct commands.** Root-only `default_tools` lists merge in order: project config first, then each `allow = true` source in `[[sources]]` order.
   - User and source `default_tools` entries resolve strictly within the declaring file.
   - Project `default_tools` entries accept `<alias>:<tool>` explicitly, or resolve bare names as project-local first, then `use_tools`, then a unique source declaration (otherwise failing in conflict).
   - Grants fold over one shared visited mask covering all six facets: `providers`, `credentials`, `persist`, `mounts`, `env`, and `network_requests`.
6. **Asymmetric disambiguation (`use_tools` vs `use_mounts`/`use_egress`).** The project-only `use_tools = ["<alias>:<tool>"]` resolves bare `default_tools` names without changing bare launch verbs (a conflicting verb still requires `<alias>:<tool>`). By contrast, `use_mounts` and `use_egress` settle bare `set:NAME` lookups in both the project config and CLI `--mount`/`--allow-egress` ([ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)).
7. **Retired wildcard and list keys.** `tools = ["*"]` and the legacy `allow_tools` key are refused wherever readable. Omitted `tools` lists default to `[]`.

## Alternatives

- **Keep a separate `allow_tools` list**: rejected because it splits authority across two keys and leaves sourced declarations inert by default.
- **Let `use_tools` override conflicting bare launch verbs**: rejected because bare command meanings would silently depend on another key instead of failing explicitly.
- **Select bare `shell` by unique name across sources**: rejected because approving a source could grant that source's `shell` the user's `default_tools` closure.
- **Fold `env` and `network_requests` from root tools only**: rejected because child credentials would lack their required env vars and egress destinations.

## Consequences

- Adding a `[[tools]]` block immediately creates a deterministic launch verb (`<tool>` if unique or project-owned, `<alias>:<tool>` always).
- Closure folding uses a single linear visited-mask pass bounded by `MAX_DECLARED_SOURCES` and `MAX_SOURCE_BYTES_TOTAL` rather than a separate edge cap.
- Disallowed (`allow = false`) sources still contribute `<alias>:<tool>` verbs while keeping their `default_tools` inert.
