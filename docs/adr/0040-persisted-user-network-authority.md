# ADR-0040: Persisted user network authority

## Status

Accepted.

## Context

Reading `[network]`, `mounts`, `[mount_sets]`, `[egress_sets]`, or
`default_tools` from `$HOME/.config/agent-vm/config.toml` grants persistent
launch authority. While [ADR-0038](0038-config-dir-exposure-guard.md) blocks
guest writes to `~/.config/agent-vm/`, a user config could still be a dotfile
symlink pointing into a writable checkout or carry unsafe permissions or extra
hard links. Tools-only or image-only dotfile symlinks must continue working
without silently trusting authority fields.

## Decision

- **Schema and tiers:** `[network]` is accepted in
  `~/.config/agent-vm/config.toml`, the host-managed project config
  (`projects/<project-id>/config.toml`,
  [ADR-0073](0073-host-managed-project-config.md)), and `allow = true` sources
  ([ADR-0076](0076-sources-tables-trust-and-allow.md)), and is refused by
  presence in the compiled-in catalog. Supported keys are
  `allow_internet_egress`, `allow_lan`, `allow_host`, and `allow_egress`
  (numeric IPs/CIDRs, TLS hostnames per
  [ADR-0037](0037-hostname-egress-allowances.md), or `set:[ALIAS:]NAME` per
  [ADR-0081](0081-sets-are-inert-declarations-in-every-tier.md)). Unknown keys
  fail without echoing values.
- **Presence-triggered verified read (default user config):**
  `config_authority::verify` opens the file once with `O_NOFOLLOW` (falling back
  to a following read tagged `ThroughSymlink` on `ELOOP`), reads bytes and
  `fstat` metadata from that descriptor, and measures:
  1. Immediate parent directory is a directory owned by the effective user and
     not `go-w`.
  2. File was reached directly (not a symlink), is regular, owned by that user,
     not `go-w`, and has `nlink == 1`.
  When `[network]`, `mounts`, `[[tools]].mounts`, `[mount_sets]`,
  `[egress_sets]`, or `default_tools` is present in
  `~/.config/agent-vm/config.toml`, any failure refuses config load with
  field-specific diagnostics (`AuthoritySubject`). When none of those triggers
  is present, the file loads (keeping symlinked tools/image dotfiles working)
  while storing a `ReferenceTrust` verdict that refuses launching a `[[tools]]`
  declaration from that file unless verification passed
  ([ADR-0079](0079-declaration-is-the-launch-authority.md)).
- **Unconditional verification on project and trusted configs:** Project configs
  (`projects/<project-id>/config.toml`), `trust = true` sources, and JSON
  authority stores (`allowances.json`, `pins.json`, `github-repos.json`) share
  the same `config_authority` kernels (`authority_dir_refusal`,
  `authority_refusal`) unconditionally
  ([ADR-0073](0073-host-managed-project-config.md),
  [ADR-0076](0076-sources-tables-trust-and-allow.md),
  [ADR-0086](0086-host-managed-github-repo-allowlist.md)).
- **Per-launch resolution:** `resolve_grant` gives explicit CLI boolean flags
  (`--allow-*=true/false`) precedence over persisted `[network]` booleans. CLI
  `--allow-egress` entries form a canonically deduplicated union with persisted
  `allow_egress`.
- **Verus contracts:** `config_authority::authority_refusal`,
  `authority_dir_refusal`, `authority_required`, and `resolve_grant` prove
  acceptance/refusal precedence, presence triggering, and group precedence
  ([ADR-0018](0018-machine-checked-boundary-contracts.md)).

## Alternatives

- **Verify every user config at load:** Rejected because it breaks symlinked
  tools-only/image-only dotfile setups.
- **Verify metadata in a second read after parsing:** Rejected because bytes and
  metadata could diverge.
- **Use a descriptor-anchored `openat` for the user config:** Rejected because
  an actor able to race the path check and file open can already redirect an
  ancestor open.

## Consequences

- Symlinked user configs without authority fields continue loading, while any
  authority field or tool launch requires a regular, singly linked, user-owned,
  non-`go-w` file in a user-owned, non-`go-w` parent directory.
- **Accepted gaps:** In the user tier, the immediate parent is checked by path
  after the read (and followed if it is itself a symlink), and ancestors, ACLs,
  and replacement races remain accepted under the stable-route assumption paired
  with [ADR-0038](0038-config-dir-exposure-guard.md). Saved hostnames paired with
  an ambient host HTTP proxy refuse launch until cleared.
