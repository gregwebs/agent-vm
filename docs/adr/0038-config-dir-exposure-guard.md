# ADR-0038: Refuse writable exposure of the authority config directory

## Status

Accepted.

## Context

`$HOME/.config/agent-vm/` stores launch authority (`config.toml`,
`credentials.yaml`, `projects/<project-id>/config.toml`, `allowances.json`,
`pins.json`, and `pin-*.toml` snapshots), while `<state-root>/<hash>.sessions/`
and `MSB_HOME` hold session control sockets and runtime state. A guest able to
write to the config directory can plant a normal user-owned `0644` file or link
for a later launch, defeating read-time owner, mode, and symlink checks. The
exposing launch itself must be refused.

## Decision

- **Unconditional pre-boot exposure guard:** `protected_config_dir.rs` measures
  once in `mount::prepare` before state creation, fork preparation, credential
  capture, or boot. It checks project, state, guest-home, and explicit writable
  live binds. `:ro` and `:fork` are exempt for directory ancestors, while any
  bind in any mode whose root is or lies inside `<hash>.sessions` is refused.
  Discovered `follow-links` targets are filtered by writability.
- **Measured homes and targets:** Measures raw `$HOME` and account `pw_dir`
  (deduplicated) for `~/.config/agent-vm`, `projects/`, existing
  `projects/<entry>/`, `<hash>.sessions`, and `MSB_HOME`.
- **Resolution walk and prospective matching:** Walks symlink text (failing
  closed on errors or more than 40 hops) instead of checking only resolved
  ancestors, recording every directory in which a name is looked up so dangling
  links into future state or guest-home paths (`<state>/<hash>/home/.config`)
  are caught. Anchors match by `(dev, ino)` and canonical containment. Missing
  component suffixes compare conservatively: names may match unless both are
  plain (`[A-Za-z0-9._-]` with no trailing `.`) and differ other than in ASCII
  case, protecting case-insensitive volumes without per-filesystem tables.
  Relative state roots anchor at the captured launch cwd.
- **Unconditional one-name check (`nlink == 1`):** Refuses every launch if any
  measured regular `config.toml`, `projects/<entry>/config.toml`,
  `allowances.json`, or `pins.json` has `nlink != 1`, blocking hard-link
  laundering across launches. Any `lstat` error other than `NotFound` on
  `allowances.json` also refuses.
- **Protected pin snapshots:** For `projects/<entry>/`,
  `protected_config_dir::project_store_file_links` requires
  `pin-<32hex>-<64hex>.toml` snapshots to be regular, user-owned, non-`go-w`, and
  singly linked (`nlink == 1`). The current store scan fails closed past `2048`
  entries, and sibling store scans share an `8192`-work budget (warning if
  bounded, while read-time SHA-256 checks still protect snapshots).
- **Verus contracts:** Four kernels in `protected_config_dir` prove the
  one-name rule, conservative name matching, existing first-hit containment, and
  prospective first-hit containment
  ([ADR-0018](0018-machine-checked-boundary-contracts.md)).

## Alternatives

- **Read-time checks alone or guard only when `[network]`/`mounts` exists:**
  Rejected. A guest could plant authority files before the next launch reads
  them.
- **Reuse Pi's `measure_file`:** Rejected. Pi's resolved-only walk misses
  dangling directory symlinks and combines advisories with `:ro` and `:fork`
  refusals.
- **Walk bind subtrees for nested mount aliases or pin runtime bind
  descriptors:** Deferred outside this guard.

## Consequences

- Launching from `$HOME` or binding `~` or `~/.config` writable is refused. Users
  run from a project directory, use `:ro`, bind narrower paths, or move
  `AGENT_VM_STATE_DIR`.
- Hard-linked authority files block every launch until extra links are removed.
- **Accepted gaps:** Nested host mount aliases below an existing bind root,
  post-check pathname swap races before runtime bind, `credentials.yaml` hard
  links (though `credentials.yaml` is read `O_NOFOLLOW`), ACLs, third `HOME`
  values, filesystems violating the plain-name assumption, and host-created
  mid-session links remain outside this guard.
