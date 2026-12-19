# ADR-0013: Add directory-scoped forked mounts

## Status

Accepted.

## Context

A live bind mount keeps host and guest directories coupled, which fits an
active working tree but is unsuitable for reusable configuration imports that
should seed project state once and evolve independently afterward.

## Decision

Add `:fork` (and `:fork:follow-links`) to `--mount` and config mounts, scoped
to host directories ([ADR-0014](0014-narrow-fork-mounts-to-directories.md)):

- **Versioned fork identity.** Key each fork by a versioned identity hash over
  its exact source spelling, normalized guest path, symlink-follow policy, and
  normalized exclusion list (`exclude=REL`).
- **Seed once, then mount owned data.** On the first successful launch, copy
  the resolved host directory into host-managed project state, omitting excluded
  relative paths, protected host Pi credential files
  ([ADR-0020](0020-protect-host-pi-credential-files.md)), and special nodes such
  as sockets, FIFOs, and devices
  ([ADR-0054](0054-omit-nodes-a-fork-seed-cannot-carry.md)). Later launches
  mount the committed `data` directory without reading the host source.
- **Symlink handling.** Copy nested symlinks as symlinks by default.
  `:fork:follow-links` materializes symlink targets inside owned fork data
  instead of adding live external binds.
- **Private store and atomic publication.** Store forks beside guest-visible
  project state inside `O_NOFOLLOW` private `locks`, `staging`, and `forks`
  directories. Hold an exclusive per-identity lock across the `READY` recheck,
  staging copy, manifest write, and same-filesystem atomic rename. Interrupted
  seeds leave unmounted staging that the next lock holder cleans and retries.
- **Fail-closed validation.** A `READY` fork requires a matching versioned
  manifest and a non-symlink `data` directory. Malformed entries fail closed
  rather than auto-reseeding over existing guest state.

```text
ABSENT -- lock --> COPYING (staging) -- atomic rename --> READY
                         | failure or process death
                         v
                    unmounted stale staging, next holder cleans and retries
```

## Alternatives

- **Automatically reseed malformed or missing `READY` forks.** Rejected because
  silent reseeding could overwrite valuable guest-modified state.

## Consequences

- Forks consume disk space equal to their initial copy and never synchronize
  changes back to or from the host source.
- Resetting a fork requires stopping launches using it, deleting the reset
  directory printed by the launcher, and relaunching. Changing any identity
  input creates a separate fork.
- Guarantees process-crash atomic publication, not power-loss durability or an
  atomic snapshot of a host directory modified while copying.
