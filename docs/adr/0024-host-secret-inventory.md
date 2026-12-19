# ADR-0024: Host-side secret inventory for agent-vm secret

## Status

Accepted.

## Context

`agent-vm secret` (`set`, `ls`, `rm`) stores user-supplied API keys in the host
OS credential store (`keyring`: macOS Keychain, Linux Secret Service). Three
constraints govern its design: `keyring` provides no portable enumeration API,
the credential store namespace is host-wide while `AGENT_VM_STATE_DIR` varies
per worktree, and `keyring`'s macOS `delete()` returns `Ok(())` without
verifying deletion.

## Decision

- **Names-only inventory in user config.** Track stored service names in
  `~/.config/agent-vm/secret-inventory.json` (`0600`, version `1`,
  `services: [...]`) inside a `0700` directory with `.secret-inventory.lock`
  (`0600`). Path resolution uses `config`'s `$HOME` helper (ignoring
  `XDG_CONFIG_HOME` and `AGENT_VM_STATE_DIR`) so per-session env vars cannot
  relocate host credentials. The inventory holds only names, never values, and
  confers no authorization. Corrupt or unknown-version files fail hard on every
  verb without silent reset.
- **Keychain namespace and single authorized reader.** Store secrets under
  service `dev.agent-vm.credentials` (`entry_key`) and keep `.agent-vm-doctor`
  reserved for read-only availability probes. Only the launch credential
  resolver reads stored values
  ([ADR-0025](0025-yaml-credential-shielding.md)), re-applying `SecretValue`
  validation on read (`InvalidValue` distinct from `Missing`). `secret ls`,
  `doctor`, and diagnostics never read or render secret bytes.
- **Canonical lowercase names and credential-shape warnings.** Accept names of
  1..=64 bytes matching `[a-zA-Z0-9._-]` starting with `[a-zA-Z0-9]` and fold
  to ASCII lowercase ([ADR-0018](0018-machine-checked-boundary-contracts.md)).
  Because realistic API keys match this syntax,
  `ServiceName::looks_like_a_credential` prints a value-free stderr warning
  before `set` and `rm` for known key prefixes or long mixed tokens. Declared
  refusal arguments and a whitelist-scrubbed clap error path prevent `secret set
  SERVICE VALUE` from echoing secrets.
- **Inventory-first `set` and probe-verified `rm`.** `set` adds the name to
  the inventory before calling `backend.set` so a stored secret is never hidden
  from `ls`. `rm` deletes the keychain entry, re-probes to verify `Absent`, and
  removes the inventory row only after confirmed absence (while still removing
  listed-only or unlisted-present entries).
- **Closed error boundary and no plaintext fallback.** Map `keyring::Error` at
  one boundary into a `Copy` enum (`AccessDenied`, `Unavailable`, `Ambiguous`,
  `Rejected`, `Unknown`, `Unresponsive`, `InventoryBusy`) so platform errors
  never expose secret bytes. Unavailability fails closed with no plaintext file
  or environment fallback.
- **Bounded lock waits and bounded reads.** `SecretStore` serializes `set`,
  `rm`, and `ls` with `host_paths::flock_exclusive_within` (polling
  `LOCK_EX | LOCK_NB` up to 60 s on TTY stdin, 5 s otherwise) and prints one
  stderr warning after 2 s of contention. `BoundedKeychainReads` runs `get`,
  `probe`, and `doctor`'s lock-free availability check (5 s bound) on a helper
  thread, printing one stderr warning after 2 s and abandoning stalled calls
  without joining. Writes (`set`, `delete`) stay unbounded so a reported failure
  cannot silently commit afterward.

## Alternatives

- **Store the service list inside a keychain entry or fall back to plaintext
  files.** Rejected because a locked keychain would hide the listing and
  plaintext files violate keychain isolation.
- **Allow unbounded `flock` waits or unbounded reads.** Rejected because locked
  keychains or Secret Service prompts would hang launches indefinitely without
  diagnostics.

## Consequences

- `ls` shows `missing` for drift-in rows and exits non-zero when any entry is
  `unavailable:`. An empty inventory exits zero without probing the store.
- `atomic_write` renames without `fsync`, so power loss can drop a recent
  inventory update without losing the underlying keychain value.
- macOS resolves the login keychain from `$HOME` and binds ACL prompts to the
  binary's code-signing identity. Linux CI tests `SecretStore` through an
  in-memory `KeychainBackend` stub, leaving `SystemKeychain` and interactive
  `termios` hidden-line entry outside automated CI coverage.
