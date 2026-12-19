# ADR-0041: Single-binary embedded runtime

## Status

Accepted.

## Context

Copying `agent-vm` alone loses its `msb` and `libkrunfw` runtime pair. The SDK
execs `msb`, which dynamically loads `libkrunfw`, and our patched runtime cannot
be replaced with upstream runtime downloads.

## Decision

- **Opt-in `embedded-runtime` feature:** Standard multi-file macOS bundles, npm
  packages, and dev builds remain unchanged.
  `./script/build/macos.sh --single-binary` builds a standalone binary
  (`target/macos-single/agent-vm`) embedding signed `msb` and `libkrunfw`
  payloads verbatim without re-signing.
- **Discovery order:** `MSB_PATH`, then resolved-exe sibling, then reported-exe
  sibling, then source build, and finally embedded-payload unpacking. Checking
  the resolved executable directory before the symlink directory prevents an
  unrelated `msb` beside a symlink from shadowing the runtime.
- **Content-addressed cache:** Unpacks into `<cache_root>/runtime/<id>/{bin,lib}`,
  where `<cache_root>` is `$XDG_CACHE_HOME/agent-vm` (absolute paths only) or
  `$HOME/.cache/agent-vm`, and `<id>` is the first 16 hex digits of SHA-256 over
  both recorded file digests.
- **Atomic staging and fast reuse:** Unpacking runs in the pre-Tokio prologue
  into a `0700` staging directory, verifies exact lengths and full SHA-256
  digests, fsyncs, and atomically renames (`0755`/`0644`), pinning `MSB_PATH`
  and `MSB_LIBKRUNFW_PATH` before SDK lookup. Warm reuse checks regular-file
  existence and recorded byte lengths rather than re-hashing ~63 MB on every
  invocation. Mismatches fail closed with a removal hint instead of
  self-healing.
- **Rejected-launch invariant:** Unpacking writes outside `AGENT_VM_STATE_DIR`,
  so rejected launches keep the project state directory empty. `doctor` reports
  the cache path without unpacking.

## Alternatives

- **Unpack into `$TMPDIR` or `MSB_HOME`:** Rejected. `$TMPDIR` is ephemeral,
  and `MSB_HOME` violates rejected-launch state emptiness.
- **Hash both binaries on every reuse:** Rejected due to per-invocation CPU
  overhead.
- **Self-heal on reuse length mismatch:** Rejected because silent replacement
  hides damaged or tampered runtimes.

## Consequences

- Single-binary distribution requires copying only one file on macOS while
  keeping signed runtime entitlements intact.
- **Accepted gaps:** Warm reuse checks only final-component file type and length
  (not full SHA-256 or parent directory symlinks), old payload directories and
  stale `.stage-*` directories are not garbage-collected, `fsync` does not issue
  `F_FULLFSYNC`, writable guest mounts over `<cache_root>` are not separately
  guarded, embedded mode overrides inherited `MSB_LIBKRUNFW_PATH`, and non-macOS
  builds require explicit payload source variables.
