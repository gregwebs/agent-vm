# agent-vm-harness

Rust test-harness tooling ([ADR-0072](../../docs/adr/0072-no-host-python.md)). Shell test suites call this compiled `harness` binary instead of host Python.

## Design principles

- **Independent oracle:** Does not depend on `agent-vm` and maintains its own parsers/models so format regressions break tests visibly. (`agent-vm` may dev-depend on `agent-vm-harness`, never the reverse.)
- **One binary, subcommand per harness:** Build once and invoke by path; scripts never run `cargo run`.
- **Unit tests in CI:** `script/test/ci-contracts.sh` runs `cargo test -p agent-vm-harness --locked`.
- **Mutation ledger (`egress-mutations`):**
  - `--check-anchors` verifies every mutation's find text still exists (runs in `ci-contracts.sh`).
  - `--check-compiles` compiles mutated targets: a seeded sample plus every row anchored in a changed path in `ci-contracts.sh`, and the full ledger nightly in `.github/workflows/mutation-ledger.yml`.
  - `--evidence DIR` runs the full manual native mutation matrix verifying each control catches its mutant.
- **Shared PTY/signal primitives (`src/pty.rs`):** Used by `detached-run`, `launcher-standin`, and `direct-terminal` for pseudoterminal raw mode, signal relay, deadlines, and process-group cleanup (`OwnedChild`).

## Calling from shell

```sh
cargo build --locked -p agent-vm-harness --bins
"${HARNESS_BIN_DIR:-$REPO_ROOT/target/debug}/harness" --version
```

`ci-contracts.sh` exports `HARNESS_BIN_DIR` from `cargo metadata` so custom `CARGO_TARGET_DIR` or `build.target` settings resolve cleanly.

## Shell vs. Rust boundary

Use shell only to sequence commands, check exit codes, set env vars, or run simple `grep`/`sed`/`jq` one-liners. Put PTYs, signals, sockets, concurrency, non-trivial parsing, hashing, and branching logic here in Rust (see [CODING_STANDARDS.md](../../CODING_STANDARDS.md)).
