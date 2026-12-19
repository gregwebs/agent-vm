# ADR-0072: No host Python in repository tooling

## Status

Accepted.

## Context

Repository test and automation tooling previously spanned ~14,000 lines of Python across tracked scripts, inline `python3` calls in shell, and Rust test helpers. Maintaining a second host language created runtime-only failures and duplicated parsing and protocol logic, especially around PTYs, signals, sockets, and timing races.

## Decision

Building and testing the repository requires no host `python3`. All host tooling is Rust or shell:

- **Shell for straightforward automation**: shell scripts handle command sequencing, exit-code checks, environment variables, simple `grep`/`sed`, and `jq` field extraction. Anything involving PTYs, signals, timing races, sockets, servers, concurrency, structured parsing, hashing, or testable branching lives in Rust.
- **One harness crate (`crates/harness`)**: package `agent-vm-harness` (`publish = false`) provides a shared library and a prebuilt `harness` binary (`$HARNESS_BIN_DIR/harness`, never `cargo run`). Boot-free checks run as `#[test]` units from `script/test/ci-contracts.sh`.
- **Independent synchronous oracle**: `crates/harness` does not depend on `agent-vm` and keeps its own minimal models of every wire and file format it tests so format breaks fail loudly. It uses standard threads and sockets, `rustix`, and `rusqlite` without an async runtime or HTTP crate so fixtures control exact wire bytes. `agent-vm` may dev-depend on `agent-vm-harness`.
- **CI guard**: `script/test/no-host-python.sh` fails on any tracked `*.py` file, any `python` call or `.py` reference in `*.sh` or `*.rs` exceeding the exact per-file entry counts in `script/test/host-python-allowlist.txt`, and any `*.md` line claiming that building or testing requires host Python (with no allowlist).

### Allowlisted exceptions

- **Guest-side workloads**: the CPU-evidence `WORKLOAD_SCRIPT` in `crates/agent-vm/src/cpu_evidence/native.rs` and guest-side probes in `script/test/fixtures/egress-probe.sh` execute inside the guest image rather than on the host. Boot-free host controls drive the bash primitives of `egress-probe.sh` via `harness egress-probe`.
- **Test stub names**: harness tests that place a deliberately broken `python3` stub name on a scratch `PATH` mention the name without invoking an interpreter and carry an exact occurrence count in the allowlist.
- **Third-party vendored scripts**: upstream `pyelftools` (`profiling/*.sh` running `libkrunfw`'s `bin2cbundle.py`) is external to this repository.

## Alternatives

- **Keep Python for test tooling**: rejected because it forces a second toolchain and pushes PTY, signal, and socket bugs to runtime.
- **Place the harness inside `crates/agent-vm`**: rejected because test tooling would risk shipping in release builds and grading production code against its own types.

## Consequences

- Host builds and CI test suites run without `python3` installed on the host.
- The strict count-matched allowlist prevents new host Python calls from sneaking in while guest workloads remain isolated until guest images drop Python.
