# Contributing to agent-vm

How to build, test, and release `agent-vm`. For end-user usage see [USAGE.md](USAGE.md); for design internals see [ARCHITECTURE.md](ARCHITECTURE.md).

## Standards and conventions

- [CODING_STANDARDS.md](CODING_STANDARDS.md): Rust, bash, documentation, and security standards.
- [AGENTS.md](AGENTS.md): Conventions for coding agents.
- [CONTEXT.md](CONTEXT.md): Canonical domain vocabulary.
- [docs/adr/](docs/adr/): Architecture decision records.
- Search tracked files with `git grep -n <pattern>` (avoid bare `grep -r`, which scans `target/`).
- Test tooling lives in Rust under `crates/harness` ([crates/harness/README.md](crates/harness/README.md)), never host Python ([ADR-0072](docs/adr/0072-no-host-python.md)).

## Building from source

Initialize the recursive `vendor/microsandbox` submodule first:

```bash
git submodule update --init --recursive vendor/microsandbox
```

### macOS (Apple Silicon)

Use the canonical build script (see [macos-build.md](macos-build.md)):

```bash
./script/build/macos.sh        # signed release bundle in target/macos/
./script/build/macos.sh --dev  # faster unoptimized bundle in target/macos-dev/
```

### Linux

```bash
sudo apt-get install -y libcap-ng-dev libdbus-1-dev pkg-config
(cd vendor/microsandbox && JUST_UNSTABLE=1 just build release)
cargo build --release -p agent-vm
./target/release/agent-vm setup
```

`JUST_UNSTABLE=1` is required by the vendored microsandbox justfile. Image sources belong to [agent-vm-images](https://github.com/gregwebs/agent-vm-images) (`vendor/agent-vm-images` is optional and not required to build `agent-vm`).

### Rust toolchain pin

When updating `rust-toolchain.toml`, update all pinned copies (MSRV, CI, release workflow, `macos.sh`, and `macos-build.md`) and verify with:

```bash
./script/check-rust-toolchain.sh
```

## Testing

### Fast local checks (CI gates)

```bash
cargo test -p agent-vm
cargo test -p agent-vm-harness --locked
bash script/test/ci-contracts.sh
```

`script/test/ci-contracts.sh` runs provenance checks, shell linting (`shellcheck`, `bash -n`), harness self-tests, no-host-python checks, ADR uniqueness checks, pin-store upgrade checks, and mutation-ledger anchor/sample compile checks. Run the full script before merging (`--guard-only` skips provenance, contracts, and mutation checks).

### Verifying Verus contracts (optional)

Plain `cargo build`, `cargo test`, and `cargo clippy` require no Verus installation (`verus!` erases to ordinary Rust). To verify boundary contracts locally:

```bash
bash script/install-verus.sh
export PATH="$HOME/.verus/verus-<platform>:$PATH"
CARGO_TARGET_DIR=target/verus cargo verus verify -p agent-vm
# Or run the exact CI check:
bash script/test/verus-verification.sh
```

Use a dedicated `CARGO_TARGET_DIR` so `cargo verus`'s `RUSTC_WRAPPER` does not invalidate ordinary `target/` builds.

### Dependency advisories

Check both lockfiles (`Cargo.lock` and `vendor/microsandbox/Cargo.lock`, so initialize the submodule first) against the RustSec database:

```bash
cargo install cargo-audit --locked --version 0.23.0
bash script/audit-rust-deps.sh
```

A vulnerability fails the check; unmaintained, unsound and yanked crates only warn. Fix a finding by upgrading, or add its ID to that lockfile's ignore list in [script/audit-rust-deps.sh](script/audit-rust-deps.sh) with a reason and a removal condition.

### `CARGO_TARGET_DIR` must not be on a tmpfs prefix

Several integration tests place temporary project directories under `CARGO_TARGET_TMPDIR` (`<CARGO_TARGET_DIR>/tmp`) and assert mirrored guest paths. Pointing `CARGO_TARGET_DIR` at `/tmp`, `/run`, `/dev/shm`, or `/var/run` triggers `/workspace` fallback and fails fast in `tests/support::project_tempdir`. Use an off-tmpfs target directory:

```bash
CARGO_TARGET_DIR=/build/target cargo test -p agent-vm
```

### Build identity in `agent-vm --version`

`crates/agent-vm/build.rs` embeds `AGENT_VM_BUILD_VERSION` at compile time from `AGENT_VM_GIT_SHA`, `GITHUB_SHA`, or `git rev-parse --verify HEAD` (falling back to `unknown`). Nothing queries Git at runtime. By default Cargo watches Git refs and tracked paths so unchanged builds stay incremental; set `AGENT_VM_BUILD_PROVENANCE_STRICT=1` to force re-probing every build (for example after mode-only `chmod` changes).

### Smoke boot

Quickest check that a native build boots a microVM:

```bash
export AGENT_VM_STATE_DIR=/tmp/avm-smoke/state
export HOME=/tmp/avm-smoke/home
export MSB_PATH="$PWD/vendor/microsandbox/build/msb"
cargo build --release -p agent-vm
./target/release/agent-vm setup
```

Always point `MSB_PATH` at the vendored runtime (`vendor/microsandbox/build/msb`) so a separate `msb` on `PATH` does not cause a version or schema mismatch.

### Manual VM-boot and native test harnesses

Real microVM suites run manually on a dedicated idle native host (never in CI). Never modify host DNS, firewall, OS keyring, or managed policy to make a test pass.

| Script | Purpose |
|---|---|
| `script/test/e2e.sh <group>` | End-to-end VM suites (`released-image`, `custom-image`); run `--help` for groups and required env vars |
| `script/test/egress-default-deny.sh [--smoke]` | Native egress enforcement matrix (pass `AGENT_VM_EGRESS_LAN=<host LAN IP>`) |
| `script/test/config-dir-guard-live.sh` | Live VM checks for `~/.config/agent-vm` exposure protection |
| `script/test/persisted-network-live.sh` | Live VM checks for persisted `[network]` grants (requires a clean committed build) |
| `script/test/config-mounts-live.sh` | Live VM checks for config mounts, mount sets, tool mounts, and `--git-mount` |
| `script/test/reclaim-docker-cache.sh [--prune]` | Inspect or explicitly prune Docker BuildKit cache on test hosts |
| `script/test/keychain-contract.sh` | macOS `/usr/bin/security` contract test against a disposable temp keychain (also runs in CI `macos` job) |

Harness notes:

- Use `bash -c`, never `bash -lc`, for in-guest test commands (`/etc/profile` resets `PATH` and drops `/opt/agent/.local/bin`).
- Record manual native evidence in the PR body (commands, candidate/runtime hashes, host/platform, digests, results). Record blocked runs as `BLOCKED: <command> -> <error>`, never as a pass.
- Mutation ledger: CI runs `--check-anchors` and `--check-compiles` on a seeded sample plus every row anchored in a changed path on every PR, plus the full ledger nightly in `.github/workflows/mutation-ledger.yml`. Before merging an API refactor, run:

  ```bash
  cargo build --locked -p agent-vm-harness --bins
  ./target/debug/harness egress-mutations --check-compiles --only <row>
  ```

  To sweep every row anchored in specific changed paths:

  ```bash
  ./target/debug/harness egress-mutations --check-compiles --changed-path <path>
  ```

- Debug-only test seams (`AGENT_VM_TEST_CREDENTIAL`, `AGENT_VM_TEST_SECURITY`, `AGENT_VM_TEST_DEFAULT_IMAGE`, `AGENT_VM_TEST_SECRETSPEC_FAKE`, `AGENT_VM_TEST_ACQUIRE_GATE`, `AGENT_VM_TEST_PIN_GATE`) are compiled out of release builds.

### Isolate `AGENT_VM_STATE_DIR` across worktrees

`agent-vm` shares one flat `MSB_HOME` per `AGENT_VM_STATE_DIR`. When switching between worktrees with different microsandbox schemas, set a short per-worktree state dir (keep macOS paths short to stay under the ~104-byte Unix socket `sun_path` limit):

```bash
export AGENT_VM_STATE_DIR="$HOME/.avm-wt1"
```

## CI workflows

- **`ci.yml`:** Runs on `pull_request`, `push` to `main`, and `push` to `ci/*` branches (use `ci/<name>` for pre-PR verification; do not open a PR from a `ci/*` branch to avoid duplicate runs). Jobs: `contracts`, `test` (3 shards), `lint` (fmt, clippy, single-binary contract, release build on `main`), `build-script`, `macos`, aggregated by `build-and-test`.
- **`verus.yml`:** Verifies all Verus boundary contracts.
- **`mutation-ledger.yml`:** Compiles every mutation-ledger row nightly on `main` and on `workflow_dispatch`.
- **`dependency-audit.yml`:** Runs `script/audit-rust-deps.sh` daily and on `workflow_dispatch` (also on PRs that change it). A red run is the only report.
- **`ci-retry.yml`:** Automatically retries capacity-abandoned zero-step CI jobs.
- **Action pins:** Pin every GitHub Action `uses:` to a 40-char commit SHA with an exact release tag comment (`# v5.1.0`), or `# v1 (<commit date>)` for moving-tag actions like `dtolnay/rust-toolchain`.

## Commit messages

Use a concise "Why / How" style explaining the motivation and trade-offs.

## Release / version bump

Do **not** bump `workspace.package.version` in feature PRs. Bump it directly on `main` at release time in its own commit alongside the refreshed `Cargo.lock`:

```bash
$EDITOR Cargo.toml
cargo build
git commit -am "chore: release vX.Y.Z"
```

Release checklist:

- **Default-tool endpoint evidence:** If agent providers or image versions changed, re-audit [docs/default-tool-network-requests.md](docs/default-tool-network-requests.md) and run the full native egress matrix on the release candidate.
- **Changed initial image recommendation:** Verify published registry/archive correspondence and run `script/test/e2e.sh released-image` on both `amd64` and `arm64` before tagging.

## Submodule merges

To bring `vendor/microsandbox` up to a new upstream release, follow the checklist in [docs/operations/microsandbox-fork.md](docs/operations/microsandbox-fork.md) ([ADR-0093](docs/adr/0093-prefer-upstream-mechanisms-over-fork-patches.md)).

Both `vendor/microsandbox` and `vendor/agent-vm-images` are submodules. When a worktree modifies both a submodule and the superproject, merge the submodule first so the superproject merge resolves cleanly:

1. If working in a separate worktree, push the submodule branch to the main checkout's module store first:
   `git -C <worktree>/vendor/microsandbox push <main-worktree>/.git/modules/vendor/microsandbox <branch>:<branch>`
2. Merge inside the submodule: `cd vendor/microsandbox && git merge --no-ff <branch>`
3. Stage the updated gitlink in the superproject (`git add vendor/microsandbox`) and merge the superproject branch.
