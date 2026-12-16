# Contributing to agent-vm

How to build agent-vm from source and the conventions for developing it.
See [README.md](README.md) for an overview and [USAGE.md](USAGE.md) for
the end-user reference.

## Coding standards & conventions

- [CODING_STANDARDS.md](CODING_STANDARDS.md) — documentation, bash,
  coding, and security standards for this repo.
- [AGENTS.md](AGENTS.md) — conventions for coding agents (Claude Code,
  Codex, etc.) working on this repo.
- [docs/adr/](docs/adr/) — architecture decision records for the
  important technical trade-offs.
- We use the /verus skill for writing proofs
- Search tracked content with `git grep -n <pattern>`; a bare `grep -r` from the
  repository root walks hundreds of GB of `target/` build artifacts, so exclude
  them: `grep -rn --exclude-dir={target,vendor,.git,node_modules} <pattern>`.

## Build from source

You ned recursive submodules:

```bash
git submodule update --init --recursive vendor/microsandbox
```

On Apple Silicon macOS, follow the [canonical macOS guide](macos-build.md).
The workflow is directly executable and does not require `just`:

```bash
./script/build/macos.sh
```

While iterating on `agent-vm`'s Rust source, use `./script/build/macos.sh --dev` for a much faster unoptimized build published to
`target/macos-dev/` — see [Fast development build](macos-build.md#fast-development-build).

On Linux, install the host development packages, build the vendored runtime through its supported recipe, and then build agent-vm:

```bash
sudo apt-get install -y libcap-ng-dev libdbus-1-dev pkg-config
(cd vendor/microsandbox && JUST_UNSTABLE=1 just build release)
cargo build --release -p agent-vm
./target/release/agent-vm setup
```

`JUST_UNSTABLE=1` is required because the vendored justfile uses `just`'s
unstable `[script]` attribute.

Source builds use the vendored recipe's `vendor/microsandbox/build/msb`
artifact; `agent-vm setup` acquires and verifies the selected registry image but
does not build `msb`.

Use packaged `agent-vm image build --tag REF --builder NAME CONTEXT` for explicit
Dockerfile builds, or `agent-vm image import --docker REF [--tag REF]` (an archive
needs `--tag REF`) for finished images. Both initialize the same cache as
launch; no prewarming builtin or source importer is needed. Image authoring and
publication belong to [agent-vm-images](https://github.com/gregwebs/agent-vm-images).
Optionally initialize its contributor pin with
`git submodule update --init vendor/agent-vm-images`; Cargo and macOS bundle
builds need only the recursive microsandbox submodule, not image sources.

The pinned Rust toolchain (`rust-toolchain.toml`) is copied by hand into a
few other files (Cargo's MSRV, CI, the release workflow, the macOS build
script, and its docs). After bumping the pin, run
`./script/check-rust-toolchain.sh` — it's a sub-second local check that
fails closed with an actionable diagnostic for every copy left stale.

The CI pre-build gate is `script/test/ci-contracts.sh`: it checks runtime source
provenance, runs the harness contracts, and syntax-checks (`bash -n`) and lints
(`shellcheck`) every script the workflow runs. Run it locally with shellcheck
installed (`brew install shellcheck` on macOS, `sudo apt-get install -y
shellcheck` on Debian/Ubuntu); the full gate also needs the recursive submodule,
a working Cargo toolchain, and `jq`/`shasum` for the contract suites.

`--guard-only` is not the gate. It runs the guard rails alone — no
provenance, no contracts, and **neither mutation check** (`harness
egress-mutations --check-anchors`, `--check-compiles`) — so it is green on trees
where CI's `contracts` job is red. It exists as a test seam for the guards' own
tests; use it only when the submodule is absent and you know the rest of the
gate is not what you are checking. Anything destined for `main` runs the whole
script.

Test tooling is the `agent-vm-harness` crate (`crates/harness`), not Python:
see [ADR-0072](docs/adr/0072-no-host-python.md) and
[its README](crates/harness/README.md). Add a subcommand, build it once with
`cargo build --locked -p agent-vm-harness --bins`, and call the `harness` binary
from shell by path. `script/test/no-host-python.sh` fails the gate on new host
Python.

### Verifying contracts locally (optional)

A few pure boundary predicates carry machine-checked Verus contracts
([ADR-0018](docs/adr/0018-machine-checked-boundary-contracts.md)). **Verus is not
needed for an ordinary build**: `cargo build`, `cargo test` and `cargo clippy` work
with no Verus on `PATH`, because a `verus!` block erases to ordinary Rust. CI verifies
the contracts in [`.github/workflows/verus.yml`](.github/workflows/verus.yml), which is
the single source of truth for the pinned release, its digest, and how it is installed.

To run the same check locally, install that release with `script/install-verus.sh`,
which verifies the downloaded asset against the digest pinned in `verus.yml` for
your platform, then add its directory to `PATH` and run from the repository root:

```bash
export PATH="$HOME/.verus/verus-<platform>:$PATH"
CARGO_TARGET_DIR=target/verus cargo verus verify -p agent-vm
```

`CARGO_TARGET_DIR` matters: `cargo verus` sets `RUSTC_WRAPPER`, which is part of
cargo's fingerprint, so sharing one `target/` with ordinary builds makes every switch
a full rebuild. Expect a few minutes the first time and a few seconds thereafter.

The `rust-dev` example custom image in agent-vm-images pre-installs this same pinned
release for an in-VM agent on `linux/amd64`; see its
[README](https://github.com/gregwebs/agent-vm-images/blob/main/examples/layers/README.md#rust-development).
Its Rust/Verus pins mirror `rust-toolchain.toml`/`verus.yml` and are updated in
agent-vm-images after a bump here.

`bash script/test/verus-verification.sh` runs exactly what CI runs: the verification
plus the assertion that it actually verified something, then a pair of throwaway
fixtures proving the verifier can both pass and fail. It reports an installed but
not-on-`PATH` Verus with the `export` line that fixes it, so the two failure modes
are never confused.

### Build identity in `agent-vm --version`

`agent-vm --version` (and `-V`) report the release number **and the source
revision the binary was built from** (issue #335):

```text
agent-vm 0.3.4 (08f515f2c4f8a1c3c9d2b7e6a5f4c3b2a1908f7e)
agent-vm 0.3.4 (08f515f2c4f8a1c3c9d2b7e6a5f4c3b2a1908f7e, dirty)
agent-vm 0.3.4 (08f515f2c4f8a1c3c9d2b7e6a5f4c3b2a1908f7e, state unknown)
agent-vm 0.3.4 (unknown)
agent-vm 0.3.4 (unknown, dirty)
```

The full object id is embedded at **build** time by `crates/agent-vm/build.rs`
as `AGENT_VM_BUILD_VERSION`; nothing looks at Git at runtime, so a copied
binary reports the same line on a machine without Git. The revision is chosen
in this order: a valid full `AGENT_VM_GIT_SHA`, then a valid `GITHUB_SHA`, then
`git rev-parse --verify HEAD` in the build's own repository, then `unknown`.
Overrides must be exactly 40 or 64 hexadecimal characters (lowercased); an
invalid override is ignored with a value-free warning when the probe executes. `dirty` means tracked
files (staged, unstaged, deleted, or tracked changes inside initialized
submodules) differ from HEAD; untracked and ignored files do not mark a build
dirty. Shallow clones, detached HEADs, linked worktrees, packed refs and
submodules all work; a tarball or an unversioned directory nested in another
checkout degrades to `unknown` rather than adopting the outer repository's
identity. A build where metadata could not be measured still succeeds.

The line is build metadata, not authenticity: it is inside the artifact, so it
can be fabricated, and it attests only the tree that was present when the probe
ran. See [ARCHITECTURE.md](ARCHITECTURE.md#runtime-provenance-and-platform-profiles).

```text
build.rs (overrides + Git) → embedded AGENT_VM_BUILD_VERSION
                          → --version / -V (no runtime Git)
                          → harness check + current source status
                            ├─ clean full match → native driver
                            └─ otherwise → retained evidence, refusal
```

#### Default invalidation, and the accepted blind spot

By default the build script emits precise Cargo watchers for every Git-resolved
input that decides the identity: HEAD, the index, packed refs, each link of the
HEAD symbolic-ref chain, the worktree `.git` marker, every tracked path, and
recursively every initialized submodule. With complete, representable discovery,
unchanged builds stay fresh, so `cargo build` is a no-op.

No Git, failed/incomplete metadata queries, unsafe watcher paths, or dangling
tracked symlinks without a bounded parent watcher instead retain safe partial
watchers and emit a fixed warning
plus `build.rs/agent-vm-provenance-always-rerun`. This exceptional default
fallback re-probes and recompiles the launcher every invocation until discovery
recovers. Dangling links are not silently omitted: a localized parent-directory
watch detects deletion, retargeting and replacement. Parents at a worktree root
or enclosing the package/current build outputs instead use the fallback, because
Cargo scans directories recursively and would include generated build trees.
Localized parent watches also invalidate on other changes within that subtree.

Cargo compares mtimes, not file modes or ctime. A mode-only `chmod` of a
tracked file, or replacing a tracked file with a symlink to an older-mtime
target, is therefore invisible by default and the cached clean label can
survive. **This is an accepted limitation**, not a clean-tree guarantee; the
persisted-network harness independently measures the current source status, so
it still refuses to launch from a currently dirty tree.

If you need to close those gaps, opt in explicitly:

```sh
cargo build -p agent-vm                                                # cheap, precise
AGENT_VM_BUILD_PROVENANCE_STRICT=1 cargo build -p agent-vm             # re-probe every build
```

Strict mode adds an unsatisfiable `build.rs/agent-vm-provenance-always-rerun`
dependency, so the probe (and the launcher rustc/link step) run on every build.
Only `unset`, empty, `0` and `1` are accepted; any other value — Unicode or not
— is a hard, value-free error **when the probe runs**. Because Cargo's env
fingerprint collapses absent and non-Unicode to the same absent, an
absent-to-non-Unicode-only transition may reuse a cached default build with no
diagnostic; that residual is accepted. Unset or `0` restores the cheap behavior
after one transition build. **No script, CI job or harness enables strict
mode**, and the persisted-network acceptance does not require it.

`bash script/test/build-provenance-contract.sh` drives the real build script in
owned miniature Cargo/Git workspaces (controls B1–B19; needs the pinned Cargo,
a working Git and the built `harness`). It is in `script/test/ci-contracts.sh`.

### `CARGO_TARGET_DIR` must not be on a tmpfs prefix

Several boot-free integration tests (`launch_boundaries.rs`,
`mount_fork.rs`, `mount_protected_pi.rs`) deliberately place their project root
under `CARGO_TARGET_TMPDIR` so `LaunchMounts::resolve_project_guest_path` in
`launch_mounts.rs` mirrors the host path into the guest instead of falling back
to `/workspace`; the mirrored
path is what they assert on. `CARGO_TARGET_TMPDIR` is `<CARGO_TARGET_DIR>/tmp`,
so pointing `CARGO_TARGET_DIR` at `/tmp`, `/run`, `/dev/shm` or `/var/run` — a
common container and CI pattern — puts that root under a guest tmpfs prefix, and
the tests would fail on their mirrored-path assertions as if the product were
broken. The shared harness helper `tests/support::project_tempdir` detects this
and fails fast with a message naming the precondition. Run those tests with an
off-tmpfs target dir:

```bash
CARGO_TARGET_DIR=/build/target cargo test -p agent-vm
```

The requirement is on the **canonicalized** project scratch path (the
`CARGO_TARGET_TMPDIR` under `CARGO_TARGET_DIR`): it must avoid the guest
prefixes `/tmp`, `/run`, `/dev/shm` and `/var/run`. The default
`CARGO_TARGET_DIR=target` (inside the checkout) already satisfies this, provided
the checkout is not itself under one of those prefixes — a checkout at
`/tmp/agent-vm` would not. On macOS `/tmp` is only a symlink to `/private/tmp`;
the check runs on the canonicalized path, which is off-prefix, so it passes
there.

### Smoke boot (start here)

The cheapest boot check: one command, minutes, no Docker, no release assets and no
dedicated host. Run it before concluding anything about the host. It does not
substitute for `e2e.sh` below.

```sh
export AGENT_VM_STATE_DIR=/tmp/avm-smoke/state   # private MSB_HOME (ADR-0004)
export HOME=/tmp/avm-smoke/home                  # private config + credentials
export MSB_PATH="$PWD/vendor/microsandbox/build/msb"   # the msb this build pins
cargo build --release -p agent-vm
./target/release/agent-vm setup                  # acquires the pinned image, then boots a
                                                 # verification sandbox
```

`MSB_PATH` is the part that matters. The `msb` on `PATH` is often a different
installation — Homebrew, a packaged release, another checkout — and agent-vm
requires the exact build it was vendored against. A command that failed against
the wrong `msb` is evidence about that binary, not about the host.

Two failures that look environmental and are not:

* `... reports version "X", but this agent-vm build vendors official Microsandbox Y`
  — wrong `msb`. Point `MSB_PATH` at `vendor/microsandbox/build/msb`.
* `database schema is newer than this msb binary` — a newer agent-vm already
  forward-migrated this state root, and migrations are one-way. Give each build its
  own `AGENT_VM_STATE_DIR`, or recover with `agent-vm doctor --reset-msb-db`.

A smoke boot that fails is a **blocked run**: report the exact command and the
exact error. It is not evidence that VMs cannot boot on this host.

### End-to-end (VM-boot) tests (optional)

Real microVM tests do not run in CI. `script/test/e2e.sh` is the single manual
entry point; its `--help` lists the groups and every input, so they are not repeated
here. Use a dedicated serial native host, no concurrent agent-vm/msb VMs, compatible
managed runtime policy and no matching GHCR/loopback credentials in the OS keyring.
Never edit operator policy/keychain to make a test pass.

Every launcher the run is pointed at must report `--version` at or above 0.8.8:
0.8.8 is this branch's minimum contract, and
`candidate_reads_host_managed_config` refuses anything older before the first
row. 0.8.1 brought the host-managed project tier, flat `sources` and the
project-first image precedence; 0.8.2 brought explicit tool authorization
(ADR-0075); 0.8.3 brought `[[sources]]` tables with independent `trust` and
`allow` (ADR-0076); 0.8.4 pins every `trust = false` source before decoding
(ADR-0077); 0.8.5 writes the root project `image` through the verified writer
(ADR-0078); 0.8.7 moved set references to `set:[ALIAS:]NAME`, made a bare mount
word a refusal, added `./` host paths and `use_mounts`/`use_egress`, and made
`[mount_sets]`/`[egress_sets]` legal declarations in every tier (a sourced file
resolves `set:NAME` inside itself; a project nests other files' sets with
`set:ALIAS:NAME`), which is the complete #738 dialect; 0.8.8 removed the
compiled-in tool catalog, so a no-config launch lists only the `shell` fallback
and an unconfigured template verb is refused with the `tools print` commands
(ADR-0083). An older
candidate reads a fixture from the wrong path, launches a `[[tools]]` block this
branch treats as inert, accepts unapproved sourced bytes, rejects every seeded
project config as a schema error, exercises the old host-record setter, reads a
bare set name as a set, or executes shipped tools a fixture never declared — and
passes the rows for the wrong reason. The floor is a
version string, so `candidate_reads_the_738_mount_grammar` also asks the binary
itself: a bare mount word must be refused with the migration, and the same list
written with `set:NAME` must load and print the user row. This floor does not
claim the present VM fixtures exercise the pin gate.

For released-image, first authenticate/download both v0.1.3 archives using the
[source-pinned image-owner release interfaces](https://github.com/gregwebs/agent-vm-images/blob/main/docs/standard-image-releases.md).
This host-side preparation is not an installed-launcher source dependency.
Build an owned clone under `target/verify-265-source`, initializing only
`vendor/microsandbox`; build/test/check there and run `./script/build/macos.sh`.
Relocate the **complete signed bin/lib bundle** outside the checkout, then
remove only that owned disposable clone so its baked Cargo source path is absent.
Record that clone's canonical path in `AGENT_VM_E2E_BUILD_SOURCE_DIR` and bind it
to the candidate through the reviewed build logs; the join asserts that declared
path is absent. This is an operator-provided provenance binding, not detection: the
join cannot tell whether the declared directory really built the candidate, so the
reviewed logs must establish the correspondence. The helper never deletes or moves
anything — only the operator removes the owned checkout after relocation. Never
deinitialize or move the operator's image submodule. On native Linux use locally packed main/platform npm tarballs with
matching reviewed runtime/firmware and versions, installed with
`npm install --prefix OWNED_PREFIX --ignore-scripts` (not global links). Linux npm
installation cannot be demonstrated on macOS.

The released-image gate needs `node` for an installed npm dispatcher candidate (the
Linux route). It is resolved from the caller `PATH` before environment isolation —
so an nvm or `/usr/local` install works — or supplied explicitly in
`AGENT_VM_E2E_NODE` as an absolute path; the dispatcher is then invoked through that
vetted interpreter rather than bypassing it for the native binary.

```bash
AGENT_VM_RELEASE_BIN=/absolute/relocated/bin/agent-vm \
AGENT_VM_E2E_RELEASE_ASSETS_DIR=/short/verified/assets-arm64 \
AGENT_VM_E2E_OTHER_ASSETS_DIR=/short/verified/assets-amd64 \
AGENT_VM_E2E_BUILD_SOURCE_DIR=/absolute/owned/build/clone \
  bash script/test/e2e.sh released-image
# On native amd64 reverse the architecture directories. An npm-installed
# candidate may add AGENT_VM_E2E_NODE=/absolute/vetted/node.
AGENT_VM_BIN=/absolute/debug/bin/agent-vm \
AGENT_VM_DEV_BIN=/absolute/debug/bin/agent-vm \
AGENT_VM_RELEASE_BIN=/absolute/release/bin/agent-vm \
  bash script/test/e2e.sh custom-image
```

The group pins the vendored runtime this checkout built —
`vendor/microsandbox/build/{msb,agentd,libkrunfw.5.dylib}` — so every selected
row, the boot-free `harness-negative` one included, needs those files on disk. A
signed bundle is not one of them. `--dev` publishes the same runtime as
`build/msb-dev` and `target/macos-dev/`, so a dev-only worktree can run the group:
the script takes `build/msb` when it exists and otherwise `build/msb-dev`, and
says which one it bound. The release launcher rows still need a release build
(`AGENT_VM_RELEASE_BIN`, default `target/macos/bin/agent-vm`) and refuse to skip
without one, so build release and then dev before a run that selects them:

```bash
./script/build/macos.sh         # writes build/{msb,agentd,libkrunfw.5.dylib}
                                # and the firmware's .source-sha stamp
./script/build/macos.sh --dev   # writes build/msb-dev and target/macos-dev/
```

A native run that selects any `custom-image-direct-terminal-*` row also needs
`AGENT_VM_E2E_TERMINAL_EVIDENCE=<absolute empty directory>`: the driver writes a
JSON receipt plus raw captures per case into an exclusively created per-row child
there, outside `$WORK`, and the run validates the root's emptiness once. Nothing
about the invocation has to hide the caller's terminal — the script detaches each
driver process itself.

`AGENT_VM_BIN`/`AGENT_VM_DEV_BIN` name that debug launcher, which every ordinary
row runs against the vendored runtime; `AGENT_VM_RELEASE_BIN` (default
`target/macos/bin/agent-vm`) is the release launcher the retained-default,
upgrade and host-pin rows run and refuse to skip. `AGENT_VM_E2E_ONLY_ROWS` takes
exact `run_check` names, space separated. An unmatched name now **fails the run**
(the script lists every registered row and exits nonzero), so a filter can no
longer certify zero cases — but a valid filter still does not prove a row was
entered: compare the entered/PASS rows with the list, and select
`harness-negative` explicitly to run the harness self-test.

Every signal row is required evidence; there is no opt-in and no pending gate.
Each `signal-*-unhandled` row asserts the shell convention `128 + N` for a guest
killed by the forwarded signal, which is the guest's *own* reported identity
(`WIFSIGNALED`/`WTERMSIG`, ADR-0053), and `signal-{pty,stream}-self-term` asserts
the same number for a guest that signals itself with no host signal involved. A
row that lives only in a fake relay cannot prove the fork's `waitpid` decoding or
guest frame construction: the Linux agentd tests and the rebuilt-runtime VM rows
are what do, and a new-SDK/old-runtime pair honestly reports 255.

The legacy-runtime compatibility case is exercised at the relay seam instead of by
a VM row: a runtime that omits `signal` (an absent field, not `signal: null`)
reports the code unchanged, which the fork's protocol and SDK tests cover, along
with old-format CBOR fixtures pinned as literal bytes.

The release join runs the actual installed candidate with `env -i`, private
state/cache, no image override/debug seam on first default acquisition, calibrated
failing Docker/buildx decoys, and a guest six-agent probe as the host UID:GID.
It observes the native child graph but retains the index, imports the matching
archive in a different fresh state, tests persistence/retention/override boundaries
and corrupt/opposite-architecture rejection. Logs and private caches are retained
for diagnosis; remove only owned scratch after confirming VMs stopped. It does
not import image-owner Python modules or certify signatures itself: use the
owner's public commands before invoking it and record both-architecture graph
correspondence, artifact hashes and exact candidate/runtime signatures alongside
native logs. Guest `--network none` is not proof of host-offline acquisition.

`tests/default_image_upgrade.rs` exercises the actual CLI and native registry
against genuine OCI bytes on a bound loopback listener, without Docker or a VM.
It covers both boot-free paths — `image pull` (selection, A→B tag movement,
layer reuse, first-pin and default adoption, candidate approval, and the
two-process same-cache/same-reference coordination schedules) and
`image set-default` (explicit target, validated reference, verified
project-config write with approvals unchanged) — plus failure preservation. A launch never probes a tag: the removed update check
has no test seam and no environment fallback. The write path publishes fully
written bytes by rename, not an `fsync`-backed power-loss-durability guarantee. The suite drives the host pin
store through the compiled CLI with isolated HOME/state/cwd and Docker config
(empty auths, no helpers); native-entry automatic auth may still perform
read-only OS keyring lookup, and machine-wide managed policy still applies.
Require a noninteractive credential environment with no matching loopback
credential and absent/compatible managed policy; never modify host keyring items
or policy for tests. A pull asks nothing: `tests/image_pin_approval.rs` has a
PTY row and a piped row proving that no question is shown and stdin is never
read, with every child wait bounded at 60s. Failure
preservation hashes old metadata and referenced EROFS/fsmeta/VMDK artifacts
independently, including a shared-layer failure; native cache completeness alone
is not an unchanged-byte oracle. The custom group also tests explicit release
`image set-default` A→B in the invoking project config, an unchanged live A in
a different project, project-config precedence, failed-acquisition byte
preservation, and explicitly bootable cached A. Its registry publication uses
empty test-owned Docker auth configuration and only the operator daemon's Unix
endpoint (Colima/Docker Desktop), not copied credentials/helpers. This requires
the same signed launchers, Docker/network and dedicated serial native host as
the retained-default check. It is manual evidence, not CI VM coverage.

`tests/image_build.rs` covers `image build` and `image import` through the
actual native importer under fake Docker without a VM; native e2e is manual, never a substitute for those CLI tests.

The custom-image group's retained-default check is described below.
The custom-image group needs Docker, the vendored runtime built from this
checkout (above), and a launcher binary — **no dev images** — plus network for the
pinned fixture base/`apk add bash` and a digest-pinned local registry service. It
builds the `script/test/fixtures/marker-free-image` targets, boots them through
the real CLI, and asserts: a marker-free image runs a program as the host user
and as `--root`; state/HOME persists across independent boots and under an OCI
`USER`/`ENV HOME`; a missing program exits 127 with the contract message and a
no-Bash image fails with the contract diagnostic and leaves no surviving VM or
catalog entry; the configured Chrome MCP entry actually executes its configured
command/argv/env while an unrelated user MCP entry survives; supplied
`seed.d`/named seed scripts are idempotent; project-hook-exported `PATH` tools
run; and genuinely uncached nonstandard-`PATH` refs boot cold against a local
registry and again offline (warm). A file-backed Anthropic credential seeded
under a private launcher HOME reaches the guest only as the documented
non-secret placeholder (a missing host credential fails closed), and a present
non-numeric image-version stamp is ignored. The guest's effective `PATH` for that
nonstandard fixture (whose OCI `PATH` lacks `/.msb/scripts`) is
`/.msb/scripts:` + its exact OCI `PATH`. A real PTY attach check covers the
`--image`/attach branch. Its retained-default check boots the digest-pinned
fixture against a fresh private HOME, asserts the first successful boot *adopts*
the fixture digest into `$HOME/.config/agent-vm/default-image.json`, that a
launcher-recommendation change does not move it, that a warm ordinary launch
makes **zero** registry manifest/tag/blob requests, and that an offline launch
from a cold private cache fails while the record survives. The two
default-recommendation fixtures differ in their guest-visible image stamp, so
the *guest* (not an echoed reference) proves which image booted. This check
requires **two validated launchers**: `AGENT_VM_DEV_BIN` (defaults to
`AGENT_VM_BIN`/the debug bundle; the recommendation seam is debug-only) and
`AGENT_VM_RELEASE_BIN` (default `target/macos/bin/agent-vm`); a missing or
seam-ignoring candidate is a failure, and the release run is required, not
skipped. It also drives a post-acquisition adoption failure (a directory where
the record lock belongs) to prove the guest command does not run and the
sandbox is torn down. These checks are always-run in the custom group, not
opt-in: a missing prerequisite is a failure, not a skip. The suite must run on a
dedicated serial native host with no concurrent launches so process/catalog
absence is meaningful. It removes the Docker refs it creates when it exits — the
fixture tags it builds and the `localhost:<port>` refs its rows publish, matched
by the run id each ref carries; a failed run keeps them for diagnosis, per the
scratch policy at "Persisted network live check". It does not touch the Docker
**build cache**, and must not (#473): the fixture build carries the run id only in
the tag it is given, never in a layer, build arg or label, so the build itself is
content-addressed and a repeat run *reuses* cache instead of adding to it —
measured, a full `custom-image` run (nine fixture builds) created no cache record
at all. A cold builder does pay for that build once and keeps what it deposits;
the invariant is that a *repeat* run adds nothing, not that a run's footprint is
zero. What does accumulate is the cache of builds whose content changes: the Rust
agent image, base images, an operator's own `agent-vm image build`. That cache is
the operator's, no run id can own it, and no trap may prune it. So #473's
"prove the cache teardown is wired" criterion is finalized the other way: there
is no cache teardown to prove, and the contract below pins the tool that does the
reclaiming instead. Reclaiming is explicit: `bash
script/test/reclaim-docker-cache.sh` prints the builder's own totals and what a
prune would free, and `--prune` runs one `docker buildx prune --force` on the
buildx *builder* the client has selected (`--builder NAME` for another; check
`docker buildx ls`, since the selected builder need not be the docker-context
daemon). BuildKit will not prune cache a build is using, but on a shared host
`--prune` still deletes cache other local builds would reuse, so run it on the
dedicated serial host. The custom group always runs against a fresh private cache under the default msb config sources: it
neutralizes an inherited `AGENT_VM_SHARE_MSB_CACHE`, `AGENT_VM_MSB_CACHE_DIR` and
`MSB_CONFIG_PATH`, while #260 uses a separate fresh shared cache. It makes no
released-default or lineage claim.

The `custom-image-host-pins` row is intended to launch and pin registry content A
before the SDK create, observe exactly one approval naming the selected reference
and measured `linux/arm64` platform, then observe guest A and zero registry
requests on a warm launch. It reacquires A by digest into a fresh independent
state/cache and compares both records' bytes; fails a candidate and still boots
A; replaces A with B by running the pull (the prompt-free consent, #541); and
saves B as the root project-config image through `image set-default` without
changing its approval or retained-default record. It also checks that an import
alias over the pinned tag cannot move the guest, while an explicit `image import
--docker … --tag $tag` of that tag does move it — no prompt, `old:`/`new:` on
stderr, revision +1 and zero registry reads — and a repeated import leaves
`image-pins.json` byte-identical. A live A guest must keep its PID, rootfs content
and booted image stamp across both update verbs; a new B guest in the same project
must read the first A launch's project-state, declared-state and launch-HOME
files. A local-rootfs selection covers only the local/OCI boundary (no approval
lookup or store write), not a boot, because this host's SDK rejects a managed
`root_disk` for a non-OCI image. Fixture A/B are the `marker-free` and
`stamp-present` targets pushed to the run's local registry, so a guest stamp —
not printed text — identifies the booted image. Native receipts remain required;
a planned assertion is not a receipt. The row needs the same two validated
launchers and Docker endpoint as the other rows.

#### Evidence location

Manual evidence lives in the PR body and the workflow `verifications.md`
artifact: row/check ID, exact command, candidate and runtime identities (path,
version, hash/signature, msb + libkrunfw), host/platform, A/B digests, expected
vs actual observable, and log paths. Do not add a `docs/verification/` directory
or a new tracked evidence convention; a blocked row is recorded as
`BLOCKED: <exact command> -> <exact error>`, never as a pass.

#### Default-deny egress harness

`script/test/egress-default-deny.sh` is the serial native networking harness;
`e2e.sh` does not certify networking. Its boot-free companion is
`bash script/test/egress-default-deny-contract.sh`. Mutation controls run with
`cargo build --locked -p agent-vm-harness --bins` first, then
`"${HARNESS_BIN_DIR:-target/debug}/harness" egress-mutations --evidence /absolute/owned/log-directory`
(pinned Verus on PATH); only disposable source copies are changed. What that run
proves: every row is a property a control is supposed to notice, the control is
what fails when the property is broken, and the failure is the control's own
assertion rather than a compile error, an unmatched test filter, or a timeout.

A row mutates one source file and runs one control. There are four kinds: a
`cargo test` unit or integration target of the mutated `agent-vm` crate, the
Verus gate for the 54 `-proof` rows, a prebuilt `harness` control that reads the
mutated file from the copy at run time (`egress-probe`, `egress-supervisor`),
and — for the egress code that now lives in `crates/harness` — the copy's own
rebuilt `harness` binary running one named `--self-test --only` control. That
last kind is what proves the checks bite: it costs one incremental
`cargo build -p agent-vm-harness --bins` per row.

The cargo controls build that copy in the harness's own target dir
(`target/egress-mutations/target`), and the proof controls use `target/verus`,
which their gate cleans on every run. Every compiling control then removes the
package's artifacts with `cargo clean -p agent-vm` (or `-p agent-vm-harness`)
before it runs: fingerprints ignore the copy's path, so a target built elsewhere
otherwise looks fresh and re-executes a stale binary, letting a mutation
confined to a test file "survive" (#327). A control whose mutated source cargo
reports as fresh, or as never compiled, is a **harness** failure rather than a
surviving mutant. Both target dirs are warmed before the matrix, so a cold
dependency build is not a control timeout; the first run pays that build once.
`results.json` records each control's wall time, and the run prints its total.
Concurrent runs are refused rather than interleaved, and every wait is bounded
(240 s per row), so a wedged control fails a row instead of hanging the gate.

The copy is the working tree, not just the commit: tracked files plus the
unignored ones a port has written but not yet staged, with `vendor/` symlinked.

CI checks the ledger in two ways. `--check-anchors` resolves find text: it
proves each pre-mutation anchor is present the expected number of times, and
**never** that a replacement compiles, so a row whose injection names an API
that has since been renamed passes it and controls nothing (#581, #826).
Compiling every replacement on every commit is prohibitive — one build per row —
so `--check-compiles` build-checks a **sample in each contracts run** and the
whole ledger on a schedule. "Sample" is exact: the rows are ranked by a hash of
the seed and the commit's SHA is the seed, so a different commit checks a
different subset, but it is a ranking and not a rotation — no row is guaranteed a
turn, and an unsampled regression can land and only surface on a later scheduled
run of a revision that still contains it. Before merging an API refactor, run
`--check-compiles --only <affected-row>` and the affected control yourself. The
sample size is `EGRESS_MUTATIONS_COMPILE_SAMPLE` (4 by default).

`.github/workflows/mutation-ledger.yml` is the other half: every row, **scheduled
nightly on the default branch** (03:17 UTC) and on `workflow_dispatch`, in four
`--shard` jobs, so an API refactor is checkable without waiting for the cron:

```bash
gh workflow run mutation-ledger.yml --ref <branch>
```

Reproduce one row locally, or one shard of the scheduled run:

```bash
"${HARNESS_BIN_DIR:-target/debug}/harness" egress-mutations \
  --check-compiles --only <row>
"${HARNESS_BIN_DIR:-target/debug}/harness" egress-mutations \
  --check-compiles --shard 0/4
```

Each check applies the replacement to a disposable copy, `cargo clean -p`s the
package, and requires cargo to report building the mutated target, so neither a
stale artifact nor a replacement that never compiles can read as healthy. What
the total names, and what it does not:

- **compiled** — `cargo test --no-run` of the `agent-vm` bin or test target the
  row runs, or `cargo build` of the harness crate whose source it mutates. This
  catches syntax, name, type and link errors.
- **compiled rust-only** — a `Run::Proof` row's Rust half. Plain Rust erases
  `verus!` proof and spec code, so a verifier-side error survives it; the Verus
  gate is what verifies those 54 rows. They are counted separately so the total
  cannot be read as "the ledger verifies".
- **shell-parsed** — `bash -n` of a shell fixture. A syntax parse, not a compile.

None of it proves a row's test filter still matches, that the mutant still fails
the assertion it names, or that it still changes the behaviour its name claims.
The matrix above answers that, and remains a manual native run.

`old == new` is rejected by `--check-anchors`, which is the decidable form of the
issue's "replacement still differs from its find text": formatting a snippet
would mean guessing its module context. `cargo test --no-run` links rather than
`cargo check`ing: `cargo check --test <target>`/`--tests` *do* include test code,
so that is a real option, but the linked build is the artifact the matrix builds
and it catches link errors. Measured here after `cargo clean -p agent-vm`:
`check --test pty_driver` 33 s, `test --no-run --test pty_driver` 118 s. A
hosted-CI benchmark could justify switching at ~1/3 the price.

Cost of the per-run sample, measured on a loaded 8-core host with six rows:
**275 s warm**, **825 s with an empty `target/egress-mutations`** (the warm-ups
dominate a cold run; the job's cargo cache is what stops them recurring). Hosted
numbers are unmeasured: watch the `contracts` leg's wall clock, and lower
`EGRESS_MUTATIONS_COMPILE_SAMPLE` or move the step to its own job if it becomes
the critical path. Both this step and the nightly upload the failing rows' logs
as workflow artifacts.

On a dedicated native macOS Apple Silicon host, build the debug bundle and
supply authenticated, verified native v0.1.3 release assets:

```bash
./script/build/macos.sh --dev
AGENT_VM_BIN="$PWD/target/macos-dev/bin/agent-vm" \
AGENT_VM_E2E_RELEASE_ASSETS_DIR=/absolute/verified/assets-arm64 \
AGENT_VM_EGRESS_LAN=<host RFC1918/CGN address> \
  bash script/test/egress-default-deny.sh --smoke
# Repeat without --smoke for the full matrix.
```

Require no concurrent VMs, compatible managed policy, no matching GHCR or
loopback credentials in the OS keyring, a reachable host RFC1918/CGN address,
and firewall access for TCP 18080/18081, UDP 19090/18080 and proxy 18888.
Public HTTP/DNS controls must work before a denial is counted. Guest tools are
checked at preflight; paired IPv6/rebind groups report NOT RUN when unavailable.
On macOS, firewall access must cover the **`harness` binary** serving the
fixtures, not just the launcher. A blocked server can accept a LAN socket and
then fail with `Socket is not connected`, while loopback controls pass. Check
the binary's incoming-connection status; use a harness path that is already
allowed rather than changing operator firewall rules.
Never change operator DNS, firewall, policy or keychain to make a test pass.

The harness creates private HOME/state/cache and retains `summary.tsv`,
per-case logs and `owned.jsonl` under its printed owned work root. Preserve
commands, candidate/runtime identity and release-asset hashes alongside them.
Smoke includes the three default rows: NR1 (no config, so `pi` exits 2 with the
commands that declare it), NR2 (the candidate's own `tools print` written to a
private `$HOME`, so `pi --version` launches) and NR3 (no config: the default
shell marker under default deny), plus P0 (the fixture guest and its preflight),
the LC1/HC1/I1 positive controls, the D1/L1 denials and both RF1 variants
(`ipv4`, `kill9`). Since 0.8.8 no launch prints a tool network-request report,
and 0.8.20 deleted its renderer (ADR-0039, #783), so the default rows assert the
refusal, the declaration and continued execution. NR rows record native
diagnostics, not packet enforcement or provider-login success. Retain raw NR
logs/version labels and complete cleanup receipts. The #328 report evidence
(unmet/all-covered compiled-in Pi requests) is
[historical](docs/default-tool-network-requests.md#historical-328-evidence):
a post-0.8.8 candidate cannot reproduce it, and it is not a live row. V7 NOT RUN
describes that historical acceptance record rather than a second live gate: a
current candidate follows the
[acceptance rule](docs/default-tool-network-requests.md#maintenance-and-acceptance),
and native evidence supplied by another operator must meet the same
candidate, runtime, asset and receipt requirements. Copilot
inventory remains pending #340; see
[endpoint evidence](docs/default-tool-network-requests.md).

Cleanup is bounded and identity-checked; inspect reported survivors before
removing only owned scratch. The run prints its work root and retains it: a
fresh `av302-<pid>-<attempt>` directly under `/tmp` on macOS, so the runtime's
per-sandbox control socket stays inside `sun_path` (#857). `--work <path>` names
the root instead: it must be absolute, must not already exist, and is refused
before anything is created if it is too long for that socket. The run does not
remove it. `--print-plan` differs: it defaults to `/var/tmp/av302.PLAN` and
accepts an existing `--work`, because a plan writes nothing. Smoke is not full
evidence. This harness does not certify Linux: native Linux testing, runtime
capability admission and combined platform evidence remain outstanding under
[#302](https://github.com/gregwebs/agent-vm/issues/302).

The [native egress acceptance rule](docs/default-tool-network-requests.md#maintenance-and-acceptance)
gives the classification, the rows each class owes, and what waives one; this
procedure only says how to produce that evidence. Leave `AGENT_VM_EGRESS_CASES`
unset for full smoke, and narrow a declaration-only run with
`AGENT_VM_EGRESS_CASES=NR1,NR2,NR3,P0`. The filter selects rows and waives nothing:
host, runtime, verified-asset, LAN and shared-fixture prerequisites still apply,
and each owed row keeps its own receipt.

#### Config-dir guard live check

On a dedicated native host with no concurrent VMs:

```bash
./script/build/macos.sh --dev
AGENT_VM_BIN="$PWD/target/macos-dev/bin/agent-vm" \
AGENT_VM_LIVE_TEST_IMAGE=VERIFIED_NATIVE_IMAGE \
  bash script/test/config-dir-guard-live.sh
```

The script uses private HOME and state, explicit image selection, and retains
logs under its printed root. The first boot acquires into private state unless
the opt-in shared cache is enabled: `AGENT_VM_SHARE_MSB_CACHE=1` selects it and
`AGENT_VM_MSB_CACHE_DIR=<path>` sets its location — the flag is checked first,
so `AGENT_VM_MSB_CACHE_DIR` alone still acquires privately. Record the image digest,
binary hash and per-row results. It checks link laundering refusals, read-only
and fork controls, home/mount refusals and a case-variant prospective layout.
Its boot-free companion is
`bash script/test/config-dir-guard-contract.sh` (guest snippets plus the
socket-path budget; host-only, never native evidence). CI syntax-checks/lints
the script and runs the companion but **does not run native VM rows**.

#### Persisted network live check

On a dedicated macOS Apple Silicon host with no concurrent VMs:

```bash
# Build from the committed source you intend to verify: the candidate must
# report that exact clean commit, so build after committing, not before.
./script/build/macos.sh --dev
AGENT_VM_BIN="$PWD/target/macos-dev/bin/agent-vm" \
AGENT_VM_LIVE_TEST_IMAGE=VERIFIED_NATIVE_IMAGE \
  bash script/test/persisted-network-live.sh
```

Use an explicit verified native image (for example an authenticated immutable
standard-release reference). The script uses private HOME/state, short
socket-safe paths and serial owned launches.

Before any native work the harness asserts provenance. It validates that the
harness source is its own Git top level (so a tarball nested in another
checkout is refused), records `tracked-status.txt` by direct redirection of
`git status --porcelain --untracked-files=no --ignore-submodules=untracked`,
captures the candidate's stdout byte-for-byte into `binary-version.txt` and
runs `harness build-provenance`
(`binary-version.txt`, full HEAD, `tracked-status.txt`). The checker accepts
**only** a known full commit equal to HEAD, a self-reported `clean` state, and
an empty tracked-status file. Dirty, unknown, mismatched or multiline output,
and a currently dirty tracked source, are rejected with a retained receipt
(`provenance-check.txt`) and **zero** scratch allocation or driver launch. The
acceptance does not depend on the candidate's build mode.

The independent source-status check is what catches a stale-clean default-mode
binary after a mode-only `chmod` of the source (which mtime watchers miss): the
freshly measured `tracked-status.txt` is dirty even though the embedded label
says `clean`. Once the source is restored clean, the self-report cannot prove
the binary's historical build tree; that limitation is inherent to an embedded
identity.

The evidence directory is self-identifying. `source.txt` records the commit,
the full `git status --porcelain` (never empty while unrelated untracked files
exist) and the tracked status above, which is empty exactly when the tracked
tree matches the commit. `tree.diff` holds the tracked
changes themselves and `tree.diff.sha256` their digest, so a reader can tell
whether the rows came from the committed source. `harness.sha256` is the hash
of **every** file under `script/test/` (the driver and its imports, the sourced
helpers, the guest probes and the oracles), enumerated from the tree rather
than hand-listed. `binary.sha256` and `binary-version.txt` identify the binary
and `image.txt` the image. The run also records stderr, request-log offsets,
inventories and identity-checked cleanup receipts. Timeout, malformed probe
output or cleanup survivors are failures, never policy denials. Scratch is
removed only after successful cleanup; failure retains it for diagnosis.

PN1 denies by default; PN2 reaches with saved host authority; PN3 disables it
with `=false`. PN4-A plants `[network]` through a tools-only dotfile symlink,
PN4-B refuses P2 before guest execution/state, and PN4c reaches after replacing
the link with a verified regular copy. PN5 refuses a HOME launch. The bounded
probe uses `egress-probe.sh::http_get` and serves `/r/marker` with exact
`receipt marker` bytes. Request deltas, not a bare connection, decide reach.
**PN4-A/B/PN4c must pass or receive a written maintainer waiver before #305
is complete.** Without that evidence a PR says “Part of #305”, not “Closes #305”.

`bash script/test/persisted-network-contract.sh` runs the host-only controls
(`harness persisted-network-controls`): the write/probe snippets against a
host-only stand-in, the shared diagnostic TSV held equal to the boot-free
parser, and the **actual** live shell against a harmless driver stub proving
acceptance, rejection, receipt-before-allocation, cleanup and status propagation
(P1–P5 are `harness build-provenance --self-test`; P6–P10 are the live-shell
group). The native rows are `harness persisted-network`. The script is in
`ci-contracts.sh`; it is **not** guest-authorship or native enforcement
evidence. CI checks the live script's syntax/lint only.
See [ADR-0040](docs/adr/0040-persisted-user-network-authority.md).

#### Config mounts live check

This is the only native evidence that a user-config `mounts` list actually
reaches a guest with the declared mode. Boot-free fake-`msb` tests are **not**
a substitute for it: they never boot a VM.

On a dedicated macOS Apple Silicon host with no concurrent VMs:

```bash
# Build from the committed source you intend to verify: the candidate must
# report that exact clean commit, so build after committing, not before.
./script/build/macos.sh --dev
AGENT_VM_BIN="$PWD/target/macos-dev/bin/agent-vm" \
AGENT_VM_LIVE_TEST_IMAGE='ghcr.io/OWNER/IMAGE@sha256:<64 hex>' \
  bash script/test/config-mounts-live.sh
```

Prerequisites, all rejected with a receipted non-zero exit before any scratch is
allocated:

- a dedicated idle host: Darwin on arm64, with no running `agent-vm` or `msb`;
- `AGENT_VM_BIN`, absolute and executable, built from the committed PR head;
- `AGENT_VM_LIVE_TEST_IMAGE`, **digest-pinned** (`…@sha256:<64 hex>`): the first
  launch acquires it into the run's private cache, and a tag would make the rows
  depend on what the registry serves later;
- the bundle's sibling `msb` and `../lib/libkrunfw.5.dylib` (the harness passes
  `MSB_PATH` explicitly and builds its environment from scratch, so an inherited
  `MSB_LIBKRUNFW_PATH`, `AGENT_VM_MSB_CACHE_DIR` or `MSB_CONFIG_PATH` cannot
  redirect the launch).

The first launch also needs a reachable registry to acquire that image. Nothing
can establish reachability before scratch exists — a probe would be a second,
different network path from the acquisition — so an unreachable registry
surfaces as that first launch's own error, with its receipted evidence retained.

The run asserts provenance before it does any native work: the harness source
must be its own Git top level, `tracked-status.txt` is captured by direct
redirection, the candidate's stdout is captured byte-for-byte as
`binary-version.txt`, and `harness build-provenance` accepts **only**
a known full commit equal to HEAD, a self-reported `clean` state and an empty
tracked-status file. A rejection retains `provenance-check.txt` and allocates no
scratch.

The retained evidence set is self-identifying: `source.txt`,
`tracked-status.txt`, `all-status.txt`, `tree.diff` + `tree.diff.sha256`,
`harness.sha256` (every file under `script/test/`), `binary-version.txt`,
`candidate.txt` (realpath, SHA-256, `codesign -dv --verbose=4`), `runtime.txt`
(the sibling `msb` and `libkrunfw`: realpath, SHA-256, signature, `msb
--version`), `host.txt` (`sw_vers`, `uname -a`, `hw.model`/CPU), `image.txt`,
`image-pins.json` (the launch's own first pin, whose recorded reference and
manifest digest must **contain** the requested digest — a containment check,
deliberately not equality; see `crates/harness/src/config_mounts.rs`),
`summary.tsv` with a retained expected-versus-actual row per
row, per-launch logs, `owned.jsonl` and `errors.json`.

CM-N1 proves a `:ro` default is readable and unwritable while the host tree is
unchanged; CM-N2 proves a `:rw` default writes through to the host; CM-N3a/b
prove a `:fork` default holds the guest's own write across launches and never
synchronizes with the host; CM-N4 proves `--no-config-mounts` removes all three
while the project mount still works (a positive control that the guest ran);
CM-N5 proves an equivalent `--mount` reuses the config fork's identity.

The automatic Git metadata rows (#535, [ADR-0062](docs/adr/0062-automatic-git-metadata-mounts.md))
continue the same run over a real linked worktree, `work/gm/wt`, built by a `gm_git` helper
that clears the environment and repopulates it from an allow-list — a developer's `GIT_DIR`,
`GIT_COMMON_DIR` or `worktree.useRelativePaths` would otherwise change the `.git` shape every
row is about. The repo-local identity, signing and hook policy are written with `git config`
**before** the first commit, and the probe pins them again command-scoped, so neither the host
nor the image gitconfig can reintroduce signing or a hook. `snapshot_validation` covers
`work/gm` and the receipts keep `GM-` lines beside the `CM-` ones.

- **GM-N1** — the default `ro`: `git log` reads the seed subject, `git diff` lists the edited
  file, and both a write through the metadata bind and `git add` are denied. The host oracle
  checks the common directory's tree digest is unchanged and the write target is absent.
- **GM-N2** — `--git-mount=rw`: the guest commits, and the host oracle requires four facts, not
  one: the branch *moved* off the recorded baseline, the tip is the object id the guest
  printed, the tip's parent is that baseline, and `tracked.txt` at the tip carries the edit
  the guest made. The id alone would say nothing about movement, ancestry or content.
- **GM-N3** — `--git-mount=off`: no notice, nothing bound, so the guest's Git cannot resolve
  the repository.
- **GM-N4** — in **one** launch the same relative write at the same metadata root is denied
  through the automatic `ro` bind and allowed through an explicit `--mount …:/gm-alt:rw`
  alias. This is recorded as "`ro` is not repository-wide write protection", never as an
  enforcement failure.

Every GM row also carries `--no-git`, so the group proves independence from that flag. A
guest image with no `git` is measured **once**, from the first GM launch, and then every GM
row and host oracle is recorded as `BLOCKED: guest image has no git`: a third status in
`summary.tsv` and `totals.json` that is counted in neither `passed` nor `failed`, never a
pass and never a product failure. The remaining GM launches are skipped, since each would
measure the same absence. Two boot-free checks keep that logic honest, and
`config-mounts-contract.sh` runs both through `harness config-mounts-controls`: `--only
receipt` exercises the receipt and the GM-N2 oracle directly, and `--only dispatch` drives the
**real** GM dispatch over real fixtures and fake launches — `GM-MISSING` must block all seven rows after exactly one launch, a `GM-N2`
line naming the seed object must fail `GM-N2-host`, and a launch that really commits must
pass.

The named-mount-set rows (#397, `[mount_sets]`) continue the same run over the
same owned synthetic `home/cm/{ro,rw,fork}` fixtures, after the N rows' cleanup:

- **CM-S1** — the same file with a `[mount_sets]` table and **no** `mounts`
  list: all three set mounts are absent while the project marker is present
  (definitions alone mount nothing).
- **CM-S2** — `mounts = ["set:all-set"]` prepended before the table: the `:ro` set
  leaf reads its exact seed and both write attempts are denied, the `:rw` leaf
  writes its exact marker through to the host, and the `:fork` leaf reads the
  copy CM-N3a wrote.
- **CM-S3** — the same file with `--no-config-mounts`: all three absent, project
  marker visible.
- **CM-S4** — the same file with `--no-config-mounts --mount set:all-set`: the same
  observable access and modes as S2, no unrelated mount, and the fork still
  holds the earlier `guest-fork` rather than the host's later write.

The tool-mount rows (#396, `[[tools]]`'s own `mounts`) are a separate synthetic
topology over the same owned fixtures, after the S rows' cleanup. Every synthetic
tool executes `bash` with a fixed probe argv — they test catalog selection, not an
image's installed agent version or login state — and the probe itself is the guest
program. The two invocation forms are recorded verbatim in each row's
`<row>-command.json`:

```bash
# A tool row: the tool's own `command`/`args` run the probe with one phase token.
agent-vm --no-git --image "$IMAGE" <tool> <phase>
# A declared/fallback shell row: separate argv tokens, and the product builds
# interactive bash's `-c` argument itself (run::inner_argv → shell::guest_script_word).
agent-vm --no-git --image "$IMAGE" shell bash ./guest-cm-probe.sh <phase>
```

The probe prefixes every path with `CM_ROOT` and defaults the Pi home to the real
`$HOME`; the boot-free companion below points `CM_HOME` at a synthetic home, which
is the only reason the same statements are runnable without a VM. Fork identity is
compared **within the Pi lineage** (manifests whose guest destination ends in
`/.pi`) so these rows can share the state root with the `CM-N`/`CM-S` fork without
weakening either set's evidence.

- CM-T1 `plain` — no automatic mount path, no Pi-fork-only marker; the project
  marker is present, and no Pi fork was initialized.
- CM-T2 `claude` — the shared agent parent is readable and writable, the child
  and the separate read-only directory are readable and unwritable, and no Pi
  marker appears.
- CM-T3 `pi` — the same agent topology *inherited* through `tools`, plus the Pi
  fork: the guest reads `pi-seed`, writes `pi-guest`, sees neither protected
  synthetic file, and creates a guest-only file. CM-T3-host checks afterwards
  that the host Pi source is still `pi-seed`, the protected sources are unchanged,
  the guest-only file is absent on the host, the writable marker came through and
  the read-only digests are unchanged.
- CM-T4 `bridge` — after a host-only source mutation, the guest still reads
  `pi-guest` and its guest-only file, proving the inherited fork is reused and
  never re-synchronized.
- CM-T5 declared `shell` — its omitted `tools` wildcard sees the fork and the
  agent topology, with the same permitted and denied writes.
- CM-T6 declared `shell` with `tools = []` — the inherited paths and the Pi marker
  are gone, while its own list and a user-wide default remain readable and
  unwritable.
- CM-T7 fallback `shell` — the declared shell removed, custom catalog kept: no
  user tool is referenced, and the deliberately user-wide default is still there.
- CM-T8 opt-out `pi` and declared `shell` — no defaults, no shell-own, no
  inherited agent mounts and no Pi marker; the project marker is present.
- CM-T9 opt-out plus explicit `--mount set:agent` — only the explicit agent topology
  returns, with the same rw/ro operations, and no tool is inferred from set
  selection.
- CM-T10 equivalent explicit Pi fork — opt-out plus an absolute CLI fork
  declaration reads `pi-guest` and the guest-only file with the same manifest
  identity.
- CM-T11 default/set/tool equivalence — the same Pi declaration selected as a
  top-level default or through a nested set reads `pi-guest` with unchanged fork
  identity and no reseed.

Absence rows test the synthetic fork-only marker and contents, never the existence
of `$HOME/.pi`: the compiled generic `.pi` guest-home link exists even when the
fork is not selected. The read-only-child assertions are about operations at that
mounted destination, not a promise of isolation from a writable ancestor (see
ADR-0048's alias/rename caveat), so a failing probe is never "fixed" by changing
the parent to read-only or by weakening the check to a serialized-config
assertion.

The guest probe renders these phases even on failure and the driver compares
exact whole lines, so a partial mount cannot pass. After proven cleanup the host
oracle also asserts the read-only tree's digest is unchanged, the `:rw` marker is
on the host, the host-side fork marker is still the later value, and there is one
fork directory and manifest identity with no initialization/reseed notice. These
rows are the only native evidence that a set selection changes *actual* mounted
access; boot-free tests cannot close them. As with the N rows, a missing
prerequisite is a receipted `BLOCKED:` line, and native acceptance for #397 stays
outstanding until S1–S4 pass.

Teardown is bounded and identity-checked: every launch is an owned process
group, stopping is TERM → bounded wait → KILL, survivors are signalled only
where their recorded identity still matches, catalog and socket-path absence is
verified, and a fixture source is written or removed only after the previous
launch's cleanup proved absence. On failure the owned scratch (with the fixture
sources) is retained and its path printed; it is never `rm -rf`ed by the
harness.

**Every attempt gets a fresh evidence directory.** The wrapper accepts an existing
directory and the driver overwrites row receipts while appending `summary.tsv`, so
reusing one would destroy a failure record:

```bash
evidence="$(mktemp -d /tmp/avm-native/evidence-run.XXXXXX)"
AGENT_VM_BIN=… AGENT_VM_LIVE_TEST_IMAGE=… AGENT_VM_CM_EVIDENCE="$evidence" \
  bash script/test/config-mounts-live.sh
```

If the first catalog observation races migration (the ~3.4 ms race recorded in
ADR-0048), keep the failure and retry with **identical** candidate, image and
config fixture inputs but a **new empty** evidence directory. A changed candidate
or fixture starts a new comparison, not an identical retry. Never report that
observation race as native enforcement failure, and never erase it.

If a prerequisite is missing, the PR body records

```text
BLOCKED: AGENT_VM_BIN=… AGENT_VM_LIVE_TEST_IMAGE=… bash script/test/config-mounts-live.sh -> <exact first error line>
```

and states that the native enforcement evidence (for #394, #396 and/or #397,
whichever rows were blocked) is **outstanding**, so the PR says "Part of #394" /
"Part of #396" / "Part of #397", not "Closes …". Existing #394/#397 receipts are
not retroactive evidence for the tool-mount rows. macOS arm64 is what these rows
cover; Linux/amd64 native evidence remains outstanding rather than implied.

`bash script/test/config-mounts-contract.sh` is the boot-free companion: it runs
the guest probe against a host-only synthetic layout (permission and negative
controls included) — including the GM rows, where a real commit is the positive
control ("the fixture can commit before a boot is spent"), the same write on a
writable tree is the negative control, and a `chmod -R a-w` tree is the positive
control with its `NOT RUN … running as root` line when uid is 0 and asserts that the wrapper rejects a relative
`AGENT_VM_BIN` and a non-digest image without allocating scratch. The GM probe runs
under the same cleared environment as `gm_git` — `env -i` plus `PATH`, `HOME` and the two
config overrides — because its `rw` phase commits and Git hooks export
`GIT_DIR`/`GIT_INDEX_FILE`: the hostile-environment control points all three at a sentinel
repository and requires the sentinel to stay byte-identical while the fixture branch moves,
then repeats the call *without* the allow-list to show the sentinel can be reached. It is in
`ci-contracts.sh`; it is host-only and **never** native evidence.

#### `bash -c`, not `bash -lc`, for in-guest commands

When you pass a command to the guest yourself, pass it through a non-login
shell. The image puts the agent CLIs on `PATH` via `ENV`, but a login shell
sources `/etc/profile`, which overwrites `PATH` and drops
`/opt/agent/.local/bin` (and the claude/opencode prefixes). The trap is that the
tools are present yet report as missing:

```bash
# correct — finds claude/codex/opencode
agent-vm --image ghcr.io/gregwebs/agent-vm-standard:v0.1.3 shell bash -c 'claude --version'
# WRONG — "/etc/profile" resets PATH; `command -v claude` prints nothing
agent-vm --image ghcr.io/gregwebs/agent-vm-standard:v0.1.3 shell bash -lc 'claude --version'
```

`script/test/e2e.sh` always uses `bash -c` for exactly this reason. (A shell
exported `AGENT_VM_IMAGE_TAG` is the same class of trap: it acts as `--image`
whenever the typed flag is omitted, outranking any configured `image`, so a
“default config” check silently boots the wrong image. The harness clears it.)

#### The `#[ignore]`d keychain tests

Two `#[ignore]`d tests remain, both opt-in.

`secret_store::tests::system_keychain_round_trip` writes and removes one
synthetic item in the host OS credential store, so it is operator opt-in, never
CI:

```bash
cargo test -p agent-vm --bin agent-vm secret_store::tests::system_keychain_round_trip \
  -- --ignored --exact --test-threads=1
```

`host_credential::mac_keychain::tests::real_security_contract_in_a_disposable_keychain`
pins the measured `/usr/bin/security` contract ([ADR-0056](docs/adr/0056-macos-keychain-as-a-host-credential-location.md))
against a disposable keychain in a temp dir. One command from a checkout:

```bash
bash script/test/keychain-contract.sh
```

The script refuses on a non-Darwin host and needs no arguments; CI runs it in the
`macos` job. Nothing it prints can be a credential: the fixtures are canaries.

There is no `--lib` target, so `--bin agent-vm` is required.

#### Test seams

Several debug-only seams are compiled out of release builds: `AGENT_VM_TEST_CREDENTIAL`
(credential provisioning), `AGENT_VM_TEST_SECURITY` (the macOS keychain
reader's test program; it is also compiled for unit tests, but never a shipped
binary), `AGENT_VM_TEST_DEFAULT_IMAGE` (the boot-image
default slot, so a boot-free CLI test that falls through to the default does not
start a real multi-GB pull), `AGENT_VM_TEST_SECRETSPEC_FAKE` (a fake
`secretspec serve --read-only` endpoint: it activates only when the variable names
a scenario **and** argv is exactly `serve --read-only`, it speaks real
`secretspec.resolver/1` frames over stdin/stdout, and it
serves only values from a test-supplied scenario file, never a real store — so a
boot-free `launch_boundaries` test can drive the whole credential path), and
the two coordination gates below
(`AGENT_VM_TEST_ACQUIRE_GATE`, `AGENT_VM_TEST_PIN_GATE`). None is read by a
release build; tests pin each release exclusion.

The SecretSpec fake is also a **contract oracle** for agent-vm's own frames. It
rejects, with the error kinds `secretspec` 0.21.1 was measured to answer
(`adversarial/wire-results.jsonl`), a `resolver.get` before `rpc.initialize`, a
second `rpc.initialize`, any frame whose `jsonrpc` is not `"2.0"`, an initialize
whose `params` carry a key the schema forbids, a get whose
`_meta.deadline_unix_ms` has already passed, and a get with an empty `name`; it
also pins the exact initialize and get shapes. It does **not** enforce anything
about providers, manifests or scopes: nothing is really resolved, so a value's
provenance is never checked, and `AGENT_VM_E2E_SECRETSPEC` (below) is the only
evidence about a real server.

`AGENT_VM_TEST_DEFAULT_IMAGE` is an **initial recommendation**, not an override:
it is parsed with the same immutable-reference rule as production (an
`@sha256:…` OCI reference), it is consulted only when no retained default exists
(never to replace one), and selecting it never persists it — only a successful
acquisition adopts it (issue #261). It is also *display-redacted*: the default
tier never renders its reference in a notice, `doctor`, the
`AGENT_VM_DEBUG_CONFIG` dump, progress or an acquisition error, so a CLI default
test asserts the fixed label/redacted dump plus the record bytes and the
acquisition boundary, while the exact SDK reference is asserted in-memory in the
`boot_image` unit tests (both the selected reference and the built
`SandboxConfig`). The one intentional exception is `agent-vm image show`
(`tests/image_show.rs`), where the user explicitly asks to inspect the
selection: that surface is expected to print the full escaped reference and its
provenance, and every other default-tier surface stays redacted. A test that wants an *initialized* host writes the record
directly at `$HOME/.config/agent-vm/default-image.json`
(`{"version":1,"image":"<digest ref>"}`).

The default tier is also **tracing-redacted**: the dependency image stack
(`oci_client`, `microsandbox`, `reqwest`, `hyper`, …) logs the reference,
repository name and manifest URL at debug/trace, so `image_log_guard` arms a
process-global filter once the default tier is selected and suppresses every
non-`agent_vm` event for the rest of that invocation. Explicit-source
invocations keep dependency logging unchanged. The CLI regression
(`a_default_tier_invocation_suppresses_dependency_image_tracing`) asserts a
default-tier `RUST_LOG=trace image pull` leaks no repository marker and includes a
positive explicit-source control.

The host approval store is a third seam, and since #532 it is **per project**
([ADR-0063](docs/adr/0063-project-scoped-oci-image-approval.md)). A test that
wants a pre-approved host writes `$HOME/.config/agent-vm/image-pins.json` (strict
version 2, one entry per project + canonical reference + platform) through the
compiled CLI or by copying CLI-produced bytes; a hand-built store must satisfy
the same strict schema, or the test is asserting corruption, not approval. An
explicit command (`image pull`, `set-default`, `build`, `import`, `setup`)
must run in the same directory as the launch it asserts on: the project is the
command's cwd, and a different cwd is a different project's approval. A
version-1 store is refused outright, so an old fixture proves the legacy
refusal, not approval. Pin lookups take a shared lock
and create nothing, so an absent store is a legal read-only state; mutations
create the directory and lock. A changed pin is replaced by the explicit
command that caused it — `image pull`, `image build` or `image import` — which
asks nothing and reads no stdin (#391, #541). `image set-default` approves
nothing at all. Native cache/receipt bytes are never approval, and a test must
not delete approvals to work around a cache problem.

That last rule shapes fixture seeding: an `image build` or `image import`
through the compiled CLI **approves its result reference**, so a fixture that
must seed the cache *without* approving runs it under a separate throwaway
`HOME` (the cache lives under `AGENT_VM_STATE_DIR`, not `HOME`, so the launch
still finds its bytes) and keeps asserting that the real `HOME` holds no
approval. Do not "fix" such a row by deleting the approval or removing
`$HOME/.config` afterwards — the test that asserts a first launch writes nothing,
or that symlinks `.config`, is about the topology the deletion would destroy.

The macOS keychain item Claude Code keeps its login in (#492) has its own test
seam. Production always invokes `/usr/bin/security`, never a `PATH` result.
`AGENT_VM_TEST_SECURITY` names a fake only in unit or debug builds
(`cfg(any(test, debug_assertions))`), so it cannot divert a shipped binary.
Tests that invoke the reader must set it explicitly. A harness with no `$HOME`
must use `support::security_without_host_keychain()` to pass an exit-44 stub
through that seam, rather than risking a developer's login item.

The only test that spends the real `/usr/bin/security` is the opt-in contract
test, and it never addresses the real item: it creates its own keychain in a
temp dir, names it explicitly on every operation, and deletes it (see
`script/test/keychain-contract.sh` above).

#### Acquisition and publication test fixtures

Image lifecycle tests drive the compiled CLI against a deterministic loopback
OCI server and the real native cache; nothing about acquisition is mocked. Three
seams make the coordination behaviour orderable without sleeps:

- `AGENT_VM_TEST_ACQUIRE_GATE` (debug only) is a Unix socket reporting
  stage names. The protocol is deterministic and single-reply. Always reported:
  `before-lock`, `lock-contended`, `snapshot`, `native-ok`, `before-restore`,
  `after-restore`, and — whichever consumer is running — `before-sdk-consume`
  (a launch has validated its cache entry and is about to hand it to the SDK)
  and `create-returned` (the create call returned; the shared image barrier has
  already been released and credential sessions closed before this checkpoint). `publication-contended` is emitted once, only after
  a real shared/exclusive publication-lock attempt contends; it blocks for the
  same reply before resuming the lock wait. `AGENT_VM_TEST_ACQUIRE_GATE_DETAIL`
  additionally enables the observation-only `cache-validated` stage (a
  complete, associated cached entry was validated and nothing has been
  republished for it yet — the one window in which a peer's tag publication is
  still ahead of this consumer). A missing or malformed reply is a failure,
  never a skip. The in-process adapter (`image_acquire::test_adapter`) covers
  CAS, rollback, retirement and publication-concurrency rows without these
  sockets; the gates remain only for the true cross-process `flock` rows.
- `AGENT_VM_TEST_PIN_GATE` is the same shape for the host approval transaction.
  It reports `candidate-ready`, `before-pin-lock`, `pin-locked`,
  `before-default-save`, `default-saved`, `before-pin-save` and `pin-committed`,
  and accepts `continue`, or `fail-before-save` only at the write-preceding
  stages (each seam is one atomic save, so a rename fault is not a separate
  stage). Stages name no reference, digest or path, so a gate can neither forge
  content nor grant approval. Release builds ignore the variable entirely; a
  test pins that exclusion. The in-process adapter covers publication/approval
  ordering, so the remaining checkpoints are the cross-process pin-lock
  transaction rows only.
- The publication barrier is a real `flock`; tests probe it with an independent
  descriptor instead of inferring ownership. One row holds it shared behind a
  stalled acquisition and proves an unrelated warm launch still reaches create;
  another pauses a validated launch and proves an import blocks, with the
  reverse order also asserted.

`tests/support/fake_msb.rs` installs a **complete runtime pair**: a fake `msb`
plus the adjacent `libkrunfw` the runtime resolver requires. A shell script is
enough for boot-free acquisition (`StrictAcquisition`: `--version` only,
everything else fails 93) but not for a launch: the SDK reads the Cargo version
from an embedded executable section to select its launch contract. Tests that
must reach real native cache consumption use `install_launch_binary`, which
compiles a tiny fixture with `rustc`; it answers `--version` and
`__launch-protocol` exactly and **fails every actual launch**. It is evidence of
cache consumption, never of a working VM. Guest/boot evidence stays manual in
the custom-image e2e group; `setup --no-verify` is the boot-free setup path,
while ordinary `setup` intentionally creates a verification guest.

#### What runs where

| Harness | Runs on CI | Notes |
|---|---|---|
| `cargo test -p agent-vm` (per shard: `script/test/ci-test-shard.sh`) | yes (`ci.yml`, 3 shard jobs) | `#[ignore]`d e2e excluded; the shard runner deals the integration test targets and gives the unit tests and doctests to the lightest shard |
| `cargo check --release -p agent-vm` | yes (`ci.yml`) | type-check only; the release *binary* configuration, which has neither `cfg(test)` nor `debug_assertions`. A debug-only gate set cannot see it: a `#[cfg(debug_assertions)]` item compiled into an unconditional caller breaks `--release` while every debug gate stays green |
| `cargo check --release -p agent-vm --tests` | yes (`ci.yml`) | type-check only; pins that the release test profile still compiles under the test cfg, since CI's run is the debug profile |
| `script/test/e2e.sh` | **no** | native installed registry/archive joins; custom/all additionally require Apple Silicon and Docker; `custom-image` includes the always-run host-pin A/B rows |
| `cargo test --test image_pin_approval` | yes (`cargo test -p agent-vm`) | boot-free compiled-CLI approval matrix: prompt-free pull on a terminal and a pipe, removed `--yes`, frozen candidate, CAS/stale revision, S1 journal recovery, project-default establishment and pull adoption, cache-loss digest reacquisition, build/import result approval, the active image set (one-off Boot switching and retirement, a warm changed-alias return after retirement, a literal old-v2 claim then a byte-identical no-op, and committed-success warnings for an unreported checkpoint or notice). No VM evidence |
| `cargo test --bin agent-vm -- image_pin::active image_pin::store` | yes | kernels and store: 36-row knowledge/9-pair retirement tables, strict role/scope decode, legacy Boot/Output retention, pull-uncertainty and same-target cleanup, global allocation/exhaustion/recovery, retire-reinsert ABA, and the four independent count/byte/scope capacity fixtures. No VM evidence |
| `cargo test … -- --ignored` | **no** | keychain round-trip; operator opt-in, never ordinary CI |
| `script/test/ci-legs.sh <leg>` | yes (`build-script`, `macos` jobs) | the one definition of the legs: pins the environment (`env -i`, a pinned `/bin/bash`, fixed `PATH`/`TMPDIR`/locale), asserts the host contract each leg needs, and ends with a `ci-leg …` receipt line; `--compare FILE` diffs that line against a saved receipt or a downloaded CI log, so local and CI agreeing is checked rather than assumed |
| `script/test/keychain-contract.sh` | yes (via `ci-legs.sh keychain-contract`) | the opt-in `#[ignore]`d test against the real `/usr/bin/security`, isolated to a disposable keychain in a temp dir; canaries only |
| `AGENT_VM_E2E_SECRETSPEC=/opt/homebrew/bin/secretspec cargo test -p agent-vm --test launch_boundaries a_real_secretspec_serve_round_trip -- --ignored --exact` | **no** | the real `secretspec` binary as-is (no chmod/chown/copy/reinstall); isolated `HOME`, a manifest inside the test harness's own `TempDir`, and — for every command the test runs itself — a cleared environment repopulated with only `HOME`, `PATH=/usr/bin:/bin` and `XDG_{CONFIG,DATA,STATE,CACHE}_HOME` under that `HOME`, so a developer's `SECRETSPEC_*`, `XDG_*` and real audit store are never consulted; absent the variable the test refuses to run rather than auto-detecting an install |
| `script/test/single-binary-contract.sh` | yes (`ci.yml`) | fake payload; lone copy, reuse, concurrency, tamper, unwritable, rejected-launch state, and `image show` unpacking nothing (C12); the only `embedded-runtime` clippy pass, which is what lints the payload build module |
| `cargo test --test image_show` | yes (`cargo test -p agent-vm`) | boot-free black-box `image show` matrix: precedence, provenance, damaged/unused fallback, escaping, help/argument surface, and no runtime/cache/state/network observation. No VM evidence |
| `script/test/non-utf8-home-rows.sh` | yes (`ci.yml`, shard 0) | runs the two absolute non-UTF-8 `HOME` rows uncaptured, where libtest's capture would otherwise hide a `SKIPPED` line behind `ok`, and fails if either stops running; they fail rather than skip on Linux, which is the only host whose filesystems accept those names |
| `script/test/build-workflow.sh` | yes (via `ci-legs.sh build-script`, on Linux) | fake-plutil bundle seam, no VM/image sources; host-agnostic, since every tool it drives is a fixture |
| `script/test/ci-contracts.sh` | yes | runtime provenance, shell guards, offline pin/negative controls, CI-retry fake-`gh` contract, Chrome launcher-path agreement and e2e dispatch contracts |
| `harness ci-retry` | yes (via `ci-contracts.sh`) | frozen GitHub responses bind the scheduled sweep, supersession, zero-step abandonment and write-boundary decisions; no HTTP or write is performed by the harness |
| `script/test/persisted-network-contract.sh` | yes (`ci-contracts.sh`) | host-only snippet controls, checker P1–P5 and live-shell P6–P10; no native evidence |
| `script/test/build-provenance-contract.sh` | yes (`ci-contracts.sh`) | real Cargo/Git build-identity controls B1–B19; no native evidence |
| `script/test/persisted-network-live.sh` | **no** | dedicated macOS arm64 PN rows; required evidence or written waiver |
| `script/test/config-mounts-contract.sh` | yes (`ci-contracts.sh`) | host-only probe/preflight controls, including the #535 GM probe controls (real commit, writable-tree negative control, `a-w` positive control, hostile-environment isolation) and the GM row-logic self-check; no native evidence |
| `script/test/e2e-image-cleanup-contract.sh` | yes (`ci-contracts.sh`) | decoy-`docker` sweep controls C1–C8, the production `cleanup_work` in a child (C9, C9b) and the guard-membership mutation (C10); no daemon, no native evidence |
| `script/test/reclaim-docker-cache-contract.sh` | yes (`ci-contracts.sh`) | decoy-`docker` controls D1–D11 for the #473 reclaim tool: a report (with or without `--builder`) prunes nothing, `--prune` is one prune between two reads, and an unreachable builder, an unknown or partial `du` summary, an unreadable size, or an empty `--builder` value fails instead of reading as an empty cache; no daemon, no native evidence |
| `script/test/config-mounts-live.sh` | **no** | dedicated macOS arm64 CM and GM (#535) rows: candidate + runtime (`msb`, `libkrunfw`) identity, host/platform, digest, expected vs actual; required evidence or a `BLOCKED:` line |
| `script/test/verus-verification.sh` | yes | machine-checked boundary contracts |
| Image source/build/installer/runtime/egress audits | independent image repo CI | migrated; equivalence not verified by launcher CI |

Image versions/installers/locks belong to the independent
[image owner](https://github.com/gregwebs/agent-vm-images), not this Cargo workspace.
The [boot-image ownership decision](docs/adr/0035-consume-user-owned-boot-images.md)
separates that maintenance from runtime selection. Chrome example content checks moved
with the example to agent-vm-images; only launcher path agreement remains here.
PR-time Chrome Docker runtime coverage is reduced. Container audits
cannot substitute for native installed launcher/MSB registry/archive boot evidence.

## CI action pins

Every `uses:` in `.github/workflows/` pins a 40-character commit hash
([CODING_STANDARDS.md](CODING_STANDARDS.md) — *Version pinning*), so the trailing
comment is the only human-readable record of what that hash actually is. Label it
with the **exact release the hash is** (`# v5.1.0`), never a moving major (`# v5`):
a moving tag's label is true the day it is written and becomes a lie the next time
the tag moves, and nothing in the build notices.

`zizmor`'s `ref-version-mismatch` audit checks this, but it will not turn CI red
for you — it is an online audit (so `--offline` skips it silently) and the `zizmor`
job reports **success** while raising findings, which arrive as code-scanning
alerts. To check by hand:

```bash
GH_TOKEN=<token with public read> zizmor .github/workflows/
```

One action has no exact release to name: `dtolnay/rust-toolchain` publishes only
the moving `v1` tag — its per-release `1.x`/`1.x.y` refs are branches, not tags.
Label those pins `# v1 (<commit date of the pinned hash>)`. The parenthesised form
is deliberately not a parseable version string, because there is no version claim
that could be checked; it tells a reader which `v1` this is and nothing more.

Relabelling a stale comment is not the same operation as bumping a pin. Moving a
hash changes what CI runs, so decide that on its own and let Dependabot's cooldown
do it where it can.

## CI on a branch

CI runs on `pull_request` for every branch under review, on `push` to `main`,
and on `push` to a branch named `ci/<something>` — the prefix is how you ask for
a full run before a PR exists. `gh workflow run CI --ref <branch>`, through the
GitHub App dispatcher ([issue tracker](docs/agents/issue-tracker.md)), does the
same and works on any name; use it for a one-off, the prefix when you expect to
push repeatedly.

```bash
git switch -c ci/try-new-lint
# ...work, push...
git push -u origin ci/try-new-lint
```

Runs on a non-`main` ref are superseded: a second push cancels the first run.
A `main` push is never cancelled, so every landed commit keeps its own run.

One job is one sum of its steps, so `ci.yml`'s legs run as separate jobs:
`contracts` (the pre-build gate), `test` (one job per shard), `lint` (fmt,
clippy, the single-binary contract and, on a `main` push only, the release
build), `build-script` (the toolchain-free, fake-tool macOS build-script tests,
which need no macOS and run on Linux) and `macos` (the real-`security` keychain
contract, the Swift notification helper and the harness checks — every leg that
actually consults the host). `build-and-test`
aggregates them and is the
one check to require on a branch; it fails if any leg did. The release build
is `main`-only because nothing in CI consumes `target/release/agent-vm`;
the release binary and release test profiles are type-checked on every commit
(`cargo check --release -p agent-vm` and `--tests`).

`mutation-ledger.yml` is the only other workflow that gates this code: it checks
that every mutation row still compiles, nightly on `main` and on
`gh workflow run mutation-ledger.yml --ref <branch>`. It is not part of
`build-and-test`, so a red one has to be watched for.

`macos` is deliberately **one** job: hosted macOS runner capacity is what this
workflow cannot obtain ([#593](https://github.com/gregwebs/agent-vm/issues/593),
[#665](https://github.com/gregwebs/agent-vm/issues/665)), and a leg that waits
15 minutes is cancelled before its first step runs. One job per commit is one
request instead of two, and `build-and-test` names it when the wait ends badly.
Add a step to that job rather than a job of its own for the same reason.

`ci-retry.yml` retries a capacity-abandoned CI attempt: the completion event
judges attempt 1 and a 30-minute sweep reaches later attempts. Its only request
is `rerun-failed-jobs`, only when the failed jobs are abandoned zero-step legs
and `build-and-test`. It never retries a fork, a superseded run, a leg that ran,
or the `MAX_ATTEMPTS` cap: twelve attempts permit eleven ~15m01s retry intervals,
bounding a capacity trough at roughly 2h45m. The sweep is limited to ten runs
updated within two hours. Retry runs attach to `main`'s head commit and link
their judgement in the summary; the
maintainer watches for a red one because scheduled-run email follows the bot
that last changed the cron. A read-only dry run is:

```bash
gh-app.sh workflow run ci-retry.yml --ref main -f run_id=<id> [-f attempt=<n>]
```

Omit `run_id` to dry-run a sweep. A dispatch with `rerun` set writes and needs
repository-maintainer approval before it is started.

Keep the prefix for pre-PR branches. Opening a PR *from* a `ci/` branch brings
back exactly the duplicate the prefix exists to avoid — one run for the `push`,
one for the `pull_request`, same commit. Rename to the PR branch name through the
dispatcher's `gh pr` commands after opening, or open the PR from a branch without
the prefix and use `ci/` only for throwaway verification.

## Commit message style

Commits on this branch use a multi-paragraph "Why / How" style.
The commit and the information in its links and issues and PRs should recover all
reasoning about the changes made.


## Isolate `AGENT_VM_STATE_DIR` when building agent-vm across worktrees

`agent-vm`'s private microsandbox home is a single flat directory under
`$AGENT_VM_STATE_DIR` (default `$HOME/.local/state/agent-vm`), shared by *every*
`agent-vm` build on this host — it is not namespaced by worktree or branch. Because
sea-orm migrations are one-way, switching between worktrees that vendor different
microsandbox schemas trips a fail-fast guard; the error names the fix, and
[ADR-0004](docs/adr/0004-single-shared-msb-home.md) has the rationale.

If you're building and running `agent-vm shell`/`run` from more than one worktree in
the same session (or expect to), set `AGENT_VM_STATE_DIR` to a distinct path per
worktree first, e.g.
`export AGENT_VM_STATE_DIR="$HOME/.local/state/agent-vm-$(basename "$PWD")"`.

On macOS, keep that path short: microsandbox binds each sandbox's control/agent
socket under it, and `sun_path` is limited to ~103-108 bytes, so a long worktree or
branch name folded into the path above can overflow it. The socket-path preflight
fails closed rather than silently truncating; pick a shorter override, e.g. `~/.avm`.



## Release / version bump

Do **not** bump the workspace version in a pull request. Every concurrent PR
would edit the same line of `Cargo.toml`, so the bump is a guaranteed merge
conflict. The version is bumped at release time instead.

Provider/integration or image-source upgrade checklist:
- **Default-tool endpoint evidence:** the upgrade author audits exact names,
  TLS ports, roles, auth/feature conditions and excluded candidates against the
  pinned versions in [the canonical evidence](docs/default-tool-network-requests.md).
  Update declarations and independent expectation tests with the evidence.
  The release PR reviewer signs off before release approval. Recheck endpoint
  bug reports too; Copilot remains an explicit #340 gap, not a certified row.
  Launcher metadata does not automatically follow image-source bumps. Before
  approval, verify the exact release candidate's native matrix and any release
  waiver under [the acceptance
  rule](docs/default-tool-network-requests.md#maintenance-and-acceptance): merged
  evidence alone is insufficient.

Bump `workspace.package.version` in the root `Cargo.toml` on `main` at release
time, in a commit of its own (not in a feature PR).

```
$EDITOR Cargo.toml                     # version = "0.1.N+1"
cargo build                            # refreshes Cargo.lock
git commit -am "..."                   # lock alongside the bump
```

`Cargo.lock` always moves with the version, so commit it alongside.

Before tagging/releasing a launcher with a changed initial recommendation,
maintainers must review authenticated published registry/archive correspondence
and installed native registry **and** archive joins on both amd64 and arm64.
The v0.1.3 pin must not be released until the missing amd64 join is recorded and
the maintainer promotes the image or explicitly accepts the risk. Local CI and
arm64 evidence may permit merge; they do not complete #265, which stays open
until both architectures are verified. No recurring live adapter is wired into
`release-npm.yml`; tags/manual dispatch are release actions, not merge actions.

## Submodule merges

Both `vendor/microsandbox` and `vendor/agent-vm-images` are submodules.
Image maintenance is reviewed/merged independently before advancing its gitlink;
installed launchers do not depend on that source checkout. For either submodule, when a worktree changes both the agent-vm code and the
vendored code, merge inside the submodule **before** merging the superproject —
otherwise the superproject merge will conflict on the gitlink and you'll have to
redo the submodule merge anyway. Pattern:

1. `cd vendor/microsandbox && git merge --no-ff <subm-feature-branch>`
2. `cd ../.. && git add vendor/microsandbox` (bumps the gitlink)
3. `git merge --no-ff <agent-vm-feature-branch>`
   (resolves the gitlink conflict to the merge SHA from step 1)

If the feature branch lives in a separate git worktree, the
submodule branches in that worktree's `.git/modules/...` are not
visible from the main worktree. Push them across with
`git -C <worktree>/vendor/microsandbox push <main-worktree>/.git/modules/vendor/microsandbox <branch>:<branch>`
before attempting the submodule merge.
