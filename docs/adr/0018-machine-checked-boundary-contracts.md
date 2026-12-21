# ADR-0018: Machine-checked contracts on pure boundary predicates

## Status

Accepted.

## Context

Pure Rust predicates in `crates/agent-vm` govern security-critical sandbox
boundaries: HTTP path-escape checks, request framing, `sun_path` socket
budgets, authority config triggers, egress and hostname grammars, mount and set
rules, image pin invariants, resource sizing and hysteresis, credential
validation, and terminal prompt state. Sampling tests cannot exhaustively cover
all inputs for these pure functions.

[Verus](https://verus-lang.github.io/verus/guide/) checks `verus! { ... }`
blocks with an SMT solver during `cargo verus verify`, while standard
`cargo build`, `cargo test`, and `cargo clippy` erase all Verus annotations and
compile ordinary Rust without Verus installed. Both build and verification
share the pinned Rust toolchain in `rust-toolchain.toml`.

## Decision

- **The rule.** Every new pure function that decides a security boundary, a
  resource limit, or the parse of untrusted input carries a `verus!` contract.
  Existing pure predicates acquire one when modified. I/O, FFI, async paths,
  and locking remain out of scope.
- **Extract the decision, not the I/O.** Separate each pure decision kernel
  (operating on bytes, lengths, indices, or measured fact structs) from its
  thin trusted adapter that performs parsing, syscalls, and error formatting.
  Call sites invoke the adapter and see no verification types.
- **Syntax (`verus!` blocks in owning modules).** Use `verus! { ... }` blocks
  inside each owning module rather than `#[verus_spec]` attributes, because
  loop invariants in `#[verus_spec]` depend on unstable compiler attributes
  (`E0658`) that fail plain `rustc` builds.

### Summary of the verified surface

`cargo verus verify --locked -p agent-vm` checks contracts across these modules:

- **Config and authority:** `config` (path overlap/containment, file-local
  reference scope), `config_authority` (`authority_required` over `network`,
  `mounts`, `mount_sets`, `egress_sets`, and `default_tools`, plus
  directory/file ownership and link checks), `config_sets` (set names,
  `set:[ALIAS:]NAME` shapes, cycle/DAG visit actions, expansion work limits,
  scope resolution), and `config_mounts` / `mount` (selector classification,
  host/guest path spellings, equivalence and conflict decisions).
- **Egress and HTTP interception:** `egress_grammar` (scheme/target splitting,
  decimal port parsing), `egress_hostname` and `dns_name` (LDH names,
  non-numeric final labels, port scope), `egress_policy` (group rules, grant
  precedence), `network_requests` and `image_requests` (label classification,
  label/baseline budgets), and `intercept_hook` (`http` framing/escapes,
  `oauth_refresh` path exactness).
- **Mounts and host protection:** `protected_host_files`,
  `protected_config_dir`, and `git_metadata` (mode access, pointer spans, `HEAD`
  validation, lexical path resolution, worktree state machine,
  placement/coverage, declaration enclosure).
- **Credentials and secrets:** `secret_store` (service names, lowercase
  canonicalization, value bounds), `credential_yaml` (header/env names,
  depth/count limits, `%s` placeholders), `credential_env`,
  `credential_secretspec`, `credential_resolver`, and `secrets` (source
  selection, handshake capabilities/frame limits, label grammar, executable
  trust, provider replacement, capture gating, placeholder equality),
  `pi_credential_inspection` (safe provider labels, container/finding
  budgets), and `cli` / `secret` (`secret` and `image import` route checks,
  hidden-line bounds).
- **Images, resources, and UI relays:** `boot_image`, `image_capabilities`,
  `image_acquire`, `image_import`, `image_build`, `image_publish`, `image_miss`,
  `image_pin`, and `image_log_guard` (image ref/digest/platform checks, pin
  CAS/active-set/schema bounds, tracing redaction), `msb_install` (`sun_path`
  budget), `resources` (launch sizing, memory/CPU hysteresis, rebase, recovery
  seed), and `access_prompt` / `direct_pty` (prompt line/answer guard,
  hold/queue limits, VT parser, PTY ledger).
- **Terminal prompts and key decoding:** `terminal_keys` (bounded
  escape/CSI/SS3/paste decoder: exact arrows, abort-byte precedence, sequence
  bound, paste suppression) and `github_repos::prompt` (selector cursor/mark
  step, viewport capacity/start, and provenance width-fit decision).

### The trusted boundary

Verified kernels trust their unproved adapters and environment, including:
syscall wrappers (`metadata`, `symlink_metadata`, `canonicalize`,
`st_dev`/`st_ino`), third-party parsers (`serde_json`, `url`, `ipnetwork`,
`microsandbox_image`, `granit-parser`, `serde-saphyr`), string-to-byte
conversions, graph walks and index lookups (`config_sets`, `egress_reference`),
downstream credential wiring (`launch_credentials`), metrics polling and SDK
apply shells (`resources`), `O_NOFOLLOW`/lock/atomic-write I/O, and
`vendor/microsandbox`. Source-tripwire tests in `egress_reference` and
`image_requests` complement structural review where data-flow invariants cannot
be proved in Verus.

### CI verification gate

Because `cargo verus verify` exits 0 when cached or when no `verus!` code is
verified, CI runs `script/test/verus-verification.sh`:

- `--repo-gate` cleans `agent-vm` (keeping `vstd` cached), runs `cargo verus
  verify --locked -p agent-vm`, and requires `[1-9][0-9]* verified, 0 errors`.
- `--controls` verifies a passing fixture crate and confirms a deliberately
  broken fixture fails with `postcondition not satisfied`.

## Alternatives

- **Rely solely on unit tests and prose.** Rejected because sampling tests
  cannot verify behavior over all inputs.
- **Create a separate `crates/agent-vm-verified` crate now.** Rejected to keep
  contracts beside their owning modules (retained as a fallback if verification
  time grows substantially).
- **Run a bare `cargo verus verify` in CI.** Rejected because stale caches and
  missing opt-in flags exit 0 without verifying contracts.

## Consequences

- Ordinary `cargo build`, `cargo test`, and `cargo clippy` need no Verus
  installation (`vstd` adds a small one-time compile dependency).
- Boundary predicates are checked twice: by Verus specs and by erased
  `#[test]` / proptest tables.
- Local verification should use `CARGO_TARGET_DIR=target/verus` because
  `cargo verus` sets `RUSTC_WRAPPER` and would otherwise invalidate normal
  build caches.
- Version bumps to Verus, `vstd`, and `rust-toolchain.toml` move together and
  are enforced by `script/check-rust-toolchain.sh`.
