//! Fault-detection controls in disposable source copies; never edit kernels in place.
//!
//! Ported from `script/test/egress-mutations.py` (#695). A row mutates one
//! tracked file in a throwaway copy of the tree, runs the control that is
//! supposed to notice, and requires that control to fail. A compiler error, a
//! timeout, or a missing test is not a killed mutation: each of those is a
//! **harness** failure and says so.
//!
//! # Where a row's verdict comes from
//!
//! Six kinds of control, one ledger:
//!
//! * [`Run::AgentBin`] / [`Run::AgentTest`] build the mutated `agent-vm` crate
//!   and run one `cargo test` target.
//! * [`Run::Proof`] verifies the mutated crate with the pinned Verus gate
//!   (`script/test/verus-verification.sh --repo-gate`).
//! * [`Run::ReadAt`] mutates text that a *prebuilt* `harness` control reads from
//!   disk at run time (`--repo-root .`), so the mutation is the copy's and the
//!   binary is the checkout's.
//! * [`Run::Crate`] (#695) mutates a `crates/harness` source, rebuilds the
//!   harness crate from the copy, and runs that build's own control. This is
//!   the only shape that can grade Rust *behaviour* that moved off Python into
//!   a compiled binary: the seventeen rows #693 and #694 had to drop needed
//!   exactly this.
//! * [`Run::HarnessLib`] mutates a `crates/harness` source and runs one
//!   `cargo test -p agent-vm-harness --lib` filter from a rebuild of the copy.
//!
//! # A verdict must not depend on build history (#327)
//!
//! Rows build in this checkout's `target/egress-mutations/target`, never its
//! `target/`; proof rows keep the documented `target/verus`, which their gate
//! cleans on every run. Cargo's fingerprints ignore the copy's path, so a target
//! dir that is warm from an earlier run can answer with an artifact that was
//! never compiled from *this* mutation. Two rules carry the verdict:
//!
//! * every compiling row removes its package's artifacts (`cargo clean -p …`)
//!   before it builds, and
//! * every compiling row then requires cargo to report that it recompiled that
//!   package from the copy.
//!
//! A row whose mutated source cargo reports as fresh, or as never compiled, is a
//! harness failure -- never a surviving mutant.
//!
//! # Cost
//!
//! Warm-ups (the `agent-vm` test units, the Verus gate, the harness crate's
//! dependencies and library test build) run once, outside every per-row bound. Measured on an Apple
//! Silicon host with a warm compiler cache, one row costs 7-21 s for a
//! [`Run::Crate`] rebuild, 7-10 s for a [`Run::Proof`] verification, ~4 s for a
//! [`Run::ReadAt`] control, and 10-50 s for a [`Run::AgentBin`] target, which
//! relinks the whole `agent-vm` binary after `cargo clean -p agent-vm` -- that
//! relink is #327's price and it is why the full ledger is a ~52 minute run while
//! CI never runs the matrix. Every subprocess wait is bounded
//! ([`CONTROL_BOUND`] per row, [`WARMUP_BOUND`] per warm-up), so a hung control
//! fails a gate instead of hanging it.
//!
//! # Proving a replacement still compiles (#826)
//!
//! `--check-anchors` resolves *find text only*: it proves each pre-mutation anchor
//! is present the expected number of times and never that a replacement compiles.
//! A row whose injection names an API that has since been renamed therefore passes
//! CI and controls nothing, reporting "the mutant was never compiled" only when
//! someone runs it (#581, #826). `--check-compiles` closes that gap without the
//! matrix's cost: it applies each selected row's replacement to the same
//! disposable copy and builds the crate the mutation is in -- `cargo test
//! --no-run` of the `agent-vm` bin or test target the row runs, `cargo build` of
//! the harness for a harness source, `cargo test --no-run --lib` of the harness
//! library for a [`Run::HarnessLib`] row, `cargo build` of the `agent-vm` bin for
//! a proof row, `bash -n` for a shell fixture.
//!
//! What it does **not** buy, said here so the total cannot be read as more:
//!
//! * `Run::Proof`'s 54 rows are checked `rust-only`. Plain Rust erases `verus!`
//!   proof and spec code, so a verifier-side error survives this check; that is
//!   the Verus gate's job, and the summary counts those rows separately.
//! * A successful build says nothing about whether a row's test filter still
//!   matches, whether the mutant still fails the intended assertion, or whether it
//!   still changes the behaviour its name claims. Only the matrix answers that.
//! * `bash -n` is a syntax parse of a shell fixture, not a compile.
//!
//! Why build the linked target rather than `cargo check`: `cargo check --test
//! <target>` and `--tests` *do* select test code, so the blanket claim that a
//! metadata check cannot see `#[cfg(test)]` is false. The reasons to link are
//! narrower, and they cost: the artifact contract is then the matrix's own
//! (`cargo test --no-run` is what a row builds), and a link error is caught.
//! Measured after `cargo clean -p agent-vm` on an 8-core host under load,
//! `check --test pty_driver` took 33 s and `test --no-run --test pty_driver` took
//! 118 s -- so this is ~3.5x the price of a metadata check, and a hosted-CI
//! benchmark could justify switching. The verdict requires cargo to report *that*
//! artifact as compiled, so a stale fingerprint cannot answer for it either.
//!
//! Cost is the matrix's build without the run: warm-ups for the selected rows'
//! crates compile once per run, then one `cargo clean -p` plus the crate rebuild
//! per row. Six rows measured 275 s warm and 825 s with an empty mutation target
//! directory on a loaded 8-core host. 433 rows is not a per-contracts-run price,
//! so the mode is selectable four ways: `--only NAME`, `--sample N
//! --sample-seed SEED` (a seeded ranking, not a bounded rotation: a row is likely
//! to come up within `rows/N` changed seeds, and nothing guarantees it),
//! `--changed-path PATH` (repeatable, adding every row anchored in a path a commit
//! changed), and `--shard I/N` to fan the ledger over jobs. CI runs a sample plus
//! the changed-path rows in the contracts gate, and the whole ledger on a schedule
//! (`.github/workflows/mutation-ledger.yml`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
    time::{Duration, Instant, SystemTime},
};

use serde_json::{Value, json};

/// Bound on one control, mutated build included. A wedged control is a failure,
/// not a hung gate.
const CONTROL_BOUND: Duration = Duration::from_secs(240);
/// Bound on one warm-up build: a cold dependency graph is a build cost, not a
/// control's verdict, so it gets its own generous bound outside the matrix.
const WARMUP_BOUND: Duration = Duration::from_secs(3600);

/// Where the mutated `agent-vm` rows and the mutated harness rows both build.
/// Sharing one dir means the dependency graph is compiled once for both; the
/// per-row `cargo clean -p <package>` is what keeps a shared dir honest.
const HARNESS_TARGET: &str = "target/egress-mutations/target";
/// The documented Verus target dir, cleaned by its own gate on every run.
const PROOF_TARGET: &str = "target/verus";

const AGENT_PACKAGE: &str = "crates/agent-vm/Cargo.toml";
const HARNESS_PACKAGE: &str = "crates/harness/Cargo.toml";
/// The prefix every retargeted launch-plan control's filter starts with.
///
/// Those rows run one leaf of the `agent-vm` bin target, so their argv ends in
/// `-- --exact` (§7.1); every other row keeps libtest's substring selection,
/// because a group filter (`egress_policy`, `network::tests::`) is intentional.
const LAUNCH_DRIVEN_PREFIX: &str = "launch_plan::tests::driven::";

/// Cargo's whole-build failure line, as `--message-format=json-render-diagnostics`
/// renders it: that mode renders diagnostics as *text*, so cargo emits no
/// `compiler-message` records and the signal is the summary line or a typed error.
const BUILD_FAILED: &str = "error: could not compile ";
/// The Verus gate's proof-failure summary. It only exists once the crate
/// compiled, so its presence means the failure is a failed *proof*.
const VERUS_SUMMARY: &str = "verification results::";

/// Which command a row runs, and where it builds.
#[derive(Debug, Clone, Copy)]
enum Run {
    /// `cargo test -p agent-vm --bin agent-vm <filter>`.
    AgentBin(&'static str),
    /// `cargo test -p agent-vm --test <target> <filter>`.
    AgentTest(&'static str, &'static str),
    /// `bash script/test/verus-verification.sh --repo-gate`.
    Proof,
    /// The prebuilt `harness` binary, which reads the mutated file at run time.
    ReadAt(&'static [&'static str]),
    /// The copy's own rebuilt `harness` binary.
    Crate(&'static [&'static str]),
    /// `cargo test -p agent-vm-harness --lib <filter(s)>`.
    HarnessLib(&'static [&'static str]),
}

impl Run {
    /// The package whose artifacts the row removes and then requires to be
    /// recompiled. `None` for a control this ledger does not build: the Verus
    /// gate cleans `target/verus` itself, and a `ReadAt` control builds nothing.
    fn package(self) -> Option<&'static str> {
        match self {
            Run::AgentBin(_) | Run::AgentTest(..) => Some(AGENT_PACKAGE),
            Run::Crate(_) | Run::HarnessLib(_) => Some(HARNESS_PACKAGE),
            Run::Proof | Run::ReadAt(_) => None,
        }
    }

    fn target_dir(self) -> &'static str {
        match self {
            Run::Proof => PROOF_TARGET,
            _ => HARNESS_TARGET,
        }
    }
}

/// One mutation: a find/replace in `path`, and the control that must fail.
#[derive(Debug, Clone, Copy)]
struct Row {
    name: &'static str,
    path: &'static str,
    /// The pre-mutation text. `--check-anchors` proves it is present `anchors`
    /// times and nothing more.
    old: &'static str,
    new: &'static str,
    run: Run,
    /// What the killed control must have said. A non-zero exit alone can be a
    /// usage error, which is not fault detection. More than one shape is listed
    /// where the same fault reaches the caller two ways: an `assert!` panics,
    /// a returned `Err` reaches `main`'s `{label}: FAIL: ` line, which
    /// [`LABELED_FAILURE_MARKER`] matches.
    markers: &'static [&'static str],
    /// How many times `old` must occur. Two only where the language repeats the
    /// same statement at two sites a single mutation must reach.
    anchors: usize,
}

/// The shape `harness/src/main.rs` prints for a command's own unexpected error:
/// `{label}: FAIL: {error}`. The label is the command's own
/// (`Cli::failure_label`), so a row cannot name it as a literal; a marker equal
/// to this constant asks for the shape instead. `main` prints the prefixes in
/// `OWN_VERDICTS` unchanged, so a bare `FAIL: ` line is not this shape.
const LABELED_FAILURE_MARKER: &str = "{label}: FAIL: ";

/// Whether `text` holds a line in [`LABELED_FAILURE_MARKER`]'s shape: a
/// non-empty label, then `: FAIL: `.
fn labeled_failure(text: &str) -> bool {
    text.lines()
        .any(|line| line.find(": FAIL: ").is_some_and(|at| at > 0))
}

/// The anchor ledger. One row per property a control is meant to notice; the
/// comment above each group says what its mutation is *for*.
///
/// Rows are the independent oracle of the ported checks: the assertion says what
/// the code must do, the row says that the assertion bites.
fn ledger() -> Vec<Row> {
    vec![
        Row {
            name: r#"lan-dns"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"gateway_dns: grants.internet, public:"#,
            new: r#"gateway_dns: grants.internet || grants.lan, public:"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"profiles"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"    pub(crate) fn policy(&self) -> microsandbox::NetworkPolicy {
        use microsandbox_network::policy::{Action, Destination, DestinationGroup, Rule};
        let emitted = group_rules(self.groups);"#,
            new: r#"    pub(crate) fn policy(&self) -> microsandbox::NetworkPolicy {
        use microsandbox_network::policy::{Action, Destination, DestinationGroup, Rule};
        if self.groups.lan || self.groups.host || self.groups.internet {
            use microsandbox_network::policy::NetworkProfile;
            return microsandbox::NetworkPolicy::from_profiles([
                NetworkProfile::Public, NetworkProfile::Private, NetworkProfile::Host]);
        }
        let emitted = group_rules(self.groups);"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mapped-v6"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"&& v6.prefix() >= 96"#,
            new: r#"&& false && v6.prefix() >= 96"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"leading-zero"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"if bytes[0] == 0x30 { return None; }"#,
            new: r#"if bytes[0] == 0xff { return None; }"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"leading-zero-proof"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"if bytes[0] == 0x30 { return None; }"#,
            new: r#"if bytes[0] == 0xff { return None; }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"scheme-any"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"} else if contains_separator(s, 0) {
        Err(LayoutError::UnsupportedScheme)"#,
            new: r#"} else if contains_separator(s, 0) {
        Ok((SchemeSel::Any, 0))"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"scheme-any-proof"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"} else if contains_separator(s, 0) {
        Err(LayoutError::UnsupportedScheme)"#,
            new: r#"} else if contains_separator(s, 0) {
        Ok((SchemeSel::Any, 0))"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"port-value"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"port: Some(port) }"#,
            new: r#"port: Some(if port == 22 { 80 } else { port }) }"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 2,
        },
        Row {
            name: r#"port-value-proof"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"port: Some(port) }"#,
            new: r#"port: Some(if port == 22 { 80 } else { port }) }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 2,
        },
        Row {
            name: r#"address-substring"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"addr_start: 0, addr_end: t.len(), port: None"#,
            new: r#"addr_start: 1, addr_end: t.len(), port: None"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"address-substring-proof"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"addr_start: 0, addr_end: t.len(), port: None"#,
            new: r#"addr_start: 1, addr_end: t.len(), port: None"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"bracket-suffix"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"if k + 1 != t.len() && t[k+1] != 0x3a { return Err(LayoutError::MalformedAddress); }"#,
            new: r#"if k + 1 != t.len() && t[k+1] != 0x3a { return Ok(TargetLayout { addr_start: 1, addr_end: k, port: None }); }"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"bracket-suffix-proof"#,
            path: r#"crates/agent-vm/src/egress_grammar.rs"#,
            old: r#"if k + 1 != t.len() && t[k+1] != 0x3a { return Err(LayoutError::MalformedAddress); }"#,
            new: r#"if k + 1 != t.len() && t[k+1] != 0x3a { return Ok(TargetLayout { addr_start: 1, addr_end: k, port: None }); }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"request-port-ignored"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"&self.name == name && self.effective_ports(ports).contains(&port.get())"#,
            new: r#"&self.name == name"#,
            run: Run::AgentBin(r#"network_request_coverage"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"request-internet-ignored"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"let public = group_rules(self.groups).public;"#,
            new: r#"let public = false;"#,
            run: Run::AgentBin(r#"network_request_coverage"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"request-report-unbounded"#,
            path: r#"crates/agent-vm/src/network_requests.rs"#,
            old: r#".take_while(|(shown, _)| report_budget_allows(*shown))"#,
            new: r#".take_while(|_| true)"#,
            run: Run::AgentBin(r#"network_requests::tests::"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"request-limit"#,
            path: r#"crates/agent-vm/src/network_requests.rs"#,
            old: r#"    ensures ok == request_count_within_limit_spec(count),
{
    count <= MAX_NETWORK_REQUESTS
}"#,
            new: r#"    ensures ok == request_count_within_limit_spec(count),
{
    count <= MAX_NETWORK_REQUESTS + 1
}"#,
            run: Run::AgentBin(r#"network_requests::tests::"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"request-limit-proof"#,
            path: r#"crates/agent-vm/src/network_requests.rs"#,
            old: r#"    ensures ok == request_count_within_limit_spec(count),
{
    count <= MAX_NETWORK_REQUESTS
}"#,
            new: r#"    ensures ok == request_count_within_limit_spec(count),
{
    count <= MAX_NETWORK_REQUESTS + 1
}"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"domain-all-ports"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"ports: effective.into_iter().map(PortRange::single).collect(),"#,
            new: r#"ports: vec![],"#,
            run: Run::AgentBin(r#"hostname_rule_shape"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"domain-any-protocol"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"protocols: vec![Protocol::Tcp],"#,
            new: r#"protocols: vec![],"#,
            run: Run::AgentBin(r#"hostname_rule_shape"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"domain-first"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"rules.extend(domain_rules(&self.effective.hostnames, &ports));"#,
            new: r#"rules.splice(0..0, domain_rules(&self.effective.hostnames, &ports));"#,
            run: Run::AgentBin(r#"hostname_rule_shape"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"hostname-dns"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"rules.extend(domain_rules(&self.effective.hostnames, &ports));"#,
            new: r#"rules.push(Rule::allow_dns()); rules.extend(domain_rules(&self.effective.hostnames, &ports));"#,
            run: Run::AgentBin(r#"hostname_rule_shape"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"tls-ports-missing"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"Some(ports) => tls.intercepted_ports(ports.clone()),"#,
            new: r#"Some(_) => tls,"#,
            run: Run::AgentBin(r#"hostname_launch_keeps_strict_and_intercepts_every_domain_port"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"tls-off"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"let enable_tls = !publish_ports.is_empty() || hostname_ports.is_some();"#,
            new: r#"let enable_tls = !publish_ports.is_empty();"#,
            run: Run::AgentBin(r#"hostname_launch_keeps_strict_and_intercepts_every_domain_port"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"bare-port-443-only"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"HostnameScope::InterceptedPorts => ports.to_vec(),"#,
            new: r#"HostnameScope::InterceptedPorts => { let _ = ports; vec![443] },"#,
            run: Run::AgentBin(r#"hostname_rule_shape"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dns-port-allowed"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"if p == 53 || p == 853 { Err(HostnameScopeError::DnsPort) }"#,
            new: r#"if false { Err(HostnameScopeError::DnsPort) }"#,
            run: Run::AgentBin(r#"egress_hostname::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dns-port-allowed-proof"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"if p == 53 || p == 853 { Err(HostnameScopeError::DnsPort) }"#,
            new: r#"if false { Err(HostnameScopeError::DnsPort) }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"udp-hostname"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"if scheme == SchemeSel::Udp { return Err(HostnameScopeError::Udp); }"#,
            new: r#"if false { return Err(HostnameScopeError::Udp); }"#,
            run: Run::AgentBin(r#"egress_hostname::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"udp-hostname-proof"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"if scheme == SchemeSel::Udp { return Err(HostnameScopeError::Udp); }"#,
            new: r#"if false { return Err(HostnameScopeError::Udp); }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"numeric-final-label"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"!numeric_label_bytes(bytes)"#,
            new: r#"{ let _ = numeric_label_bytes(bytes); true }"#,
            run: Run::AgentBin(r#"egress_hostname::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"numeric-final-label-proof"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"!numeric_label_bytes(bytes)"#,
            new: r#"{ let _ = numeric_label_bytes(bytes); true }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"single-label-refused"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"None => {
            proof {"#,
            new: r#"None => { return false;
            proof {"#,
            run: Run::AgentBin(r#"egress_hostname::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"single-label-refused-proof"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"None => {
            proof {"#,
            new: r#"None => { return false;
            proof {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"alias-allowed"#,
            path: r#"crates/agent-vm/src/egress_hostname.rs"#,
            old: r#"if host == "host.microsandbox.internal" {"#,
            new: r#"if false {"#,
            run: Run::AgentBin(r#"grammar_error_precedence_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"hostname-proxy-unchecked"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"if egress.has_hostnames() && observation.blocks_hostname_grants() {"#,
            new: r#"if false && egress.has_hostnames() && observation.blocks_hostname_grants() {"#,
            run: Run::AgentBin(r#"hostname_proxy_selection_mirrors_the_host_connector"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"proxy-any-scheme"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,"#,
            new: r#"Some((_, rest)) => rest,"#,
            run: Run::AgentBin(r#"hostname_proxy_selection_mirrors_the_host_connector"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"proxy-first-var-only"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"usable |= connector_would_select(&value);"#,
            new: r#"if notice.is_none() { usable |= connector_would_select(&value); }"#,
            run: Run::AgentBin(r#"hostname_proxy_selection_mirrors_the_host_connector"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"proxy-no-proxy-ignored"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"connector_used: usable && !wildcard,"#,
            new: r#"connector_used: usable && (wildcard || !wildcard),"#,
            run: Run::AgentBin(r#"hostname_proxy_selection_mirrors_the_host_connector"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"early-return"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"let policy = self.egress.policy();"#,
            new: r#"if self.publish_ports.is_empty() && !self.auto_publish { return builder; }
        let policy = self.egress.policy();"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"early-return-g1"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"let policy = self.egress.policy();"#,
            new: r#"if self.publish_ports.is_empty() && !self.auto_publish { return builder; }
        let policy = self.egress.policy();"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"early-return-g2"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"let policy = self.egress.policy();"#,
            new: r#"if self.publish_ports.is_empty() && !self.auto_publish { return builder; }
        let policy = self.egress.policy();"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-strict"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.strict(false);"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-tls"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.tls(|tls| tls.enabled(true));"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-ports"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.tls_overlay(|tls| tls.intercepted_ports(vec![8443]));"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-rebind"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.dns(|dns| dns.rebind_protection(false));"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-nameservers"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.dns(|dns| dns.nameservers([std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))]));"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-intercept-limit"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.intercept(|intercept| intercept.max_request_bytes(1));"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-secret"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.secret(|secret| secret.env("MSB_MUTANT").value("synthetic").allow("example.com"));"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dense-connections"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"network = network.policy(policy);"#,
            new: r#"network = network.policy(policy);
            network = network.max_connections(0);"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"unknown-key"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"applied.as_object_mut().unwrap().remove("policy");"#,
            new: r#"applied["unknown_mutation"] = serde_json::json!(true);
        applied.as_object_mut().unwrap().remove("policy");"#,
            run: Run::AgentBin(
                r#"network::tests::default_plan_denies_all_egress_and_preserves_non_policy_network_config"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The helper's signature is the anchor, so it has to name the exact parameter
        // list the test file compiles today (it gained `proxy_from_env` when the
        // launcher began opting into ambient proxy discovery).
        Row {
            name: r#"zero-secret"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["secrets"]["secrets"] = serde_json::json!([{ "env_var": "MSB_MUTANT" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-secret"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["secrets"]["secrets"] = serde_json::json!([{ "env_var": "MSB_MUTANT" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-header"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["secrets"]["header_credentials"] = serde_json::json!([{ "id": "mutant" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-header"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["secrets"]["header_credentials"] = serde_json::json!([{ "id": "mutant" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-route"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["intercept"]["rules"] = serde_json::json!([{ "host": "example.com" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-route"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["intercept"]["rules"] = serde_json::json!([{ "host": "example.com" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-hook"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["intercept"]["hook"] = serde_json::json!(["mutant"]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-hook"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["intercept"]["hook"] = serde_json::json!(["mutant"]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-tls"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["tls"]["enabled"] = serde_json::json!(true);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-tls"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["tls"]["enabled"] = serde_json::json!(true);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-policy"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["policy"]["rules"] = serde_json::json!([{ "action": "allow" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-policy"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["policy"]["rules"] = serde_json::json!([{ "action": "allow" }]);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-strict"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["strict"] = serde_json::json!(false);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-strict"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["strict"] = serde_json::json!(false);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-missing-secrets"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["secrets"].as_object_mut().unwrap().remove("secrets");"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-missing-secrets"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["secrets"].as_object_mut().unwrap().remove("secrets");"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"zero-missing-rules"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["intercept"].as_object_mut().unwrap().remove("rules");"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::a_zero_provisioning_launch_boots_with_no_tls_overlay"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"g1-missing-rules"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven.rs"#,
            old: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {"#,
            new: r#"fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    let mut changed = network.clone();
    let network = &mut changed;
    network["intercept"].as_object_mut().unwrap().remove("rules");"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::catalog::default_tools_launch_with_their_declared_provisioning"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"overlay-equal-length"#,
            path: r#"crates/agent-vm/src/launch_credentials/injection.rs"#,
            old: r#"let base_ports = intercepted_ports_of(&network)?;"#,
            new: r#"let base_ports = intercepted_ports_of(&network)?;
        network = network.policy(serde_json::from_value(serde_json::json!({"default_egress":"deny","default_ingress":"allow","rules": [
{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"}]})).unwrap());"#,
            run: Run::AgentBin(r#"credential_overlay_preserves_base_network_plan"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The three rows below control one property: a rejected allowance is refused
        // before launch state exists. The injection creates that state just ahead of
        // the parse that rejects, and it goes through the constructor `launch` itself
        // calls, so it names exactly the directories the test asserts are absent
        // instead of restating the hash-to-path rule. #581: an earlier spelling,
        // `ProjectSession::for_cwd()`, named a constructor that did not exist, so all
        // three rows reported "the mutant was never compiled" (E0599) and controlled
        // nothing while `--check-anchors` kept passing it -- that check resolves find
        // text only and never compiles a replacement.
        Row {
            name: r#"preparse-project"#,
            path: r#"crates/agent-vm/src/launch_plan.rs"#,
            old: r#"
        let network_plan = crate::network::Plan::from_args(
            inputs.args.network,
            inputs.user_network,
            Some(inputs.set_scopes),
            grant.authorized_tool_egress(),
        )?;"#,
            new: r#"
        let early = ProjectSession::for_project(inputs.project)?;
        std::fs::create_dir_all(&early.state_dir)?;
        let network_plan = crate::network::Plan::from_args(
            inputs.args.network,
            inputs.user_network,
            Some(inputs.set_scopes),
            grant.authorized_tool_egress(),
        )?;"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::rejected_allowance_is_refused_before_launch_state_is_created"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"preparse-mounts"#,
            path: r#"crates/agent-vm/src/launch_plan.rs"#,
            old: r#"
        let network_plan = crate::network::Plan::from_args(
            inputs.args.network,
            inputs.user_network,
            Some(inputs.set_scopes),
            grant.authorized_tool_egress(),
        )?;"#,
            new: r#"
        let early = ProjectSession::for_project(inputs.project)?;
        std::fs::create_dir_all(early.state_dir.with_extension("mounts"))?;
        let network_plan = crate::network::Plan::from_args(
            inputs.args.network,
            inputs.user_network,
            Some(inputs.set_scopes),
            grant.authorized_tool_egress(),
        )?;"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::rejected_allowance_is_refused_before_launch_state_is_created"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"preparse-secrets"#,
            path: r#"crates/agent-vm/src/launch_plan.rs"#,
            old: r#"
        let network_plan = crate::network::Plan::from_args(
            inputs.args.network,
            inputs.user_network,
            Some(inputs.set_scopes),
            grant.authorized_tool_egress(),
        )?;"#,
            new: r#"
        let early = ProjectSession::for_project(inputs.project)?;
        std::fs::create_dir_all(early.state_dir.with_extension("secrets"))?;
        let network_plan = crate::network::Plan::from_args(
            inputs.args.network,
            inputs.user_network,
            Some(inputs.set_scopes),
            grant.authorized_tool_egress(),
        )?;"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::rejected_allowance_is_refused_before_launch_state_is_created"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"valid-no-fork"#,
            path: r#"crates/agent-vm/src/launch_plan/tests/driven/network.rs"#,
            old: r#"&["--mount", &mount, "--allow-egress", "api.example.com"]"#,
            new: r#"&["--allow-egress", "api.example.com"]"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::rejected_allowance_is_refused_before_launch_state_is_created"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"valid-no-credential"#,
            path: r#"crates/agent-vm/src/launch_credentials.rs"#,
            old: r#".context("snapshotting host credentials")?;"#,
            new: r#".context("snapshotting host credentials")?;
        if let Some(file) = &creds.anthropic_token_file { std::fs::remove_file(file)?; }"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::rejected_allowance_is_refused_before_launch_state_is_created"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #693: the wire and dispatcher controls are harness checks now. Each runs
        // with the disposable copy as its repository root, so the mutation it grades is
        // the copy's own probe library or fixture module, while the harness binary is
        // the checkout's.
        Row {
            name: r#"dns-short-read"#,
            path: r#"script/test/fixtures/egress-probe.sh"#,
            old: r#"dd bs=1 count="$frame""#,
            new: r#"dd bs="$frame" count=1"#,
            run: Run::ReadAt(&[
                r#"egress-probe"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: r#"dns-eof"#,
            path: r#"script/test/fixtures/egress-probe.sh"#,
            old: r#"_probe_timeout "$deadline" dd bs=1 count="$frame""#,
            new: r#"_probe_timeout "$deadline" cat"#,
            run: Run::ReadAt(&[
                r#"egress-probe"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // --- Restored crate rows (#695) -----------------------------------------
        // Every row below grades Rust *behaviour* that #693 or #694 had to drop,
        // because its subject moved from a Python file into a crate the harness
        // binary is compiled from: a text mutation of the old copy could never reach
        // a prebuilt binary, so the row could not fail. `Run::Crate` mutates the
        // crate, rebuilds it from the copy, and runs that build's own control, which
        // is the grading path a Python-only runner could not have.
        // ADR-0065's per-case allowance lifecycle: each deletion is one way a case runs
        // without its record (PA1x then passes while proving nothing) or leaves one
        // behind.
        Row {
            name: r#"allowance-seed-dropped"#,
            path: r#"crates/harness/src/egress_run.rs"#,
            old: r#"            let mut failures = prepare_allowance(work, case.case, lan);"#,
            new: r#"            let mut failures = Vec::new();"#,
            run: Run::ReadAt(&[
                r#"egress-supervisor"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: r#"allowance-restore-dropped"#,
            path: r#"crates/harness/src/egress_run.rs"#,
            old: r#"    if ALLOWANCE_CASES.contains(&case.case) {
        failures.extend(remove_allowances(work));
    }"#,
            new: r#""#,
            run: Run::ReadAt(&[
                r#"egress-supervisor"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: r#"allowance-final-cleanup-dropped"#,
            path: r#"crates/harness/src/egress_run.rs"#,
            old: r#"    cleanup_errors.extend(final_cleanup(&work));"#,
            new: r#"    cleanup_errors.extend(remove_credentials(&work));"#,
            run: Run::ReadAt(&[
                r#"egress-supervisor"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // ADR-0066 (PA2): the same shape for the live-allowance case, whose evidence is
        // a *transition*. Dropping any of its three call sites must be caught: without
        // the pre-launch reset a seeded store makes the first, supposed-to-be-refused
        // probe pass; without the verdict the case would pass on the guest's markers
        // alone; without the restore the record and the writer's lock leak.
        Row {
            name: r#"live-allowance-reset-dropped"#,
            path: r#"crates/harness/src/egress_run.rs"#,
            old: r#"            let failures = prepare_live_allowance(work, case.case);"#,
            new: r#"            let failures = Vec::new();"#,
            run: Run::ReadAt(&[
                r#"egress-supervisor"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: r#"live-allowance-verdict-dropped"#,
            path: r#"crates/harness/src/egress_run.rs"#,
            old: r#"        failures.extend(check_live_allowance(work, owned.ident(), &text));"#,
            new: r#""#,
            run: Run::ReadAt(&[
                r#"egress-supervisor"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: r#"live-allowance-cleanup-dropped"#,
            path: r#"crates/harness/src/egress_run.rs"#,
            old: r#"    if case.case == "PA2" {
        failures.extend(cleanup_pa2(work));
    }"#,
            new: r#""#,
            run: Run::ReadAt(&[
                r#"egress-supervisor"#,
                r#"--self-test"#,
                r#"--repo-root"#,
                r#"."#,
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // #694 dropped fifteen rows whose subjects became Rust behaviour. The eight
        // case-table rows are graded by the independent inventories in the ported
        // controls -- `the plan and the recorder agree` re-derives the argv shape,
        // the tool, the dispatch kind and the environment from its own rules, and
        // `the required calibrations and their links` holds the four calibration
        // lists itself, so deleting one from the table cannot delete its oracle.
        Row {
            name: "shell-argv",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"    if case.guest {
        let extra = if hostname_tier(case) {"#,
            new: r#"    if case.guest {
        argv.push("shell".to_owned());
        argv.push("-c".to_owned());
        let extra = if hostname_tier(case) {"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the plan and the recorder agree",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "credential-tool",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"    argv.push(case.tool.to_owned());
    let ident = if options.attempt.is_empty() {"#,
            new: r#"    argv.push("egressprobe".to_owned());
    let ident = if options.attempt.is_empty() {"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the plan and the recorder agree",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "rejection-guest",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"        kind: if case.guest {
            "guest"
        } else {
            "validation-only"
        }"#,
            new: r#"        kind: if case.guest || case.case == "RJ1" {
            "guest"
        } else {
            "validation-only"
        }"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the plan and the recorder agree",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "extra-env",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"    let mut env = base_environment(work);"#,
            new: r#"    let mut env = base_environment(work);
    env.push(("MUTANT".to_owned(), "1".to_owned()));"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the plan and the recorder agree",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // The four calibrations: each deletion leaves a case that proves only part of
        // its protocol matrix, which is exactly what the ported control's own list
        // is there to notice.
        Row {
            name: "tcp-calibration",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"        "LC1" => &["lan-tcp80", "lan-tcp81", "lan-udp90", "lan-udp80"],"#,
            new: r#"        "LC1" => &["lan-tcp80", "lan-udp90", "lan-udp80"],"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the required calibrations and their links",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "udp-calibration",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"        "LC1" => &["lan-tcp80", "lan-tcp81", "lan-udp90", "lan-udp80"],"#,
            new: r#"        "LC1" => &["lan-tcp80", "lan-tcp81", "lan-udp90"],"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the required calibrations and their links",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "v6-calibration",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"        "V6" | "V6c" => &["public-v6-1111", "public-v6-1001"],"#,
            new: r#"        "V6" | "V6c" => &["public-v6-1111"],"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the required calibrations and their links",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "resolver-calibration",
            path: "crates/harness/src/egress_cases.rs",
            old: r#"        "I1" => &[
            "public-1111",
            "public-1001",
            "gateway-udp","#,
            new: r#"        "I1" => &[
            "public-1111",
            "gateway-udp","#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "the required calibrations and their links",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // The nine cleanup/catalog rows. `a timeout separates the launch from its
        // cleanup` is the control that owns most of the teardown contract -- the verb
        // sequence, the stale socket, and a cleanup that reports what went wrong -- so
        // one line of `egress_launch::cleanup` per row is what it must notice. The
        // identity signals are graded by `a failed force stop falls back to
        // identities` instead: in the timeout control the fake's runtime is reaped
        // before the identity loop can matter, so that control cannot tell whether
        // the loop ran. A socket path that is gone (#876) and one that is something
        // else are graded by the two controls named for those states.
        Row {
            name: "cleanup-no-kill",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"                for identity in live {"#,
            new: r#"                for identity in Vec::<Value>::new() {"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a failed force stop falls back to identities",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "cleanup-no-remove",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"                ("remove", vec!["remove", name.as_str()], 10.0),"#,
            new: r#"                ("list", vec!["list"], 10.0),"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a timeout separates the launch from its cleanup",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "cleanup-no-unlink",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"                    if path.exists() {"#,
            new: r#"                    if false && path.exists() {"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a timeout separates the launch from its cleanup",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // #876: a socket path the runtime already removed is *gone*, not a
        // hijack. The absent-path arm is the whole of that reading, so mutating it
        // back to the strict resolve must kill the control for a removed run
        // directory.
        Row {
            name: "cleanup-absent-is-redirect",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"            return match inside(path, work) {
                Ok(resolved) if resolved == path => Ok(()),
                _ => Err(redirected()),
            };"#,
            new: r#"            return Err(redirected());"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a cleanup after the runtime removed its run directory succeeds",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // The third fail-closed rule, and the one with no control before it: a file
        // that is not a socket is reported. The oracle here is that message, since
        // the fault it names is "no report"; the row below it grades the other half,
        // that the file the report is about is still there afterwards.
        Row {
            name: "cleanup-file-not-socket-kept",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"                        if !is_socket {"#,
            new: r#"                        if false && !is_socket {"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a leftover that is not a socket is refused and kept",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "cleanup-not-socket-deleted",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"                        if !is_socket {
                            failures
                                .push(format!("owned socket is not a socket: {}", path.display()));
                            continue;
                        }"#,
            new: r#"                        if !is_socket {
                            failures
                                .push(format!("owned socket is not a socket: {}", path.display()));
                        }"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a leftover that is not a socket is refused and kept",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "cleanup-suppress",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"        if let Err(error) = self.record("cleanup") {
            failures.push(error);
        }
        failures"#,
            new: r#"        if let Err(error) = self.record("cleanup") {
            failures.push(error);
        }
        Vec::new()"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a timeout separates the launch from its cleanup",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // An ignored deadline cannot be graded by the *unbounded* cleanup row: the
        // fake candidate finishes either way. What notices is the wedged-admin
        // control, which passes a 3 s deadline and requires the cleanup to be back
        // inside 4 s. The mutant honours a fixed 10 s instead, so the row costs one
        // wedged call rather than the 120 s cleanup bound.
        Row {
            name: "cleanup-unbounded",
            path: "crates/harness/src/egress_launch.rs",
            old: r#"        let listed = match list_catalog(&self.work, &binary, Some(limit)) {"#,
            new: r#"        let listed = match list_catalog(&self.work, &binary, Some(Instant::now() + Duration::from_secs(10))) {"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "a wedged admin call cannot outlive the cleanup deadline",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        // #449's two catalog states: an absent table is "not yet initialized" and
        // keeps polling, a table with the wrong columns is a hard error. Both are
        // graded by `an unmigrated catalog is not yet initialized`, which builds the
        // database itself with `rusqlite` rather than through the code it grades.
        Row {
            name: "catalog-unmigrated-mismatch",
            path: "crates/harness/src/msb_catalog.rs",
            old: r#"            Ok(observed) if observed.is_empty() => return Attempt::NotYetInitialized,"#,
            new: r#"            Ok(observed) if observed.is_empty() && false => return Attempt::NotYetInitialized,"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "an unmigrated catalog is not yet initialized",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: "catalog-mismatch-silenced",
            path: "crates/harness/src/msb_catalog.rs",
            old: r#"                    if !observed.iter().any(|name| name == column) {"#,
            new: r#"                    if false && !observed.iter().any(|name| name == column) {"#,
            run: Run::Crate(&[
                "egress-supervisor",
                "--self-test",
                "--only",
                "an unmigrated catalog is not yet initialized",
            ]),
            markers: &[r#"panicked at"#, LABELED_FAILURE_MARKER],
            anchors: 1,
        },
        Row {
            name: r#"prospective-bytewise"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"    if !name_is_plain(a) || !name_is_plain(b) { return true; }"#,
            new: r#"    return a == b;"#,
            run: Run::AgentBin(r#"protected_config_dir"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"prospective-bytewise-proof"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"    if !name_is_plain(a) || !name_is_plain(b) { return true; }"#,
            new: r#"    return a == b;"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"wildcard-dropped"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"    if !name_is_plain(a) || !name_is_plain(b) { return true; }"#,
            new: r#"    if !name_is_plain(a) || !name_is_plain(b) { return false; }"#,
            run: Run::AgentBin(r#"protected_config_dir"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"wildcard-dropped-proof"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"    if !name_is_plain(a) || !name_is_plain(b) { return true; }"#,
            new: r#"    if !name_is_plain(a) || !name_is_plain(b) { return false; }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"exposes-no-identity"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"(root_id.is_some() && ids[i] == root_id) || config::byte_path_contains"#,
            new: r#"false || config::byte_path_contains"#,
            run: Run::AgentBin(r#"protected_config_dir"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"exposes-no-identity-proof"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"(root_id.is_some() && ids[i] == root_id) || config::byte_path_contains"#,
            new: r#"false || config::byte_path_contains"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"prospective-path-only"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"src_id == ids[j] || anchor_paths_match"#,
            new: r#"false || anchor_paths_match"#,
            run: Run::AgentBin(r#"protected_config_dir"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"prospective-path-only-proof"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"src_id == ids[j] || anchor_paths_match"#,
            new: r#"false || anchor_paths_match"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"launch-nlink-skip"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    config_dir.check_authority_links()?;"#,
            new: r#"    // mutant: skipped authority link check"#,
            run: Run::AgentBin(r#"mount"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"prospective-skip"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"                let (anchor, suffix) = resolve(&root, Walk::ProvisionedSource)?.end;"#,
            new: r#"                return Ok(());
                let (anchor, suffix) = resolve(&root, Walk::ProvisionedSource)?.end;"#,
            run: Run::AgentBin(r#"protected_config_dir"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"guard-skip-core"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"        config_dir.check_core_bind(source)?;"#,
            new: r#"        let _ = source;"#,
            run: Run::AgentBin(r#"mount"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"relative-unanchored"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"        cwd.join(path)"#,
            new: r#"        path.to_path_buf()"#,
            run: Run::AgentBin(r#"protected_config_dir"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"guard-ro-too"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"!m.is_readonly() && !m.is_fork()"#,
            new: r#"!m.is_fork()"#,
            run: Run::AgentBin(r#"mount"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"authority-home-from-pi"#,
            path: r#"crates/agent-vm/src/launch_mounts.rs"#,
            old: r#"    let authority_home = config::host_home_dir().context("locating the authority home")?;"#,
            new: r#"    let authority_home = host_home.clone();"#,
            run: Run::AgentBin(r#"launch_mounts::tests::raw_authority_home_selected"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"account-home-dropped"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"        .chain(context.account_home.iter())"#,
            new: r#""#,
            run: Run::AgentBin(r#"mount"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"saved-beats-cli"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"    match cli.0 {
        Some(c) => ResolvedGrant { enabled: c, source: GrantSource::Cli },
        None => match saved.0 {
            Some(u) => ResolvedGrant { enabled: u, source: GrantSource::UserConfig },
            None => ResolvedGrant { enabled: false, source: GrantSource::Default },
        },
    }"#,
            new: r#"    match saved.0 {
        Some(u) => ResolvedGrant { enabled: u, source: GrantSource::UserConfig },
        None => match cli.0 {
            Some(c) => ResolvedGrant { enabled: c, source: GrantSource::Cli },
            None => ResolvedGrant { enabled: false, source: GrantSource::Default },
        },
    }"#,
            run: Run::AgentBin(r#"egress_policy"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"saved-beats-cli-proof"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#"    match cli.0 {
        Some(c) => ResolvedGrant { enabled: c, source: GrantSource::Cli },
        None => match saved.0 {
            Some(u) => ResolvedGrant { enabled: u, source: GrantSource::UserConfig },
            None => ResolvedGrant { enabled: false, source: GrantSource::Default },
        },
    }"#,
            new: r#"    match saved.0 {
        Some(u) => ResolvedGrant { enabled: u, source: GrantSource::UserConfig },
        None => match cli.0 {
            Some(c) => ResolvedGrant { enabled: c, source: GrantSource::Cli },
            None => ResolvedGrant { enabled: false, source: GrantSource::Default },
        },
    }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"directory-owner-ignored"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if dir.uid != euid { return Some(AuthorityRefusal::DirOwner); }"#,
            new: r#"if false { return Some(AuthorityRefusal::DirOwner); }"#,
            run: Run::AgentBin(r#"config_authority::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"directory-owner-ignored-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if dir.uid != euid { return Some(AuthorityRefusal::DirOwner); }"#,
            new: r#"if false { return Some(AuthorityRefusal::DirOwner); }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"directory-writable-ignored"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if dir.mode & 0o022 != 0 { return Some(AuthorityRefusal::DirWritable); }"#,
            new: r#"if false { return Some(AuthorityRefusal::DirWritable); }"#,
            run: Run::AgentBin(r#"config_authority::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"directory-writable-ignored-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if dir.mode & 0o022 != 0 { return Some(AuthorityRefusal::DirWritable); }"#,
            new: r#"if false { return Some(AuthorityRefusal::DirWritable); }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"file-owner-ignored"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if f.uid != euid { Some(AuthorityRefusal::FileOwner) }"#,
            new: r#"if false { Some(AuthorityRefusal::FileOwner) }"#,
            run: Run::AgentBin(r#"config_authority::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"file-owner-ignored-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if f.uid != euid { Some(AuthorityRefusal::FileOwner) }"#,
            new: r#"if false { Some(AuthorityRefusal::FileOwner) }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"symlink-trusted"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"Reached::ThroughSymlink => Some(AuthorityRefusal::ThroughSymlink)"#,
            new: r#"Reached::ThroughSymlink => None"#,
            run: Run::AgentBin(r#"config_authority::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"symlink-trusted-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"Reached::ThroughSymlink => Some(AuthorityRefusal::ThroughSymlink)"#,
            new: r#"Reached::ThroughSymlink => None"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"links-ignored"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"else if !authority_file_singly_linked(f.nlink) { Some(AuthorityRefusal::FileLinks(f.nlink)) }"#,
            new: r#"else if false { Some(AuthorityRefusal::FileLinks(f.nlink)) }"#,
            run: Run::AgentBin(r#"config_authority::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"links-ignored-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"else if !authority_file_singly_linked(f.nlink) { Some(AuthorityRefusal::FileLinks(f.nlink)) }"#,
            new: r#"else if false { Some(AuthorityRefusal::FileLinks(f.nlink)) }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"mask-other-only"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"else if f.mode & 0o022 != 0"#,
            new: r#"else if f.mode & 0o002 != 0"#,
            run: Run::AgentBin(r#"config_authority::tests"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mask-other-only-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"else if f.mode & 0o022 != 0"#,
            new: r#"else if f.mode & 0o002 != 0"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // Presence, not contents, is what makes a user file authority-bearing
        // (ADR-0040/0046). The anchor is the kernel body, never its `ensures`
        // clause, so replacing it cannot weaken the contract it is checked against.
        // #397 widened the disjunction from two fields to three, #511 to four and
        // #735 to five, so the anchor and its test both moved again: the body now
        // names `default_tools`, and the oracle is the thirty-two-row table.
        Row {
            name: r#"config-mounts-authority-or"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if t.network { true } else { t.mounts || t.mount_sets || t.egress_sets || t.default_tools }"#,
            new: r#"if t.network { t.mounts || t.mount_sets || t.egress_sets || t.default_tools } else { false }"#,
            run: Run::AgentBin(r#"authority_required_matches_the_thirty_two_rows"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-authority-or-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if t.network { true } else { t.mounts || t.mount_sets || t.egress_sets || t.default_tools }"#,
            new: r#"if t.network { t.mounts || t.mount_sets || t.egress_sets || t.default_tools } else { false }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The merge/refuse rule decides whether a declaration is silently dropped
        // (a last-wins override) or refused, now that config and argv claims meet.
        // Both anchors are kernel *bodies*; their `ensures` clauses spell the same
        // rules in a shape the bodies never use, so the `-proof` twins still catch a
        // mutated implementation rather than a weakened contract.
        Row {
            name: r#"config-mounts-claim-conflict-merged"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"else { ClaimDecision::Conflict }"#,
            new: r#"else { ClaimDecision::Merge }"#,
            run: Run::AgentBin(r#"claim_decision_matches_the_oracle_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-claim-conflict-merged-proof"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"else { ClaimDecision::Conflict }"#,
            new: r#"else { ClaimDecision::Merge }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // `declarations_equivalent` is the merge half of the same rule, and every one
        // of its six facts is load-bearing. `exclusions` is the fact a reader is
        // least likely to notice: dropping it merges two fork declarations that
        // differ only in what they leave out of the copy, so one declaration
        // disappears and its exclusions silently stop applying. The anchor is the
        // kernel *body*; its `ensures` spells the same conjunction in a shape the
        // body never uses, so the `-proof` twin catches the mutated body rather than
        // a weakened contract.
        Row {
            name: r#"config-mounts-equivalent-exclusions-dropped"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    if !f.fork { return false; }
    f.exclusions"#,
            new: r#"    if !f.fork { return false; }
    true"#,
            run: Run::AgentBin(r#"declarations_equivalent_matches_the_oracle_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-equivalent-exclusions-dropped-proof"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    if !f.fork { return false; }
    f.exclusions"#,
            new: r#"    if !f.fork { return false; }
    true"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The launch half of the same rule: a config/argv pair that disagrees must
        // refuse, so the mutant's silent merge is observable as a launch that
        // reaches builder wiring instead of naming both origins.
        Row {
            name: r#"config-mounts-claim-conflict-merged-launch"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"else { ClaimDecision::Conflict }"#,
            new: r#"else { ClaimDecision::Merge }"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"config_and_cli_conflicts_are_refused_naming_both"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // `~` may expand for config path fields and never for `--mount`: the shell
        // already expanded argv, so a quoted `~/x` must stay "must be absolute".
        Row {
            name: r#"config-mounts-home-expanded-on-cli"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"else if e != ConfigExpansion::Disabled && bytes.len() >= 2"#,
            new: r#"else if bytes.len() >= 2"#,
            run: Run::AgentBin(r#"path_spelling_matches_the_oracle_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-home-expanded-on-cli-proof"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"else if e != ConfigExpansion::Disabled && bytes.len() >= 2"#,
            new: r#"else if bytes.len() >= 2"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The guest field may expand `~/` only where the host may (#530): argv keeps
        // reading `/a:~/b` as a mode. Kernel body: killed by the oracle and the proof.
        Row {
            name: r#"config-mounts-guest-home-expanded-on-cli"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"|| guest_spelling(bytes, g) != GuestSpelling::Refused"#,
            new: r#"|| guest_spelling(bytes, GuestExpansion::Home) != GuestSpelling::Refused"#,
            run: Run::AgentBin(r#"segment_is_guest_path_matches_the_oracle_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-guest-home-expanded-on-cli-proof"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"|| guest_spelling(bytes, g) != GuestSpelling::Refused"#,
            new: r#"|| guest_spelling(bytes, GuestExpansion::Home) != GuestSpelling::Refused"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The adapter: `parse_mount_spec` must pass its own grammar's expansion. With
        // `Enabled`, argv `/x:~/y` becomes a `~/y` guest refused as "must be absolute"
        // instead of an unknown mode, which the unit row observes.
        Row {
            name: r#"config-mounts-guest-classified-with-config-grammar"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#".is_some_and(|s| segment_is_guest_path(s.as_bytes(), guest_grammar));"#,
            new: r#".is_some_and(|s| segment_is_guest_path(s.as_bytes(), GuestExpansion::Home));"#,
            run: Run::AgentBin(r#"only_the_config_syntax_may_expand_a_tilde"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A mount that shadows a declared `persist` link is refused inside
        // `mount::prepare`, ahead of `prepare_forks` (ADR-0046 Decision 6). Skipping
        // the check does not merely move a message: the plan publishes a fork copy of
        // the user's directory for a launch that is then refused. Both rows kill on
        // "a fork store exists after a refusal", the unit one through `prepare`'s
        // absent store path and the launch one through the whole-process snapshot.
        Row {
            name: r#"config-mounts-persist-check-skipped"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    context.persisted_home.refuse_conflicts(&destinations)?;"#,
            new: r#"    let _ = &destinations;"#,
            run: Run::AgentBin(r#"persist_collision_refuses_before_any_fork_store"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The direct LaunchMounts control: a config fork shadowing a declared
        // persist path is refused before any fork is published (#869).
        Row {
            name: r#"config-mounts-persist-check-skipped-launch"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    context.persisted_home.refuse_conflicts(&destinations)?;"#,
            new: r#"    let _ = &destinations;"#,
            run: Run::AgentBin(
                r#"launch_mounts::tests::prepare_config_fork_shadowing_persist_refuses_without_git_requests"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // `--no-config-mounts` withholds the user config's declarations and nothing
        // else (ADR-0046 Decision 5). The anchor is the kernel *body*: its `ensures`
        // spells the same rule as `r == (f.declared && !f.suppressed)`, a shape the
        // body never uses, so the `-proof` twin still catches a mutated body.
        Row {
            name: r#"config-mounts-opt-out-ignored"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"if f.suppressed { false } else { f.declared }"#,
            new: r#"if false { false } else { f.declared }"#,
            run: Run::AgentBin(r#"config_mounts_selected_matches_the_four_rows"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-opt-out-ignored-proof"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"if f.suppressed { false } else { f.declared }"#,
            new: r#"if false { false } else { f.declared }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-opt-out-ignored-launch"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"if f.suppressed { false } else { f.declared }"#,
            new: r#"if false { false } else { f.declared }"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"opt_out_keeps_cli_core_and_persisted_paths"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The union now iterates the resolved user tier and the resolved CLI entries;
        // dropping the user side is the mutation (#506 moved it behind `ResolvedAllowances`).
        Row {
            name: r#"user-allowances-dropped"#,
            path: r#"crates/agent-vm/src/egress_policy.rs"#,
            old: r#".flat_map(ResolvedAllowances::allowances)"#,
            new: r#".flat_map(ResolvedAllowances::allowances).take(0)"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::user_network_table_reaches_the_sandbox_policy"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #506's authority path. A reference must expand to real allowances, and a CLI
        // reference must consume the verified read's verdict: dropping either is the
        // kind of regression these two rows exist to kill.
        Row {
            name: r#"reference-expansion-dropped"#,
            path: r#"crates/agent-vm/src/egress_reference.rs"#,
            old: r#"    requests
        .iter()
        .map(|request| {"#,
            new: r#"    requests
        .iter()
        .take(0)
        .map(|request| {"#,
            run: Run::AgentBin(r#"expansion_is_port_pinned"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"reference-trust-unchecked"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            // The whole body, so the mutant still compiles: replacing only the head
            // leaves `map_err`'s closure parameter untyped (E0282), which is a
            // compile failure rather than the surviving-verdict behaviour this row
            // names.
            old: r#"    pub(crate) fn require(&self) -> Result<(), UntrustedConfig> {
        self.measurement
            .map_err(|measurement| measurement.into_untrusted(AuthoritySubject::EgressReference))
    }"#,
            new: r#"    pub(crate) fn require(&self) -> Result<(), UntrustedConfig> {
        Ok(())
    }"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::cli_set_reference_requires_a_verified_user_file"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The user arm now destructures `Verification` instead of yielding the token
        // directly, so the anchor is the assignment of the verified token. Discarding
        // it is the mutation: a present `[network]` then finds no token and load fails
        // with the "authority was not measured" invariant, which is a behaviour change
        // rather than a syntax error.
        Row {
            name: r#"verify-always-skipped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            authorized: verification.authorized,"#,
            new: r#"            authorized: None,"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::unsafe_user_network_is_refused_before_launch_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A present `mounts` key makes a user file authority-bearing, empty list
        // included: the trigger reads the *presence* of the field, so both mutants
        // below keep the field but drop its effect, and a symlinked `mounts = []`
        // file then loads through the compatibility path meant for tools-only files.
        // The mount trigger is one aggregate over both sites (#396), so the shared
        // anchor is that expression. Every replacement below keeps the struct shape, so
        // a control cannot pass (or fail) on a missing-field compile error.
        // #511 added the fourth trigger, so the shared anchor grew one line: every
        // derived mutant keeps it, and no row can pass or fail on a missing-field
        // compile error instead of on the behaviour it names.
        Row {
            name: r#"config-mounts-presence-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            top_level: allowed && document.contains_key("mounts"),"#,
            new: r#"            top_level: false,"#,
            run: Run::AgentBin(r#"present_empty_mounts_through_a_symlink_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-presence-ignored-launch"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            top_level: allowed && document.contains_key("mounts"),"#,
            new: r#"            top_level: false,"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"unsafe_user_mounts_are_refused_before_launch_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-empty-unverified"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            top_level: allowed && document.contains_key("mounts"),"#,
            new: r#"            top_level: document.get("mounts").and_then(toml::Value::as_array).is_some_and(|a| !a.is_empty()),"#,
            run: Run::AgentBin(r#"present_empty_mounts_through_a_symlink_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-empty-unverified-launch"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            top_level: allowed && document.contains_key("mounts"),"#,
            new: r#"            top_level: document.get("mounts").and_then(toml::Value::as_array).is_some_and(|a| !a.is_empty()),"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"empty_mounts_still_requires_a_verified_file"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"config-mounts-verify-skipped-launch"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            authorized: verification.authorized,"#,
            // #695: this replacement used to be `FileTierKind::User => None,`,
            // which was a compiling arm value when the tier decision was one
            // `match` expression. #506 split the arm into a block so a second
            // verdict could be carried out of the same read, and from then on the
            // replacement was a syntax error: the row reported "the mutant was
            // never compiled" on every run while `--check-anchors` kept passing it,
            // because that check never parses a replacement (#581). Discarding the
            // verdict is the same mutation as `verify-always-skipped`, which is the
            // point: the two rows own two different refusals.
            new: r#"            authorized: None,"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"unsafe_user_mounts_are_refused_before_launch_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The project tier may not declare mounts at all (ADR-0046 is user-scope), so
        // the refusal is a boundary in its own right: without it a project checkout
        // would hand every launch of it a host bind.
        Row {
            name: r#"config-mounts-builtin-mounts-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if raw.mounts.is_some() {
        return Err(mounts_refusal(path, RefusingTier::BuiltIn));
    }"#,
            new: r#"    if false {
        return Err(mounts_refusal(path, RefusingTier::BuiltIn));
    }"#,
            run: Run::AgentBin(r#"builtin_mounts_are_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // -- Named mount sets (#397) -------------------------------------------------
        // Every replacement below keeps all three `AuthorityTriggers` fields, so a
        // control can never pass (or fail) on a missing-struct-field compile error
        // instead of on the behaviour it names.
        Row {
            name: r#"mount-sets-presence-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        mount_sets: document.contains_key("mount_sets"),"#,
            new: r#"        mount_sets: false,"#,
            run: Run::AgentBin(r#"mount_sets_presence_requires_a_verified_file"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mount-sets-presence-ignored-launch"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        mount_sets: document.contains_key("mount_sets"),"#,
            new: r#"        mount_sets: false,"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"named_mount_sets_unsafe_file_is_refused_before_launch_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Every declared closure is validated, unused sets included (decision A2). A
        // cycle edge treated as "already seen" is the smallest way to skip that: the
        // walk completes and nothing is refused. #738 P3 added the project's own
        // walk with the same arm, so one mutation reaches both (anchors = 2).
        Row {
            name: r#"mount-sets-cycle-skipped"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"                VisitDecision::Cycle => {
                    return Err(Site {
                        definition: set.0,
                        index,
                    });
                }"#,
            new: r#"                VisitDecision::Cycle => {}"#,
            run: Run::AgentBin(r#"reference_errors_are_named_by_site"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mount-sets-cycle-skipped-launch"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"                VisitDecision::Cycle => {
                    return Err(Site {
                        definition: set.0,
                        index,
                    });
                }"#,
            new: r#"                VisitDecision::Cycle => {}"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"named_mount_sets_reference_errors_refuse_load_under_every_option"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // An unknown reference must be refused at load, in an unused set too.
        Row {
            name: r#"mount-sets-unknown-set-skipped"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"ReferenceFailure::UnknownLocal"#,
            new: r#"ReferenceFailure::MalformedName"#,
            run: Run::AgentBin(r#"reference_errors_are_named_by_site"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // `explicit_set` now hands back a shared resolved list (#396), so the mutant
        // returns that type's empty value rather than a `Vec`.
        Row {
            name: r#"mount-sets-opt-out-drops-explicit-names"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"                let selected = explicit_set(sets, &reference)?;"#,
            new: r#"                let selected = if policy.suppressed() { SelectedSet { file: std::path::PathBuf::new(), closure: ResolvedMountList::empty() } } else { explicit_set(sets, &reference)? };"#,
            run: Run::AgentBin(r#"explicit_set_names_survive_the_opt_out"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mount-sets-opt-out-drops-explicit-names-launch"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"                let selected = explicit_set(sets, &reference)?;"#,
            new: r#"                let selected = if policy.suppressed() { SelectedSet { file: std::path::PathBuf::new(), closure: ResolvedMountList::empty() } } else { explicit_set(sets, &reference)? };"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"named_mount_sets_opt_out_keeps_an_explicit_selection"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Each direct leaf's origin holds one *reference* to its set's name: copying
        // the key per leaf multiplies retained provenance by the leaf count, below both
        // the file-size and leaf-visit bounds. The regression observes the allocation
        // itself (`Arc::ptr_eq` across leaves and across a model clone).
        Row {
            name: r#"mount-sets-name-copied-per-leaf"#,
            path: r#"crates/agent-vm/src/config_mounts/sets.rs"#,
            old: r#"set: Arc::clone(input.name),"#,
            new: r#"set: Arc::from(input.name.as_ref()),"#,
            run: Run::AgentBin(r#"mount_set_key_is_stored_once_across_leaves_and_clones"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The differential's left-hand side is the real `mount::claim`, so a fact its
        // fixtures never isolate is a fact the indexed adapter can ignore without
        // disagreeing. Each equivalence fact needs one row where that fact alone
        // differs: with only the fork-vs-read-only pair, an adapter that drops `fork`
        // still agrees on every fixture (read-only differs in that pair as well). The
        // anchor is the adapter's call to the shared kernel, replaced by a hand-rolled
        // conjunction that leaves fork out.
        Row {
            name: r#"mount-sets-claim-ignores-fork"#,
            path: r#"crates/agent-vm/src/config_mounts/sets.rs"#,
            old: r#"equivalent: same_declaration(&first.request.mount, &candidate.request.mount),"#,
            new: r#"equivalent: { let a = &first.request.mount; let b = &candidate.request.mount; a.source_spelling == b.source_spelling && a.host == b.host && matches!(a.policy, crate::mount::MountPolicy::BindReadOnly { .. }) == matches!(b.policy, crate::mount::MountPolicy::BindReadOnly { .. }) && matches!(a.policy, crate::mount::MountPolicy::BindReadOnly { follow_links: true } | crate::mount::MountPolicy::Fork { follow_links: true }) == matches!(b.policy, crate::mount::MountPolicy::BindReadOnly { follow_links: true } | crate::mount::MountPolicy::Fork { follow_links: true }) && a.exclusions == b.exclusions },"#,
            run: Run::AgentBin(r#"mount_set_indexed_claim_matches_claim"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The selector precedence is what keeps the two grammars apart. The literal
        // "absolute path classified as a name" mutation cannot exist — decision A1
        // excludes `/` and `~`, so no path spelling can parse as a name — so the
        // load-bearing direction is the reverse: a valid name classified as a path.
        Row {
            name: r#"mount-sets-name-classified-as-path"#,
            path: r#"crates/agent-vm/src/config_mounts.rs"#,
            old: r#"    if f.absolute_or_home {
        SelectorKind::Path"#,
            new: r#"    if f.name_spelling {
        SelectorKind::Path"#,
            run: Run::AgentBin(r#"selector_classification_matches_the_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mount-sets-name-classified-as-path-proof"#,
            path: r#"crates/agent-vm/src/config_mounts.rs"#,
            old: r#"    if f.absolute_or_home {
        SelectorKind::Path"#,
            new: r#"    if f.name_spelling {
        SelectorKind::Path"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The expansion budget's polarity: one more leaf admitted past the limit turns
        // a refused file into a hang. The anchor is the kernel *body*; its `ensures`
        // spells `<` in a shape the body never uses, so the `-proof` twin still bites.
        Row {
            name: r#"mount-sets-budget-off-by-one"#,
            path: r#"crates/agent-vm/src/config_sets.rs"#,
            old: r#"{
    used < MAX_MOUNT_SET_EXPANSION_WORK
}"#,
            new: r#"{
    used <= MAX_MOUNT_SET_EXPANSION_WORK
}"#,
            run: Run::AgentBin(r#"mount_set_expansion_work_boundary"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mount-sets-budget-off-by-one-proof"#,
            path: r#"crates/agent-vm/src/config_sets.rs"#,
            old: r#"{
    used < MAX_MOUNT_SET_EXPANSION_WORK
}"#,
            new: r#"{
    used <= MAX_MOUNT_SET_EXPANSION_WORK
}"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The anchor names the *noting-symlink* reader's checkpoint plus the line it
        // exists for: #557 added a second checkpointed reader, so a bare
        // `after_open();` is no longer one statement.
        Row {
            name: r#"descriptor-reopen"#,
            path: r#"crates/agent-vm/src/host_paths.rs"#,
            old: r#"            after_open();
            read_regular_no_follow_fd(fd, path, max).map(|(bytes, facts)| VerifiedRead {"#,
            new: r#"            after_open(); drop(fd); let fd = rfs::open(path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())?;
            read_regular_no_follow_fd(fd, path, max).map(|(bytes, facts)| VerifiedRead {"#,
            run: Run::AgentBin(
                r#"noting_symlink_takes_bytes_and_facts_from_the_opened_descriptor"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The built-in tier's refusals moved into the one routine both non-user tiers
        // share (#396), so the anchor is that routine's network arm — still the exact
        // statement that refuses a built-in `[network]` table.
        Row {
            name: r#"builtin-network-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        return Err(network_refusal(value, path, RefusingTier::BuiltIn));"#,
            new: r#"        let _ = value;"#,
            run: Run::AgentBin(r#"builtin_network_table_is_refused_naming_setting_and_tier"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // -- Tool-specific config mounts (#396) --------------------------------------
        // A tool's `mounts` field makes the file authority-bearing even when empty and
        // even on a definition no launch verb reaches: ignoring that half of the
        // aggregate lets a symlinked `mounts = []` tool field load unverified.
        Row {
            name: r#"tool-mounts-presence-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            tool_field: tool_mounts,"#,
            new: r#"            tool_field: false,"#,
            run: Run::AgentBin(r#"tool_mounts_presence_requires_verified_read_even_empty"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"tool-mounts-presence-ignored-launch"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            tool_field: tool_mounts,"#,
            new: r#"            tool_field: false,"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"empty_present_tool_mounts_require_authority_before_any_launch"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"tool-mounts-empty-unverified"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            tool_field: tool_mounts,"#,
            new: r#"            tool_field: document.get("tools").and_then(toml::Value::as_array).is_some_and(|tools| tools.iter().any(|tool| tool.as_table().and_then(|t| t.get("mounts")).and_then(toml::Value::as_array).is_some_and(|a| !a.is_empty()))),"#,
            run: Run::AgentBin(r#"tool_mounts_presence_requires_verified_read_even_empty"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Mount authority is no longer project-refused (#735 made a project or
        // sourced tool's `mounts` an inert declaration): the compiled-in defaults
        // are the one tier that may not carry one, because a shipped definition is
        // not something a launch can authorize. Accepting it there is the mutation.
        Row {
            name: r#"tool-mounts-builtin-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if let Some(declaration) = raw.tools.iter().position(|tool| tool.mounts.is_some()) {
        return Err(tool_mounts_refusal(
            path,
            RefusingTier::BuiltIn,
            declaration,
        ));
    }"#,
            new: r#"    if let Some(declaration) = raw.tools.iter().position(|tool| tool.mounts.is_some()) {
        let _ = declaration;
    }"#,
            run: Run::AgentBin(
                r#"project_tool_mounts_are_inert_until_authorized_and_builtin_ones_are_refused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The fold must cover the whole visited closure, not just the launched tool's
        // own list: an inherited declaration silently dropped is exactly the bug the
        // closure exists to prevent.
        Row {
            name: r#"tool-mounts-facet-dropped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        if !tool.mounts().is_empty() {
            lists.push(tool.mounts());
        }"#,
            new: r#"        if roots
            .first()
            .is_some_and(|root| {
                tool.declaration_index == definitions[root.0].declaration_index
                    && tool.origin() == definitions[root.0].origin()
            })
            && !tool.mounts().is_empty()
        {
            lists.push(tool.mounts());
        }"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"tool_mount_chain_cycle_and_diamond_bind_each_declaration_once"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The opt-out gates both automatic inputs at one site; appending the entry
        // facet outside that gate leaves a tool's host paths mounted under
        // `--no-config-mounts`.
        Row {
            name: r#"tool-mounts-suppression-ignored"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"    let selected = config_mounts_selected(ConfigSelectionFacts {
        declared,
        suppressed: policy.suppressed(),
    });"#,
            new: r#"    let selected = config_mounts_selected(ConfigSelectionFacts {
        declared,
        suppressed: false,
    });"#,
            run: Run::AgentBin(r#"suppression_drops_both_automatic_inputs_but_not_cli_sets"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"tool-mounts-suppression-ignored-launch"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"    let selected = config_mounts_selected(ConfigSelectionFacts {
        declared,
        suppressed: policy.suppressed(),
    });"#,
            new: r#"    let selected = config_mounts_selected(ConfigSelectionFacts {
        declared,
        suppressed: false,
    });"#,
            run: Run::AgentTest(
                r#"config_mounts"#,
                r#"opt_out_removes_defaults_own_and_inherited_mounts_but_keeps_cli"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // One budget for the whole file, continued into catalog construction: a fresh
        // counter per tool or per launch makes the same leaves free to repeat.
        // One budget for the whole load, carried across tiers and into the catalog
        // build (#735 V23): a fresh counter per tier, per declared tool list or at
        // the hand-off makes the same leaves free to repeat.
        Row {
            name: r#"mount-budget-tier-reset"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"                ReferencePolicy::SameFile,
                work,
            )"#,
            new: r#"                ReferencePolicy::SameFile,
                &mut ExpansionWork::<MountPolicy>::fresh(),
            )"#,
            run: Run::AgentBin(r#"mount_budget_spans_project_source_and_user_tiers"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"mount-budget-declared-reset"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"                    config_mounts::host_syntax(home, project_root),
                    work,
                )"#,
            new: r#"                    config_mounts::host_syntax(home, project_root),
                    &mut ExpansionWork::<MountPolicy>::fresh(),
                )"#,
            run: Run::AgentBin(r#"mount_budget_spans_project_source_and_user_tiers"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"tool-mounts-budget-reset-handoff"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"let catalog = catalog_from_tools(resolved, &mut work);"#,
            new: r#"let mut fresh_work = ExpansionWork::<MountPolicy>::fresh();
    let catalog = catalog_from_tools(resolved, &mut fresh_work);"#,
            run: Run::AgentBin(r#"mount_budget_continues_from_combined_tiers_into_the_catalog"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Retained lists share leaf handles; allocating a fresh `Arc` from a cloned
        // payload per occurrence multiplies retained memory by the entry count.
        Row {
            name: r#"tool-mounts-payload-deep-copied"#,
            path: r#"crates/agent-vm/src/config_mounts/sets.rs"#,
            old: r#"ResolvedMountList::from_leaves(unique.iter().map(Arc::clone).collect())"#,
            new: r#"ResolvedMountList::from_leaves(unique.iter().map(|leaf| Arc::new(ConfigMountLeaf { request: leaf.request.clone(), site: leaf.site.clone() })).collect())"#,
            run: Run::AgentBin(r#"tool_closures_share_leaf_payloads_across_catalog_entries"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // -- Named egress sets (#511) ------------------------------------------------
        // Presence, not contents, is again the rule: `[egress_sets]` makes the file
        // authority-bearing even empty, so dropping its effect lets a symlinked
        // sets-only file load through the tools-only compatibility path.
        Row {
            name: r#"egress-sets-presence-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        egress_sets: document.contains_key("egress_sets"),"#,
            new: r#"        egress_sets: false,"#,
            run: Run::AgentBin(r#"egress_sets_presence_requires_a_verified_file"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A cycle edge treated as "already seen" is the smallest way to skip the
        // refusal: the walk completes and the load succeeds.
        Row {
            name: r#"egress-sets-cycle-skipped"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"                VisitDecision::Cycle => {
                    return Err(Site {
                        definition: set.0,
                        index,
                    });
                }"#,
            new: r#"                VisitDecision::Cycle => {}"#,
            run: Run::AgentBin(r#"cycles_are_refused_by_site"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Every definition is a root: walking only the first leaves an unused set
        // unvalidated, and compile then finds an order that omits it.
        Row {
            name: r#"egress-sets-unused-unvalidated"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"for root in 0..definitions.len() {"#,
            new: r#"for root in 0..definitions.len().min(1) {"#,
            run: Run::AgentBin(r#"unused_sets_are_compiled"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A child's closure is the whole reason a set may nest.
        Row {
            name: r#"egress-sets-nested-closure-dropped"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"for leaf in P::leaves(closure) {"#,
            new: r#"for leaf in P::leaves(closure).iter().take(0) {"#,
            run: Run::AgentBin(r#"issue_example_closures"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The budget's enforcement, as distinct from its kernel: a `false` here admits
        // every visit a crafted table can produce.
        Row {
            name: r#"egress-sets-budget-unchecked"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"work.admit()?;"#,
            new: r#"if false {
        work.admit()?;
    }"#,
            run: Run::AgentBin(r#"egress_set_expansion_work_boundary"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The kernel's polarity: one more visit admitted past the limit is the
        // difference between a refused file and an unbounded expansion. The anchor is
        // the body, so the `-proof` twin still bites on the contract.
        Row {
            name: r#"egress-sets-budget-off-by-one-proof"#,
            path: r#"crates/agent-vm/src/config_sets.rs"#,
            old: r#"{
    used < MAX_EGRESS_SET_EXPANSION_WORK
}"#,
            new: r#"{
    used <= MAX_EGRESS_SET_EXPANSION_WORK
}"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // A repeated reference re-applies the cached expansion instead of skipping:
        // the grants are identical, so only the insertion counter can see it.
        Row {
            name: r#"egress-sets-repeat-reapplied"#,
            path: r#"crates/agent-vm/src/egress_reference.rs"#,
            old: r#"if let Some(slot) = resolved.reference_index(&named.identity) {
                    resolved.record_author(slot, scope.author(), reference);
                    continue;
                }"#,
            new: r#"if let Some(slot) = resolved.reference_index(&named.identity) {
                    let expansion = std::sync::Arc::clone(&resolved.references[slot].expansion);
                    for allowance in expansion.iter().cloned() {
                        resolved.insert(allowance, false, Some(slot));
                    }
                    continue;
                }"#,
            run: Run::AgentBin(r#"repeated_references_apply_once"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Case folding is the whole compatibility claim of R5: without it `SET:8443`
        // silently keeps its old meaning while `set:8443` becomes a reference.
        Row {
            name: r#"set-claim-case-sensitive"#,
            path: r#"crates/agent-vm/src/config_sets/reference.rs"#,
            old: r#"    let prefix = (s[0] == 0x73 || s[0] == 0x53)"#,
            new: r#"    let prefix = (s[0] == 0x73)"#,
            run: Run::AgentBin(r#"set_claim_matches_byte_oracle"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"set-claim-case-sensitive-proof"#,
            path: r#"crates/agent-vm/src/config_sets/reference.rs"#,
            old: r#"    let prefix = (s[0] == 0x73 || s[0] == 0x53)"#,
            new: r#"    let prefix = (s[0] == 0x73)"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // -- Image-declared network requests (#505, ADR-0060) -----------------------
        // Every anchor below is executable-body text that occurs exactly once: the
        // kernel anchors include the `ensures` line plus the whole body (the
        // `limit_body` precedent), so the spec text can never be what is mutated.
        Row {
            name: r#"image-label-limit"#,
            path: r#"crates/agent-vm/src/image_requests.rs"#,
            old: r#"    ensures ok == request_label_count_within_limit_spec(count),
{
    count <= MAX_REQUEST_LABELS
}"#,
            new: r#"    ensures ok == request_label_count_within_limit_spec(count),
{
    count <= MAX_REQUEST_LABELS + 1
}"#,
            run: Run::AgentBin(r#"image_requests::tests::label_budget_"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"image-label-limit-proof"#,
            path: r#"crates/agent-vm/src/image_requests.rs"#,
            old: r#"    ensures ok == request_label_count_within_limit_spec(count),
{
    count <= MAX_REQUEST_LABELS
}"#,
            new: r#"    ensures ok == request_label_count_within_limit_spec(count),
{
    count <= MAX_REQUEST_LABELS + 1
}"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The kind precedence: the Agent arm answering Image is one word, and the
        // table notices. `requires !(image_word && agent_word)` keeps the two arms
        // mutually exclusive, so this is the only way to invert the decision.
        Row {
            name: r#"image-label-kind"#,
            path: r#"crates/agent-vm/src/image_requests.rs"#,
            old: r#"    ensures k == request_label_kind_spec(f),
{
    if !f.under_prefix {
        RequestLabelKind::NotRequest
    } else if f.image_word && f.name_safe {
        RequestLabelKind::Image
    } else if f.agent_word && f.name_safe {
        RequestLabelKind::Agent
    } else {
        RequestLabelKind::Unrecognized
    }
}"#,
            new: r#"    ensures k == request_label_kind_spec(f),
{
    if !f.under_prefix {
        RequestLabelKind::NotRequest
    } else if f.image_word && f.name_safe {
        RequestLabelKind::Image
    } else if f.agent_word && f.name_safe {
        RequestLabelKind::Image
    } else {
        RequestLabelKind::Unrecognized
    }
}"#,
            run: Run::AgentBin(r#"image_requests::tests::key_kind_"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"image-label-kind-proof"#,
            path: r#"crates/agent-vm/src/image_requests.rs"#,
            old: r#"    ensures k == request_label_kind_spec(f),
{
    if !f.under_prefix {
        RequestLabelKind::NotRequest
    } else if f.image_word && f.name_safe {
        RequestLabelKind::Image
    } else if f.agent_word && f.name_safe {
        RequestLabelKind::Agent
    } else {
        RequestLabelKind::Unrecognized
    }
}"#,
            new: r#"    ensures k == request_label_kind_spec(f),
{
    if !f.under_prefix {
        RequestLabelKind::NotRequest
    } else if f.image_word && f.name_safe {
        RequestLabelKind::Image
    } else if f.agent_word && f.name_safe {
        RequestLabelKind::Image
    } else {
        RequestLabelKind::Unrecognized
    }
}"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The one place coverage touches the report. Admitting every addition is the
        // mutant that makes a fully covered group print.
        Row {
            name: r#"image-coverage-ignored"#,
            path: r#"crates/agent-vm/src/image_requests.rs"#,
            old: r#"    added.filter(|request| !covered(request)).collect()"#,
            new: r#"    added.filter(|_| true).collect()"#,
            run: Run::AgentBin(r#"image_requests::tests::compose_covered_"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The store's count bound. There is no pre-truncation to 256 on the write
        // path, so the encode row reaches the predicate at 257 and the decode row
        // hands it a hand-written 257.
        Row {
            name: r#"image-baseline-limit"#,
            path: r#"crates/agent-vm/src/image_requests/baseline.rs"#,
            old: r#"    ensures ok == baseline_store_admits_spec(count, bytes),
{
    count <= MAX_BASELINE_REFERENCES && bytes <= MAX_BASELINE_BYTES
}"#,
            new: r#"    ensures ok == baseline_store_admits_spec(count, bytes),
{
    count <= MAX_BASELINE_REFERENCES + 1 && bytes <= MAX_BASELINE_BYTES
}"#,
            run: Run::AgentBin(r#"image_requests::baseline::tests::admission_"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"image-baseline-limit-proof"#,
            path: r#"crates/agent-vm/src/image_requests/baseline.rs"#,
            old: r#"    ensures ok == baseline_store_admits_spec(count, bytes),
{
    count <= MAX_BASELINE_REFERENCES && bytes <= MAX_BASELINE_BYTES
}"#,
            new: r#"    ensures ok == baseline_store_admits_spec(count, bytes),
{
    count <= MAX_BASELINE_REFERENCES + 1 && bytes <= MAX_BASELINE_BYTES
}"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // --- Automatic Git metadata mounts (#535, ADR-0062) -------------------
        // Every anchor is a kernel *body*; its `ensures` states the same decision in
        // a shape the body never uses, so the `-proof` twins catch a mutated
        // implementation rather than a weakened contract. The launch rows are the
        // only ones that can see the discovery adapter at all.
        Row {
            name: r#"git-mount-off-ignored"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if mode.off {
        MountAccessDecision::Skip"#,
            new: r#"    if mode.off {
        MountAccessDecision::ReadOnly"#,
            run: Run::AgentBin(r#"git_mount_access_matches_the_three_rows"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-mount-off-ignored-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if mode.off {
        MountAccessDecision::Skip"#,
            new: r#"    if mode.off {
        MountAccessDecision::ReadOnly"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"git-mount-off-ignored-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if mode.off {
        MountAccessDecision::Skip"#,
            new: r#"    if mode.off {
        MountAccessDecision::ReadOnly"#,
            run: Run::AgentTest(r#"git_metadata_mounts"#, r#"off_bypasses_discovery_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A pointer file is untrusted text: dropping the control-byte test admits a
        // newline (which forges a diagnostic line) and a tab (which breaks the
        // boot-params framing).
        Row {
            name: r#"git-pointer-control-byte-accepted"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        if is_control_byte(bytes[j]) {"#,
            new: r#"        if false && is_control_byte(bytes[j]) {"#,
            run: Run::AgentBin(r#"pointer_path_span_matches_the_oracle_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-pointer-control-byte-accepted-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        if is_control_byte(bytes[j]) {"#,
            new: r#"        if false && is_control_byte(bytes[j]) {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The back-pointer is one of the two facts that make the directory *this*
        // worktree's registration rather than any directory Git would open.
        Row {
            name: r#"git-back-pointer-ignored"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.back_pointer_matches {"#,
            new: r#"    if false && !f.back_pointer_matches {"#,
            run: Run::AgentBin(r#"worktree_verdict_matches_the_oracle_on_all_4096_rows"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-back-pointer-ignored-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.back_pointer_matches {"#,
            new: r#"    if false && !f.back_pointer_matches {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"git-back-pointer-ignored-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.back_pointer_matches {"#,
            new: r#"    if false && !f.back_pointer_matches {"#,
            run: Run::AgentTest(
                r#"git_metadata_mounts"#,
                r#"broken_relationships_are_refused_before_launch_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Guest-spelling consistency is what refuses a `..` that crosses a symlink:
        // the guest would resolve a different directory than the host.
        Row {
            name: r#"git-symlink-layout-accepted"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.guest_spelling_consistent {"#,
            new: r#"    if false && !f.guest_spelling_consistent {"#,
            run: Run::AgentBin(r#"worktree_verdict_matches_the_oracle_on_all_4096_rows"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-symlink-layout-accepted-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.guest_spelling_consistent {"#,
            new: r#"    if false && !f.guest_spelling_consistent {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // No launch twin: with the fact forced true, layout D is *still* refused —
        // the coverage rule sees the guest spelling nest while the host path does
        // not — so the two refusals are indistinguishable at the launch boundary and
        // the kernel table plus the proof are what kill this mutation.
        // Binding a metadata directory that is already inside the project would make
        // part of the writable project bind read-only.
        Row {
            name: r#"git-covered-by-project-binds"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if f.inside_project {"#,
            new: r#"    if false && f.inside_project {"#,
            run: Run::AgentBin(r#"metadata_placement_matches_the_exhaustive_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-covered-by-project-binds-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if f.inside_project {"#,
            new: r#"    if false && f.inside_project {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // The direct control: a worktree whose common directory lives inside the
        // project bind, where the mutant binds it read-only inside a writable route.
        Row {
            name: r#"git-covered-by-project-binds-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if f.inside_project {"#,
            new: r#"    if false && f.inside_project {"#,
            run: Run::AgentBin(
                r#"launch_mounts::tests::prepare_skips_in_project_metadata_and_announces_writable_project"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A checkout inside the common directory. A bare repository is all metadata and
        // is bound whole, so the `.git`-entry rule cannot keep a *registered* worktree
        // created inside it out: the bind would carry another worktree's source.
        Row {
            name: r#"git-checkout-in-common-bound"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if f.contains_checkout {"#,
            new: r#"    if false && f.contains_checkout {"#,
            run: Run::AgentBin(r#"metadata_placement_matches_the_exhaustive_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-checkout-in-common-bound-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if f.contains_checkout {"#,
            new: r#"    if false && f.contains_checkout {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"git-checkout-in-common-bound-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if f.contains_checkout {"#,
            new: r#"    if false && f.contains_checkout {"#,
            run: Run::AgentBin(
                r#"launch_mounts::tests::prepare_refuses_common_directory_containing_another_checkout"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // POSIX clamps `/..` to `/`; this kernel refuses it, because clamping lets a
        // pointer walk out of the directory Git resolved and back into another one.
        // The anchor is the resolver's *executable* escape branch. A spec-body
        // anchor would be invisible to `cargo test` (the spec erases), so the two
        // cargo rows below could not kill it and only the proof would. Mutating the
        // exec branch to clamp — the POSIX rule this kernel deliberately rejects —
        // is observable through both the table and a launch.
        Row {
            name: r#"git-parent-clamped-at-root"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        } else {
            escaped = true;
            i += 1;
        }"#,
            new: r#"        } else {
            i += 1;
        }"#,
            run: Run::AgentBin(r#"resolve_components_matches_the_stack_oracle"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-parent-clamped-at-root-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        } else {
            escaped = true;
            i += 1;
        }"#,
            new: r#"        } else {
            i += 1;
        }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"git-parent-clamped-at-root-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        } else {
            escaped = true;
            i += 1;
        }"#,
            new: r#"        } else {
            i += 1;
        }"#,
            run: Run::AgentTest(
                r#"git_metadata_mounts"#,
                r#"broken_relationships_are_refused_before_launch_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A `HEAD`-less directory is not a Git directory, whatever the relationship
        // facts say. The twin sits in the `HEAD` kernel itself.
        Row {
            name: r#"git-head-unchecked"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.worktree_is_git_dir {"#,
            new: r#"    if false && !f.worktree_is_git_dir {"#,
            run: Run::AgentBin(r#"worktree_verdict_matches_the_oracle_on_all_4096_rows"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-head-unchecked-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.worktree_is_git_dir {"#,
            new: r#"    if false && !f.worktree_is_git_dir {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"git-head-unchecked-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    if !f.worktree_is_git_dir {"#,
            new: r#"    if false && !f.worktree_is_git_dir {"#,
            run: Run::AgentTest(
                r#"git_metadata_mounts"#,
                r#"a_fully_cross_linked_forgery_is_refused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-headref-any-ref-prefix"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        bytes.len() - i >= 5
            && bytes[i] == 0x72u8"#,
            new: r#"        true || bytes.len() - i >= 5
            && bytes[i] == 0x72u8"#,
            run: Run::AgentBin(r#"headref_valid_matches_the_git_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-headref-any-ref-prefix-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        bytes.len() - i >= 5
            && bytes[i] == 0x72u8"#,
            new: r#"        true || bytes.len() - i >= 5
            && bytes[i] == 0x72u8"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // A missing `commondir` with linked-layout evidence is a *damaged* worktree,
        // not a submodule: ignoring the evidence silently disables the feature.
        Row {
            name: r#"git-missing-commondir-not-linked"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        return if f.linked_evidence {"#,
            new: r#"        return if false && f.linked_evidence {"#,
            run: Run::AgentBin(r#"worktree_verdict_matches_the_oracle_on_all_4096_rows"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-missing-commondir-not-linked-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        return if f.linked_evidence {"#,
            new: r#"        return if false && f.linked_evidence {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"git-missing-commondir-not-linked-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"        return if f.linked_evidence {"#,
            new: r#"        return if false && f.linked_evidence {"#,
            run: Run::AgentTest(
                r#"git_metadata_mounts"#,
                r#"a_missing_commondir_is_refused_and_other_gitfiles_are_unchanged"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The enclosing-declaration decision (#535 M2). Accepting a declaration that
        // maps the metadata path somewhere else is what makes the automatic child bind
        // outrank the user's route: the kernel, its table and a real refusal all see it.
        Row {
            name: r#"git-enclosing-declaration-shadowed"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    } else {
        Enclosure::Shadowed
    }"#,
            new: r#"    } else {
        Enclosure::Reachable
    }"#,
            run: Run::AgentBin(r#"declaration_enclosure_matches_the_exhaustive_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"git-enclosing-declaration-shadowed-proof"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    } else {
        Enclosure::Shadowed
    }"#,
            new: r#"    } else {
        Enclosure::Reachable
    }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"git-enclosing-declaration-shadowed-launch"#,
            path: r#"crates/agent-vm/src/git_metadata.rs"#,
            old: r#"    } else {
        Enclosure::Shadowed
    }"#,
            new: r#"    } else {
        Enclosure::Reachable
    }"#,
            run: Run::AgentBin(
                r#"launch_mounts::tests::prepare_refuses_shadowed_enclosing_declaration"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #557 slice 2: the seven critical live-allowance controls. Each anchor is
        // 4-5 lines of unique context, so `grant`'s and `revoke`'s `Unsupported` arms
        // can never share one, and each is killed by the test the plan names.
        Row {
            name: r#"live-grant-skips-policy-rederive"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"        let derived_policy = candidate.policy();
        Ok((
            Self {
                egress: candidate,"#,
            new: r#"        let derived_policy = self.egress.policy();
        Ok((
            Self {
                egress: candidate,"#,
            run: Run::AgentBin(
                r#"allowances::tests::live_grant_rederives_through_egress_authority_policy"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"live-grant-ignores-port-change"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"        if !crate::egress_hostname::InterceptedPorts::is_subset(
            candidate.intercepted_ports().as_ref(),
            self.launch_intercepted_ports.as_ref(),
        ) {
            return Err(LivePolicyPrecondition::InterceptedPortsFixedAtLaunch);"#,
            new: r#"        if false && !crate::egress_hostname::InterceptedPorts::is_subset(
            candidate.intercepted_ports().as_ref(),
            self.launch_intercepted_ports.as_ref(),
        ) {
            return Err(LivePolicyPrecondition::InterceptedPortsFixedAtLaunch);"#,
            run: Run::AgentBin(
                r#"allowances::tests::live_grant_refuses_or_defers_when_intercepted_ports_change"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-unconfirmed-succeeds"#,
            path: r#"crates/agent-vm/src/access_cmd.rs"#,
            old: r#"            )
            .context("writing the unconfirmed revoke")?;
            Ok(1)
        }"#,
            new: r#"            )
            .context("writing the unconfirmed revoke")?;
            Ok(0)
        }"#,
            run: Run::AgentBin(
                r#"access_cmd::tests::revoke_exits_nonzero_and_names_session_when_unconfirmed"#,
            ),
            markers: &[r#"row:revoke-unconfirmed-succeeds"#],
            anchors: 1,
        },
        Row {
            name: r#"grant-failed-writes-project-record"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                let record_on_runtime_failure = false;
                if record_on_runtime_failure && scope == AllowanceScope::Project {
                    let _ = record.record(&destination, now_ms).await;
"#,
            new: r#"                let record_on_runtime_failure = true;
                if record_on_runtime_failure && scope == AllowanceScope::Project {
                    let _ = record.record(&destination, now_ms).await;
"#,
            run: Run::AgentBin(
                r#"access_cmd::tests::project_grant_writes_no_record_when_live_session_cannot_confirm"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"older-runtime-fails-grant"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"            Err(microsandbox::MicrosandboxError::Unsupported { .. }) => {
                match record.record(&destination, now_ms).await {
                    Ok(outcome) => GrantResult::NextLaunch {"#,
            new: r#"            Err(microsandbox::MicrosandboxError::Unsupported { .. }) if false => {
                match record.record(&destination, now_ms).await {
                    Ok(outcome) => GrantResult::NextLaunch {"#,
            run: Run::AgentBin(
                r#"access_cmd::tests::older_runtime_without_policy_update_yields_next_launch_grant_and_never_fails"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"session-allowance-writes-store"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"            Ok(revision) => {
                if scope == AllowanceScope::Project {"#,
            new: r#"            Ok(revision) => {
                if true {"#,
            run: Run::AgentBin(
                r#"access_cmd::tests::session_allowance_never_touches_disk_or_another_project"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"applied-coverage-at-or-before-refusal"#,
            path: r#"crates/agent-vm/src/allowances/coverage.rs"#,
            old: r#"                let Some(revision) = item.revision else {
                    continue;
                };
                // M7: only a revision after the refusal confirms it.
                let confirmed_after_refusal = revision > entry.last_revision;"#,
            new: r#"                let Some(revision) = item.revision else {
                    continue;
                };
                // M7: only a revision after the refusal confirms it.
                let confirmed_after_refusal = revision >= entry.last_revision;"#,
            run: Run::AgentBin(
                r#"allowances::tests::applied_coverage_requires_confirmed_revision_after_last_refusal"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The ports a live derivation hands on are the ones the *launch* fixed, never
        // a recomputation from the set now in force (#569). Recomputing makes the
        // last-hostname revoke forget port 443, so the next hostname grant is refused
        // as needing a relaunch the netstack already paid for.
        Row {
            name: r#"live-revoke-recomputes-launch-ports"#,
            path: r#"crates/agent-vm/src/network.rs"#,
            old: r#"        let derived_policy = candidate.policy();
        Ok((
            Self {
                egress: candidate,
                launch_intercepted_ports: self.launch_intercepted_ports.clone(),"#,
            new: r#"        let derived_policy = candidate.policy();
        let recomputed = candidate.intercepted_ports();
        Ok((
            Self {
                egress: candidate,
                launch_intercepted_ports: recomputed,"#,
            run: Run::AgentBin(
                r#"allowances::tests::live_revoke_of_last_hostname_stops_connections_within_launch_ports_and_keeps_state_on_failure"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The four honesty defects the reviews found by hand, now each guarded by the
        // test that was written for it: a surviving mutant is how they shipped.
        Row {
            name: r#"revoke-still-effective-configured"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"            let still_effective = snapshot.plan.is_configured(destination)
                || next_session
                    .iter()
                    .chain(next_project.iter())
                    .any(|entry| entry.destination() == destination);"#,
            new: r#"            let still_effective = true;"#,
            run: Run::AgentBin(
                r#"allowances::tests::revoke_names_only_what_the_policy_still_allows"#,
            ),
            markers: &[r#"row:revoke-still-effective-configured"#],
            anchors: 1,
        },
        Row {
            name: r#"queued-project-grant-skips-record"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                (AllowanceScope::Project, false) => {
                    self.record_queued_as_project(entry, destination, record, authorized)
                        .await
                }"#,
            new: r#"                (AllowanceScope::Project, false) => GrantResult::QueuedForBoot {
                    destination: destination.to_string(),
                    scope: AllowanceScope::Project,
                    recorded_ms: entry.allowance.granted_ms(),
                },"#,
            run: Run::AgentBin(
                r#"allowances::tests::project_grant_over_a_queued_session_entry_records_before_claiming_it"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"retry-demotion-forgotten"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"            if item.destination() == destination {
                item.not_recorded_error = Some(message.to_owned());
            }"#,
            new: r#"            if item.destination() == destination {
                item.not_recorded_error = None;
            }"#,
            run: Run::AgentBin(
                r#"allowances::tests::project_grant_over_a_session_entry_keeps_the_demotion_on_the_entry"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"boot-skips-recorded-adoption"#,
            path: r#"crates/agent-vm/src/session_egress.rs"#,
            old: r#"                Some(file) => {
                    let (adopted, notice) = plan.adopt_recorded(file, recorded.allowances());
                    if let Some(notice) = notice {
                        warnings.push(format!("warning: {notice}"));
                    }
                    adopted
                }"#,
            new: r#"                Some(file) => {
                    let _ = file;
                    let (adopted, notice) = (
                        Vec::<crate::allowances::ProjectAllowance>::new(),
                        Option::<String>::None,
                    );
                    if let Some(notice) = notice {
                        warnings.push(format!("warning: {notice}"));
                    }
                    adopted
                }"#,
            run: Run::AgentBin(
                r#"session_egress::tests::boot_publishes_listening_socket_before_reading_allowances_and_adopts_temp_store"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"boot-drops-adopted-live-records"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let project_entries = adopted
            .iter()
            .map(|allowance| ActiveEntry {
                allowance: SessionAllowance::new(
                    allowance.destination().clone(),
                    allowance.recorded_ms(),
                ),
                revision: Some(1),
                not_recorded_error: None,
            })
            .collect();"#,
            new: r#"        let _ = adopted;
        let project_entries: Vec<ActiveEntry> = Vec::new();"#,
            run: Run::AgentBin(
                r#"session_egress::tests::boot_window_grant_uses_adopted_intercept_port_and_flushes"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"flush-without-pending-queue-calls-updater"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"            if !state.any_queued() {
                state.queued_for_boot = false;
                return Vec::new();
            }"#,
            new: r#"            if !state.any_queued() && false {
                state.queued_for_boot = false;
                return Vec::new();
            }"#,
            run: Run::AgentBin(
                r#"allowances::tests::flush_without_pending_queue_makes_no_updater_call_or_rollback"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"live-swap-while-boot-queue-pending"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let updater = if queued_for_boot { None } else { updater };"#,
            new: r#"        let updater = { let _ = queued_for_boot; updater };"#,
            run: Run::AgentBin(
                r#"allowances::tests::a_grant_while_the_boot_queue_is_pending_makes_no_swap"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #874 review: notices must be submitted while op_lock is still held.
        // The attach row runs the no-waiter schedule so a try_lock probe cannot
        // hide behind a queued finish waiter; both rows name the assertion text
        // so only the lock-boundary failure kills the mutant.
        Row {
            name: r#"notice-lock-boundary-attach-released-before-submit"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let warnings = self.flush_queued_locked().await;
        self.submit_warnings(submit, warnings).await;
    }"#,
            new: r#"        let warnings = self.flush_queued_locked().await;
        drop(_op);
        self.submit_warnings(submit, warnings).await;
    }"#,
            run: Run::AgentBin(
                r#"session_control::tests::attach_failed_flush_notices_hold_op_lock_without_a_finish_waiter"#,
            ),
            markers: &[r#"op_lock must remain held when each allowance notice is submitted"#],
            anchors: 1,
        },
        Row {
            name: r#"notice-lock-boundary-teardown-released-before-submit"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let _op = self.op_lock.lock().await;
        self.ending.store(true, std::sync::atomic::Ordering::SeqCst);
        let warnings = self.drop_queued_for_ended_locked();
        self.submit_warnings(submit, warnings).await;
    }"#,
            new: r#"        let _op = self.op_lock.lock().await;
        self.ending.store(true, std::sync::atomic::Ordering::SeqCst);
        let warnings = self.drop_queued_for_ended_locked();
        drop(_op);
        self.submit_warnings(submit, warnings).await;
    }"#,
            run: Run::AgentBin(
                r#"session_control::tests::teardown_wins_op_lock_settles_pending_queue_and_submits_notices"#,
            ),
            markers: &[r#"op_lock must remain held when each allowance notice is submitted"#],
            anchors: 1,
        },
        // #874 follow-up: abandonment serializes with updater dispatch and a
        // notice batch at one shared ordering point, is terminal for new
        // session-local mutations, revokes, and updater installation, and the
        // common SDK-return boundary releases image then credentials before the
        // fallible CreateReturned checkpoint.
        Row {
            name: r#"abandonment-ignored-at-updater-dispatch"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        #[cfg(test)]
        self.pause_at_dispatch_gate().await;
        if !self.admit_irrevocable() {
            return Vec::new();
        }
        match updater(update).await {"#,
            new: r#"        #[cfg(test)]
        self.pause_at_dispatch_gate().await;
        if false && !self.admit_irrevocable() {
            return Vec::new();
        }
        match updater(update).await {"#,
            run: Run::AgentBin(
                r#"allowances::tests::abandonment_wins_dispatch_boundary_across_threads"#,
            ),
            markers: &[r#"an abandoned attach dispatches no updater after the boundary"#],
            anchors: 1,
        },
        Row {
            name: r#"abandonment-ignored-at-notice-submission"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        #[cfg(test)]
        self.pause_at_submission_gate().await;
        if !self.admit_irrevocable() {
            return;
        }
        for warning in warnings {"#,
            new: r#"        #[cfg(test)]
        self.pause_at_submission_gate().await;
        if false && !self.admit_irrevocable() {
            return;
        }
        for warning in warnings {"#,
            run: Run::AgentBin(
                r#"allowances::tests::abandonment_wins_notice_submission_boundary_across_threads"#,
            ),
            markers: &[r#"no notice batch is submitted after abandonment"#],
            anchors: 1,
        },
        Row {
            name: r#"abandonment-ignored-by-socket-grant"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let _op = self.op_lock.lock().await;
        if self.ending() || self.attachment_abandoned() {
            return self.ended_refusal();
        }"#,
            new: r#"        let _op = self.op_lock.lock().await;
        if self.ending() {
            return self.ended_refusal();
        }"#,
            run: Run::AgentBin(
                r#"allowances::tests::abandoned_controller_refuses_grant_of_already_held_destination"#,
            ),
            markers: &[
                r#"a cancelled finish refuses a fresh grant of an already-held destination"#,
            ],
            anchors: 1,
        },
        Row {
            name: r#"abandonment-ignored-by-socket-revoke"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        if self.ending() || self.attachment_abandoned() {
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::SessionEnding,
            };
        }
        let snapshot = {"#,
            new: r#"        if self.ending() {
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::SessionEnding,
            };
        }
        let snapshot = {"#,
            run: Run::AgentBin(
                r#"allowances::tests::abandoned_controller_keeps_late_authorized_project_prompt_recording"#,
            ),
            markers: &[r#"row:abandonment-ignored-by-socket-revoke"#],
            anchors: 1,
        },
        Row {
            name: r#"abandonment-ignored-at-updater-install"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let installed = {
            let admission = lock(&self.admission);
            if admission.abandoned {
                false
            } else {"#,
            new: r#"        let installed = {
            let admission = lock(&self.admission);
            if false && admission.abandoned {
                false
            } else {"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_abandons_before_updater_install_and_refuses_fresh_mutation"#,
            ),
            markers: &[r#"an abandoned attach installs no updater"#],
            anchors: 1,
        },
        Row {
            name: r#"ending-ignored-by-socket-revoke"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        if self.ending() || self.attachment_abandoned() {
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::SessionEnding,
            };
        }
        let snapshot = {"#,
            new: r#"        if self.attachment_abandoned() {
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::SessionEnding,
            };
        }
        let snapshot = {"#,
            run: Run::AgentBin(
                r#"session_control::tests::socket_revoke_during_finish_persist_is_refused_without_updater_call"#,
            ),
            markers: &[r#"row:ending-ignored-by-socket-revoke"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-queued-project-settle-ignored-abandonment"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                #[cfg(test)]
                self.pause_after_store_write().await;
                if !self.admit_irrevocable() {
                    return Self::next_launch_from_receipt(destination, outcome);
                }
                let mut state = lock(&self.state);
                state
                    .session
                    .retain(|item| item.destination() != destination);"#,
            new: r#"                #[cfg(test)]
                self.pause_after_store_write().await;
                let mut state = lock(&self.state);
                state
                    .session
                    .retain(|item| item.destination() != destination);"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_leaves_queued_entry_unchanged_after_store_write"#,
            ),
            markers: &[r#"the abandoned grant reports only its durable result"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-confirmed-project-settle-ignored-abandonment"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                #[cfg(test)]
                self.pause_after_store_write().await;
                if !self.admit_irrevocable() {
                    return Self::next_launch_from_receipt(destination, outcome);
                }
                let mut state = lock(&self.state);
                if !state
                    .project"#,
            new: r#"                #[cfg(test)]
                self.pause_after_store_write().await;
                let mut state = lock(&self.state);
                if !state
                    .project"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_leaves_confirmed_entry_unchanged_after_store_write"#,
            ),
            markers: &[r#"the abandoned confirmed-entry grant reports only its durable result"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-pre-attach-abandoned-grant-rewrites-record"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                        #[cfg(test)]
                        self.pause_after_store_write().await;
                        if !self.admit_irrevocable() {
                            return Self::next_launch_from_receipt(&destination, outcome);
                        }"#,
            new: r#"                        #[cfg(test)]
                        self.pause_after_store_write().await;
                        if !self.admit_irrevocable() {
                            return self
                                .ended_grant(&destination, scope, now_ms, &record, true)
                                .await;
                        }"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_pre_attach_grant_does_not_rewrite_deleted_record"#,
            ),
            markers: &[r#"the fallback reported the receipt instead of writing again"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-socket-ended-grant-writes-record"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        if scope != AllowanceScope::Project || !authorized {
            return GrantResult::Refused {
                reason: GrantRefusalReason::SessionEnding,
            };
        }"#,
            new: r#"        if scope != AllowanceScope::Project {
            return GrantResult::Refused {
                reason: GrantRefusalReason::SessionEnding,
            };
        }"#,
            run: Run::AgentBin(
                r#"session_control::tests::live_grant_dispatch_admission_separates_socket_refusal_from_prompt_recording"#,
            ),
            markers: &[r#"a socket request with no admitted dispatch is refused without a record"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-session-ending-grant-wire-uses-new-tag"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"    pub(crate) fn for_wire(self) -> Self {
        match self {
            Self::NextLaunch {
                reason: NextLaunchReason::SessionEnding,
                ..
            } => Self::Refused {
                reason: GrantRefusalReason::SessionEnding,
            },
            other => other,
        }
    }"#,
            new: r#"    pub(crate) fn for_wire(self) -> Self {
        self
    }"#,
            run: Run::AgentBin(
                r#"session_control::tests::post_write_project_grant_reply_decodes_with_legacy_closed_enums"#,
            ),
            markers: &[r#"post-write project grant reply not legacy-decodable"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-session-ending-revoke-wire-uses-new-tag"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"    pub(crate) fn for_wire(self) -> Self {
        match self {
            Self::Unconfirmed {
                destination,
                scope,
                reason: UnconfirmedReason::SessionEnding,
            } => Self::Unconfirmed {
                destination,
                scope,
                reason: UnconfirmedReason::RuntimeFailed {
                    message: UnconfirmedReason::SessionEnding.line(),
                },
            },
            other => other,
        }
    }"#,
            new: r#"    pub(crate) fn for_wire(self) -> Self {
        self
    }"#,
            run: Run::AgentBin(
                r#"session_control::tests::session_ending_mutation_replies_decode_with_legacy_closed_enums"#,
            ),
            markers: &[r#"row:review3-revoke-handler-omits-wire-mapping"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-view-loses-home-failure-reason"#,
            path: r#"crates/agent-vm/src/allowances.rs"#,
            old: r#"            None => (StoreHandle::home_unset(), None),"#,
            new: r#"            None => (StoreHandle::without_a_store(), None),"#,
            run: Run::AgentBin(
                r#"allowances::store::tests::host_view_carries_resolved_home_failure_into_writer_without_lookup"#,
            ),
            markers: &[r#"the writer reports the resolved missing-HOME cause"#],
            anchors: 1,
        },
        Row {
            name: r#"review2-create-returned-cleanup-deferred-on-success"#,
            path: r#"crates/agent-vm/src/run.rs"#,
            old: r#"    drop(image_barrier);
    credentials.close_sessions();
    crate::pull_progress::await_render(render_task).await;
    checkpoint()?;
    Ok(result)"#,
            new: r#"    if result.is_ok() {
        crate::pull_progress::await_render(render_task).await;
        checkpoint()?;
        drop(image_barrier);
        credentials.close_sessions();
        return Ok(result);
    }
    drop(image_barrier);
    credentials.close_sessions();
    crate::pull_progress::await_render(render_task).await;
    checkpoint()?;
    Ok(result)"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::ok_create_returned_boundary_observes_cleanup_at_checkpoint_entry"#,
            ),
            markers: &[r#"both cleanups happen before the CreateReturned checkpoint entry"#],
            anchors: 1,
        },
        Row {
            name: r#"create-returned-cleanup-order-swapped"#,
            path: r#"crates/agent-vm/src/run.rs"#,
            old: r#"    drop(image_barrier);
    credentials.close_sessions();
    crate::pull_progress::await_render(render_task).await;"#,
            new: r#"    credentials.close_sessions();
    crate::pull_progress::await_render(render_task).await;
    drop(image_barrier);"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::boot_create_returned_checkpoint_failure_returns_after_cleanup"#,
            ),
            markers: &[
                r#"the CreateReturned checkpoint error returns after image barrier and credential cleanup"#,
            ],
            anchors: 1,
        },
        Row {
            name: r#"review3-grant-handler-omits-wire-mapping"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"            let result = allowances
                .grant(request.destination.as_deref(), scope, feed::now_ms())
                .await
                .for_wire();"#,
            new: r#"            let result = allowances
                .grant(request.destination.as_deref(), scope, feed::now_ms())
                .await;"#,
            run: Run::AgentBin(
                r#"session_control::tests::post_write_project_grant_reply_decodes_with_legacy_closed_enums"#,
            ),
            markers: &[r#"post-write project grant reply not legacy-decodable"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-revoke-handler-omits-wire-mapping"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"            let result = allowances.revoke(&destination, scope).await.for_wire();"#,
            new: r#"            let result = allowances.revoke(&destination, scope).await;"#,
            run: Run::AgentBin(
                r#"session_control::tests::session_ending_mutation_replies_decode_with_legacy_closed_enums"#,
            ),
            markers: &[r#"revoke reply not legacy-decodable"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-fresh-prewrite-admission-ignored"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                if !self.admit_undispatched_write(authorized) {
                    return self.ended_refusal();
                }"#,
            new: r#"                if !self.admit_undispatched_write(true) {
                    return self.ended_refusal();
                }"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_pre_write_gate_refuses_socket_write_and_allows_one_authorized_record"#,
            ),
            markers: &[r#"the socket request loses write admission to abandonment"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-queued-duplicate-prewrite-admission-ignored"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"    async fn record_queued_as_project(
        &self,
        entry: ActiveEntry,
        destination: &Allowance,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(authorized) {
            return self.ended_refusal();
        }"#,
            new: r#"    async fn record_queued_as_project(
        &self,
        entry: ActiveEntry,
        destination: &Allowance,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(true) {
            return self.ended_refusal();
        }"#,
            run: Run::AgentBin(
                r#"allowances::tests::abandonment_at_write_admission_refuses_queued_duplicate_project_write"#,
            ),
            markers: &[r#"the socket duplicate loses write admission to abandonment"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-confirmed-retry-prewrite-admission-ignored"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"    async fn retry_project_record(
        &self,
        entry: ActiveEntry,
        destination: &Allowance,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        let revision = entry.revision.unwrap_or(1);
        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(authorized) {
            return self.ended_refusal();
        }"#,
            new: r#"    async fn retry_project_record(
        &self,
        entry: ActiveEntry,
        destination: &Allowance,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        let revision = entry.revision.unwrap_or(1);
        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(true) {
            return self.ended_refusal();
        }"#,
            run: Run::AgentBin(
                r#"allowances::tests::abandonment_at_write_admission_refuses_confirmed_duplicate_retry_write"#,
            ),
            markers: &[r#"the confirmed duplicate loses write admission to abandonment"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-deferred-prewrite-admission-ignored"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(authorized) {
            return self.ended_refusal();
        }
        match record.record(destination, now_ms).await {"#,
            new: r#"        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(true) {
            return self.ended_refusal();
        }
        match record.record(destination, now_ms).await {"#,
            run: Run::AgentBin(
                r#"allowances::tests::abandonment_at_write_admission_refuses_deferred_project_write"#,
            ),
            markers: &[r#"the deferred socket request loses write admission to abandonment"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-fresh-live-promotion-ignored-abandonment"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                            #[cfg(test)]
                            self.pause_after_store_write().await;
                            if !self.admit_irrevocable() {
                                return Self::next_launch_from_receipt(&destination, outcome);
                            }
                            self.promote_to_project(&destination, outcome.recorded_ms(), revision);"#,
            new: r#"                            #[cfg(test)]
                            self.pause_after_store_write().await;
                            self.promote_to_project(&destination, outcome.recorded_ms(), revision);"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_denies_fresh_live_project_promotion_after_store_write"#,
            ),
            markers: &[r#"the denied promotion reports the original receipt as next-launch only"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-fresh-live-store-error-marks-abandoned-entry"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                            if self.admit_irrevocable() {
                                self.mark_not_recorded(&destination, &message);
                            }"#,
            new: r#"                            self.mark_not_recorded(&destination, &message);"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_preserves_fresh_live_entry_on_store_failure_after_abandonment"#,
            ),
            markers: &[r#"the abandoned failed grant preserved the pre-completion entry"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-duplicate-retry-error-marks-abandoned-entry"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"                let message = error.to_string();
                if !self.admit_irrevocable() {
                    return GrantResult::Refused {
                        reason: GrantRefusalReason::Store { message },
                    };
                }
                self.mark_not_recorded(destination, &message);"#,
            new: r#"                let message = error.to_string();
                self.mark_not_recorded(destination, &message);"#,
            run: Run::AgentBin(
                r#"session_control::tests::cancelled_finish_preserves_duplicate_retry_entry_on_store_failure_after_abandonment"#,
            ),
            markers: &[r#"the failed duplicate retry reported the store failure"#],
            anchors: 1,
        },
        Row {
            name: r#"review3-create-returned-cleanup-after-renderer-wait"#,
            path: r#"crates/agent-vm/src/run.rs"#,
            old: r#"    drop(image_barrier);
    credentials.close_sessions();
    crate::pull_progress::await_render(render_task).await;
    checkpoint()?;
    Ok(result)"#,
            new: r#"    crate::pull_progress::await_render(render_task).await;
    drop(image_barrier);
    credentials.close_sessions();
    checkpoint()?;
    Ok(result)"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::ok_create_returned_boundary_observes_cleanup_at_checkpoint_entry"#,
            ),
            markers: &[r#"both cleanups happen before the CreateReturned checkpoint entry"#],
            anchors: 1,
        },
        Row {
            name: r#"sibling-label-hardcoded"#,
            path: r#"crates/agent-vm/src/access_cmd.rs"#,
            old: r#"        escape(session.id.as_str()),
        session.state.label()"#,
            new: r#"        escape(session.id.as_str()),
        "running""#,
            run: Run::AgentBin(
                r#"access_cmd::tests::siblings_are_named_in_every_state_and_offline_revoke_names_them"#,
            ),
            markers: &[r#"row:sibling-label-hardcoded"#],
            anchors: 1,
        },
        Row {
            name: r#"demoted-status-collapsed"#,
            path: r#"crates/agent-vm/src/access_cmd.rs"#,
            old: r#"        (Some(revision), Some(error)) => format!(
            "applied to this session only (rev {revision}), not recorded for the project: {}",
            escape(error)
        ),"#,
            new: r#"        (Some(revision), Some(_error)) => format!("applied (rev {revision})"),"#,
            run: Run::AgentBin(
                r#"access_cmd::tests::allowances_keeps_a_demoted_live_project_entry_demoted"#,
            ),
            markers: &[r#"row:demoted-status-collapsed"#],
            anchors: 1,
        },
        // The two defects the independent verifier found, and the lock wording that
        // told a user to wait for a permission error. Each is the exact sentence or
        // filter that was wrong, so the probe that found it is the control's kill.
        Row {
            name: r#"allowances-silence-not-per-session"#,
            path: r#"crates/agent-vm/src/allowances/listing.rs"#,
            old: r#"        silent.retain(|session| wanted.is_none_or(|wanted| wanted == session.id));"#,
            new: r#"        silent.retain(|_| { let _ = wanted; true });"#,
            run: Run::AgentBin(
                r#"access_cmd::tests::allowances_session_filter_lists_only_the_named_session"#,
            ),
            markers: &[r#"row:allowances-silence-not-per-session"#],
            anchors: 1,
        },
        Row {
            name: r#"offline-session-only-claims-the-record"#,
            path: r#"crates/agent-vm/src/access_cmd.rs"#,
            old: r#"                crate::allowances::AllowanceScope::Session => writeln!(
                    out,
                    "no session is active, so {spelled} was not revoked from any session; \
                     the project record for this project is unchanged"
                )
                .context("writing the offline session-only revoke")?,
"#,
            new: r#"                crate::allowances::AllowanceScope::Session => writeln!(
                    out,
                    "no record for {spelled} for this project; no session is active, so the next launch starts without it"
                )
                .context("writing the offline session-only revoke")?,
"#,
            run: Run::AgentBin(
                r#"access_cmd::verifier_probes::verifier_revoke_session_only_never_claims_the_record_is_gone"#,
            ),
            markers: &[r#"row:offline-session-only-claims-the-record"#],
            anchors: 1,
        },
        Row {
            name: r#"lock-unopenable-reported-as-busy"#,
            path: r#"crates/agent-vm/src/manifest_store.rs"#,
            old: r#"            Self::LockUnopenable(error) => {
                let lock_file = S::LOCK_FILE;
                format!(
                    "the {label}'s lock file {lock_file} could not be opened ({error}); nothing was written — waiting will not help, so check that directory's permissions and that {lock_file} is a regular file this user owns"
                )
            }"#,
            new: r#"            Self::LockUnopenable(error) => {
                format!("the {label} is busy ({error}); nothing was written")
            }"#,
            run: Run::AgentBin(
                r#"allowances::store::tests::a_lock_the_host_refuses_to_open_is_not_reported_as_busy"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863 B03: allowances reports a record that grew past its bound after it
            // was measured as unreadable, as HEAD did; the pin and GitHub stores call
            // the same growth damage. A mutant that unifies the policies changes an
            // allowances diagnostic.
            name: r#"allowances-growth-read-as-damage"#,
            path: r#"crates/agent-vm/src/allowances/store.rs"#,
            old: r#"growth: Growth::Unreadable,"#,
            new: r#"growth: Growth::Damaged,"#,
            run: Run::AgentBin(
                r#"allowances::store::tests::growth_after_the_measurement_is_unreadable_as_at_head"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"launch-entry-arena-paired"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            let tool = slots.get_mut(id.0).and_then(Option::take).ok_or_else(|| {"#,
            new: r#"            let tool = slots.iter_mut().find_map(Option::take).ok_or_else(|| {"#,
            run: Run::AgentBin(r#"authorized_entries_keep_their_own_definition_and_facets"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749: every definition is a launch verb, so the validator that matters
        // is the one that walks every retained definition's explicit references.
        // Skipping the present-reference test disables that check for all of them.
        Row {
            name: r#"tool-reference-validation-skipped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            if index.contains_key(&(tool.origin(), reference.as_str())) {"#,
            new: r#"            if true {"#,
            run: Run::AgentBin(r#"defaults_path_validates_and_launches_a_sources_definitions"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749 E8/V4: a blocked declaring read still loads, and every launch
        // refuses it. A row that does not say so advertises a verb that cannot
        // run — `doctor` and a launch would disagree.
        Row {
            name: r#"blocked-tool-row-unmarked"#,
            path: r#"crates/agent-vm/src/doctor.rs"#,
            old: r#"    let unavailable = entry
        .launch_trust()
        .and_then(launch_refusal_note)
        .map(|note| format!("; {note}"))
        .unwrap_or_default();"#,
            new: r#"    let unavailable = String::new();"#,
            run: Run::AgentBin(
                r#"describe_config_marks_a_blocked_tool_unavailable_with_the_launch_reason"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749: the project definition outranks every sourced one for the bare
        // spelling. Dropping that rank turns a settled name into a conflict, so
        // the bare verb the control launches stops existing.
        Row {
            name: r#"local-rank-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        ToolOrigin::Project(_) | ToolOrigin::BuiltIn => 0,"#,
            new: r#"        ToolOrigin::BuiltIn => 0,
        ToolOrigin::Project(_) => 1,"#,
            run: Run::AgentBin(r#"a_project_tool_shadows_a_source_tool_of_the_same_name"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749: two sources that declare one name leave the bare spelling in
        // conflict. Picking the first candidate instead silently chooses a source.
        Row {
            name: r#"unqualified-conflict-picks-first"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            name_conflicts.push(NameConflict {
                name: name.to_owned(),
                file: project_file.map(Path::to_path_buf),
                candidates: winners
                    .iter()
                    .map(|position| {
                        let spelling = names[*position]
                            .qualified
                            .clone()
                            .unwrap_or_else(|| name.to_owned());
                        (spelling, definitions[*position].origin().clone())
                    })
                    .collect(),
            });"#,
            new: r#"            names[winners[0]].bare = Some(name.to_owned());"#,
            run: Run::AgentBin(r#"an_unqualified_conflict_names_both_candidates"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749 V6: a project `default_tools` entry may name its source
        // explicitly. Resolving it by bare-name rank instead picks the first
        // candidate, so the entry grants a file the project did not name.
        Row {
            name: r#"qualified-default-resolved-by-rank"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if let Some(alias) = entry.alias.as_ref() {
        return definition_of_alias(alias, name, definitions, user_alias).ok_or_else(|| {"#,
            new: r#"    if let Some(alias) = None::<&crate::config_sources::SourceAlias> {
        return definition_of_alias(alias, name, definitions, user_alias).ok_or_else(|| {"#,
            run: Run::AgentBin(r#"a_qualified_project_default_resolves_against_its_source_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The qualified spelling is the project's own decision. Accepting it
            // in a source lets one file name another file's alias as its grant.
            name: r#"qualified-default-accepted-in-a-source"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            LaunchVerb::Qualified { alias, name } if matches!(kind, FileTierKind::Project) => {"#,
            new: r#"            LaunchVerb::Qualified { alias, name } => {"#,
            run: Run::AgentBin(r#"a_qualified_project_default_resolves_against_its_source_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // ---- #749 G: the grammar cutover ------------------------------------
        //
        // Each row mutates the one place that decides, runs a control that names
        // the assertion it must break, and keeps a passing control beside it: a
        // keyless file still loads, a valid named list still provisions, a direct
        // command with no authored list still provisions nothing, and `repo:shell`
        // still keeps its own closure.
        Row {
            // `default_tools` is what keeps a file authority-bearing. Ignoring its
            // presence lets a symlinked dotfile that declares grants load unread.
            name: r#"default-tools-presence-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        default_tools: allowed && document.contains_key("default_tools"),"#,
            new: r#"        default_tools: false,"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::the_default_tools_trigger_is_verified_before_decoding"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The project's own choice is what settles a bare name two sources
            // declare. Ignoring it turns the control's settled verb into a
            // two-candidate conflict.
            name: r#"use-tools-choice-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if let Some((alias, _)) = use_tools.iter().find(|(_, chosen)| chosen == name) {"#,
            new: r#"    if let Some((alias, _)) = None::<&(crate::config_sources::SourceAlias, ToolName)> {"#,
            run: Run::AgentBin(r#"use_tools_settles_which_source_a_bare_default_means"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A `use_tools` entry that names nothing must be refused. Skipping it
            // accepts a typo as a choice, and the reader never reports the entry.
            name: r#"use-tools-stale-entry-skipped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        .ok_or_else(|| {
            anyhow!(
                "config: {}: use_tools: {} names no tool that source declares; a qualified \
                 choice needs both an alias the project sources and a tool that file declares",
                project_grants_file(project_file),
                quoted_str(&format!("{}:{}", alias.as_str(), name.as_str()))
            )
        })"#,
            new: r#"        .map_or_else(|| Ok(DefinitionId(0)), Ok)"#,
            run: Run::AgentBin(r#"a_use_tools_choice_must_name_a_tool_that_source_declares"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #749 V2: a choice no `default_tools` entry consumes is still a
            // choice the project wrote. Validating only the ones a default
            // names lets `use_tools = ["one:stale"]` load silently.
            name: r#"unused-use-tools-choice-skipped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    for (alias, chosen) in &grants.use_tools {
        resolve_use_tools_choice(alias, chosen, definitions, user_alias, project_file)?;
    }"#,
            new: r#"    for (alias, chosen) in &grants.use_tools {
        let _ = (alias, chosen, definitions, user_alias, project_file);
    }"#,
            run: Run::AgentBin(
                r#"every_use_tools_choice_is_validated_without_a_consuming_default"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Project-only is the reader's policy, in one place for the sourced
            // file and the embedded catalog. Disabling it accepts the key
            // everywhere and the project-only sentence disappears.
            name: r#"use-tools-sourced-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if !matches!(kind, FileTierKind::Project) {
        return Err(use_tools_refusal(path));
    }"#,
            new: r#"    if false {
        return Err(use_tools_refusal(path));
    }"#,
            run: Run::AgentBin(r#"use_tools_is_project_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // An `allow = false` source supplies nothing automatically, so its own
            // list must be dropped. Adopting it grants what the user disallowed.
            name: r#"default-tools-inert-adopted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    raw.default_tools = None;
    inert
}"#,
            new: r#"    inert
}"#,
            run: Run::AgentBin(r#"a_disallowed_sources_defaults_are_inert"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A granted contributor whose declaring read failed must refuse the
            // launch with that verdict. Bypassing it launches bytes the read
            // refused.
            name: r#"default-tools-trusted-verdict-bypassed"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        trust.require_for_trusted_tool().is_err().then_some(trust)"#,
            new: r#"        let _ = trust.require_for_trusted_tool();
        false.then_some(trust)"#,
            run: Run::AgentBin(r#"a_blocked_default_contributor_refuses_the_shell_launch"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The shell affordance is the one entry that receives the effective
            // closure, selected by route. Dropping the fold loses the granted
            // providers, persist paths and mounts on a `shell` launch.
            name: r#"shell-default-fold-dropped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if let Some(index) = entries.iter().position(CatalogEntry::is_shell_affordance) {
        entries[index].carry_defaults(&defaults, work)?;
    }"#,
            new: r#"    if let Some(index) = None::<usize> {
        entries[index].carry_defaults(&defaults, work)?;
    }"#,
            run: Run::AgentBin(r#"the_shell_affordance_gets_the_effective_defaults"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A direct command receives the **authored** closure and nothing
            // otherwise (E5). Replacing the grant with `none()` drops it.
            name: r#"direct-default-grant-dropped"#,
            path: r#"crates/agent-vm/src/launch_target.rs"#,
            old: r#"        if defaults.is_empty() {"#,
            new: r#"        if true {"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::the_effective_defaults_grant_exactly_the_shell_and_an_authored_direct_route"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // G1: a direct command's named YAML requests come from the authored
            // defaults' closure. Leaving them out of the target makes
            // `credentials.yaml` unread for a service a `default_tools`
            // contributor requests: the shell affordance still provisions it and
            // the direct route silently does not.
            name: r#"direct-default-request-dropped"#,
            path: r#"crates/agent-vm/src/launch_target.rs"#,
            old: r#"            Self::Direct { grant, .. } => grant.requested_services(),"#,
            new: r#"            Self::Direct { .. } => RequestedServices::new(),"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::an_authored_defaults_named_service_is_provisioned_on_the_direct_route"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // ---- #749 fix round 1: the fold, the verdict, the route, the grants --
        //
        // One row per guard the first review round's defects added. Each names
        // the one place that decides and the assertion that must die.
        Row {
            // Every facet folds over the same visited mask (AC2/AC3). Restricting
            // the env/request fold to the roots drops a referenced helper's pair
            // and its declared destination from the launch.
            name: r#"closure-env-fold-dropped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    for (position, seen) in visited.iter().enumerate() {
        if *seen && !order.contains(&position) {
            order.push(position);
        }
    }"#,
            new: r#"    for (position, seen) in visited.iter().enumerate() {
        if *seen && !order.contains(&position) && false {
            order.push(position);
        }
    }"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::an_authorized_source_tool_activates_every_field_of_its_closure"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // `network_requests` is folded as authority for a declared member.
            // Dropping the union loses a declared launch's granted egress — the
            // shipped templates under the printed starter, where `pi` reaches
            // `codex`'s destinations through its `tools` edge.
            name: r#"closure-requests-fold-dropped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        if declared || requests == RequestMembers::Every {"#,
            new: r#"        if false && (declared || requests == RequestMembers::Every) {"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::starter_tool_network_requests_are_granted"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A direct grant is built from the authored closure only after its
            // contributors pass the same verified-read verdict the shell route
            // requires. Bypassing it provisions a blocked file's credentials,
            // mounts, persist, env and egress on `agent-vm run`.
            name: r#"direct-default-trust-bypassed"#,
            path: r#"crates/agent-vm/src/launch_target.rs"#,
            old: r#"        if let Some(trust) = defaults.refusal() {"#,
            new: r#"        if let Some(trust) = defaults.refusal().filter(|_| false) {"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::a_blocked_default_contributor_refuses_a_direct_launch"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The bare `shell` route belongs to a project entry or the fallback
            // (E3). A user or sourced declaration that wins it replaces the normal
            // shell and deletes the fallback.
            name: r#"user-shell-takes-the-bare-verb"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            let claims_bare = name != SHELL_TOOL_NAME
                || matches!(
                    definitions[*winner].origin(),
                    ToolOrigin::Project(_) | ToolOrigin::BuiltIn
                );"#,
            new: r#"            let claims_bare = true;"#,
            run: Run::AgentBin(r#"a_sourced_shell_does_not_take_the_defaults_over"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Fallback suppression follows launch slots, not names. A name scan
            // lets a qualified `home:shell`/`repo:shell` delete the affordance.
            name: r#"fallback-suppressed-by-name"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    let shell_fallback_added = !tools
        .names
        .iter()
        .any(|slot| slot.bare.as_deref() == Some(SHELL_TOOL_NAME));"#,
            new: r#"    let shell_fallback_added = !tools
        .definitions
        .iter()
        .any(|tool| tool.name() == SHELL_TOOL_NAME);"#,
            run: Run::AgentBin(r#"a_sourced_shell_does_not_take_the_defaults_over"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // `use_tools` is project-only by the field's rule. Clearing it while
            // recording an `allow = false` source's inert keys hides a forbidden
            // key behind a successful load.
            name: r#"inert-source-use-tools-hidden"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    raw.default_tools = None;
    inert
}"#,
            new: r#"    raw.default_tools = None;
    raw.use_tools = None;
    inert
}"#,
            run: Run::AgentBin(r#"use_tools_is_project_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The affordance carries its own persist list *and* the granted one, so
            // the two are one claim set. Validating them separately lets an
            // overlapping-but-distinct pair reach the guest-HOME link list.
            name: r#"merged-default-persist-ownership-dropped"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        let own = launch_closure(&definitions, &index, DefinitionId(affordance))?;
        let merged: Vec<bool> = own
            .iter()
            .zip(&all_mask)
            .map(|(own, granted)| *own || *granted)
            .collect();
        validate_persist_ownership(closure_definitions(&definitions, &merged))?;"#,
            new: r#"        let _ = affordance;"#,
            run: Run::AgentBin(r#"a_merged_default_grant_cannot_claim_a_persist_path_twice"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #750 Finding 3, the **nonempty** half: a declaration list may not
            // gain an undeclared agent. Appending the templates beside it restores
            // a shipped agent as a bare verb, which is what the retained
            // `#749 E2 (revised)` test forbids.
            name: r#"shipped-agents-added-behind-declarations"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    let (mut entries, defaults, direct) = resolve_provisioning(tools, work)?;
    let declared_len = entries.len();"#,
            new: r#"    let (mut shipped, _, _) = resolve_provisioning(
        ResolvedTools::from_defaults(tools_from_builtin_text(DEFAULT_TOOLS_TOML)?),
        work,
    )?;
    let (mut entries, defaults, direct) = resolve_provisioning(tools, work)?;
    entries.extend(shipped);
    let declared_len = entries.len();"#,
            run: Run::AgentBin(r#"shipped_definitions_are_only_a_shell_fallback"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #750 Finding 3, the **empty** half: no readable declaration means no
            // agent verb. Restoring the templates when nothing is declared puts
            // the whole compiled-in catalog back on the no-config path.
            name: r#"shipped-catalog-restored-when-nothing-is-declared"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    let definitions = decls;"#,
            new: r#"    let definitions = if decls.is_empty() {
        tools_from_builtin_text(DEFAULT_TOOLS_TOML)?
    } else {
        decls
    };"#,
            run: Run::AgentBin(r#"no_declaration_leaves_only_the_shell_fallback"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // One classifier, two policies (F2): the writer's site question is the
            // reader's. Dropping the tools site makes the writer insert a root
            // image into a file whose `[[tools]]` already owns one.
            name: r#"writer-site-classifier-bypassed"#,
            path: r#"crates/agent-vm/src/config_schema.rs"#,
            old: r#"    if let Some(index) = array_member_index(document.get("tools"), key) {"#,
            new: r#"    if let Some(index) = array_member_index(document.get("tools"), key).filter(|_| false) {"#,
            run: Run::AgentBin(r#"a_mis_scoped_image_is_refused_naming_its_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A bare key after `[egress_sets]`/`[mount_sets]` becomes a
            // definition *named* like a root-only key, which a member-only walk
            // never classifies, so the root-only placement gate misses it.
            name: r#"root-only-set-name-unclassified"#,
            path: r#"crates/agent-vm/src/config_schema.rs"#,
            old: r#"            definitions.iter().position(|(name, definition)| {
                name == key
                    || definition
                        .as_table()
                        .is_some_and(|table| table.contains_key(key))
            })"#,
            new: r#"            definitions.values().position(|definition| {
                definition
                    .as_table()
                    .is_some_and(|table| table.contains_key(key))
            })"#,
            run: Run::AgentBin(r#"use_set_keys_are_root_only_and_reserved"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A dotted spelling (`sources.image = "x"`) is the same site as an
            // array of tables. Unclassified, it slips through as "absent".
            name: r#"dotted-array-site-unclassified"#,
            path: r#"crates/agent-vm/src/config_schema.rs"#,
            old: r#"    value
        .as_table()
        .is_some_and(|table| table.contains_key(key))
        .then_some(0)
}"#,
            new: r#"    None
}"#,
            run: Run::AgentBin(r#"a_dotted_array_site_is_its_own_site"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // E3/E12: the affordance is selected by *route*, so an explicitly
            // launched `repo:shell` never inherits the project's defaults — its
            // exact host and port are its own.
            name: r#"sourced-shell-takes-the-defaults-over"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        self.bare_label.as_deref() == Some(SHELL_TOOL_NAME)
            && !matches!(self.tool.origin(), ToolOrigin::Source { .. })"#,
            new: r#"        self.tool.name() == SHELL_TOOL_NAME"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::the_effective_defaults_grant_exactly_the_shell_and_an_authored_direct_route"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // E6: only a directly selected tool's own requirement may stop a
            // launch. A grant that makes an inherited provider required turns a
            // missing helper login into a hard failure.
            name: r#"own-requirement-dropped"#,
            path: r#"crates/agent-vm/src/launch_target.rs"#,
            old: r#"                    required: tool.credential_providers(),"#,
            new: r#"                    required: ProviderSet::default(),"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::credentials::the_missing_credential_matrix_separates_own_from_inherited_on_both_routes"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749 V5: the conflict refusal is one list grammar shared with
        // `doctor`. Dropping the separator's spaces glues `"andsource repo"` and
        // `"home:pi"or"repo:pi"` into the sentence a user reads.
        Row {
            name: r#"conflict-clause-separator-glued"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        Some((last, rest)) => format!("{} {conjunction} {last}", rest.join(", ")),"#,
            new: r#"        Some((last, rest)) => format!("{}{conjunction}{last}", rest.join(", ")),"#,
            run: Run::AgentBin(r#"an_unqualified_conflict_names_both_candidates"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // ---- #749 fix round 2: provenance, not the name, decides (E6/G2) ---
        //
        // One rule, asked from three places: which names may stop a launch, and
        // who says so. Each row names the assertion that must die, and its
        // neighbour is the passing control in the checkout.
        Row {
            // The tool route's half: only the launched tool's own `credentials`
            // are selected. Calling every folded request selected makes an
            // inherited helper's absence fatal again on `shell`.
            name: r#"tool-request-provenance-widened"#,
            path: r#"crates/agent-vm/src/launch_target.rs"#,
            old: r#"                        let provenance = if own.contains(&service) {"#,
            new: r#"                        let provenance = if true || own.contains(&service) {"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::credentials::an_inherited_missing_yaml_service_continues_and_a_selected_one_fails"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // An unauthorized name on an inherited list leaves the helper
            // unavailable; only a selected one is the hard error it has always
            // been. Dropping the provenance check makes a default-provisioned
            // name nothing authorizes refuse the command.
            name: r#"inherited-unauthorized-name-made-fatal"#,
            path: r#"crates/agent-vm/src/credential_resolver.rs"#,
            old: r#"                let fatal = provenance.may_stop_launch() && policy == MissingCredentialPolicy::Fail;"#,
            new: r#"                let fatal = policy == MissingCredentialPolicy::Fail;"#,
            run: Run::AgentBin(r#"an_unauthorized_name_is_fatal_only_when_the_tool_selects_it"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The same gate for a *required* value that is missing: an inherited
            // `required: true` login is unavailable, not fatal.
            name: r#"inherited-requirement-made-fatal"#,
            path: r#"crates/agent-vm/src/credential_resolver.rs"#,
            old: r#"                (true, MissingCredentialPolicy::Fail) => (provenance.may_stop_launch(), false),"#,
            new: r#"                (true, MissingCredentialPolicy::Fail) => (true, false),"#,
            run: Run::AgentBin(
                r#"a_missing_required_login_is_fatal_only_when_the_tool_selects_it"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749: a pending source may declare any bare tool, so a bare verb is a
        // legitimate review. Filtering it out refuses the approval that would
        // make the verb dispatchable.
        Row {
            name: r#"pending-bare-verb-refused"#,
            path: r#"crates/agent-vm/src/cli.rs"#,
            old: r#"            let verb = crate::config::LaunchVerb::parse(name)?;"#,
            new: r#"            let verb = crate::config::LaunchVerb::parse(name)
                .filter(|verb| verb.alias().is_some())?;"#,
            run: Run::AgentBin(r#"pins_cmd::tests::a_pending_inert_source_may_supply_a_bare_verb"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749/E8: a declaration from a default user config whose verified read
        // failed still loads, and this verdict is the only thing refusing its
        // launch. Bypassing it launches from bytes the read refused.
        Row {
            name: r#"user-tool-launch-verdict-bypassed"#,
            path: r#"crates/agent-vm/src/cli.rs"#,
            old: r#"                    if let Some(trust) = entry.launch_trust() {"#,
            new: r#"                    if let Some(trust) = None::<&crate::config_authority::ReferenceTrust> {"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::an_unverified_user_configs_tool_cannot_launch"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #749 V1: the built-in `shell` fallback already registers that clap
        // name. Re-registering it as a hidden conflict verb aborts clap's debug
        // assertions for *every* command of a config with two `shell`
        // declarations, which is the ordinary configuration E3 requires to work.
        Row {
            name: r#"two-shell-conflict-verb-registered"#,
            path: r#"crates/agent-vm/src/cli.rs"#,
            old: r#"            for conflict in catalog.name_conflicts().iter().filter(|conflict| {
                !catalog
                    .as_slice()
                    .iter()
                    .any(|entry| entry.is_launched_as(conflict.name()))
            }) {"#,
            new: r#"            for conflict in catalog.name_conflicts().iter().filter(|_| true) {"#,
            run: Run::AgentBin(
                r#"config::tests::two_shell_declarations_leave_the_bare_route_to_the_fallback"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"default-tools-authority-operand-dropped"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if t.network { true } else { t.mounts || t.mount_sets || t.egress_sets || t.default_tools }"#,
            new: r#"if t.network { true } else { t.mounts || t.mount_sets || t.egress_sets }"#,
            run: Run::AgentBin(r#"default_tools_presence_requires_the_verified_read"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"default-tools-authority-operand-dropped-proof"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"    ensures r == (t.network || t.mounts || t.mount_sets || t.egress_sets || t.default_tools),"#,
            new: r#"    ensures r == (t.network || t.mounts || t.mount_sets || t.egress_sets),"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"default-tools-authority-operand-dropped-launch"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"if t.network { true } else { t.mounts || t.mount_sets || t.egress_sets || t.default_tools }"#,
            new: r#"if t.network { true } else { t.mounts || t.mount_sets || t.egress_sets }"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::authority::the_default_tools_trigger_is_verified_before_decoding"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"authorized-tool-egress-dropped"#,
            path: r#"crates/agent-vm/src/launch_target.rs"#,
            old: r#"                    tool_egress: entry.is_authorized_egress().then(|| ToolEgress {"#,
            new: r#"                    tool_egress: false.then(|| ToolEgress {"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::network::an_authorized_tool_grants_its_exact_hostnames"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"authorized-tool-port-widened"#,
            path: r#"crates/agent-vm/src/egress_reference.rs"#,
            old: r#"            let text = format!("tcp://{}:{}", request.name().as_str(), request.port());"#,
            new: r#"            let text = format!("tcp://{}", request.name().as_str());"#,
            run: Run::AgentBin(r#"expansion_is_port_pinned"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"authorized-tool-facets-dropped"#,
            path: r#"crates/agent-vm/src/launch_target.rs"#,
            old: r#"                    mounts: entry.mounts().clone(),"#,
            new: r#"                    mounts: crate::config_mounts::ResolvedMountList::empty(),"#,
            run: Run::AgentBin(r#"authorized_source_entry_lowers_every_own_and_closure_facet"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // -- #748: [[sources]] trust/allow adoption boundaries -----------------
        // Every row below keeps its replacement compiling: an `allow = false`
        // trusted source already holds the adoption token, so a leaked mount or
        // egress table reaches the launch plan instead of failing on "authority
        // was not measured".
        Row {
            name: r#"allow-false-mounts-adopted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    raw.mounts = None;
    raw.network = None;"#,
            new: r#"    raw.network = None;"#,
            run: Run::AgentBin(r#"allow_false_trusted_source_mounts_stay_inert"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"allow-false-network-adopted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    raw.mounts = None;
    raw.network = None;"#,
            new: r#"    raw.mounts = None;"#,
            run: Run::AgentBin(r#"allow_false_trusted_source_network_stays_inert"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"trusted-source-inside-checkout-accepted"#,
            path: r#"crates/agent-vm/src/project_config.rs"#,
            old: r#"        self.boundary_ids.contains(&dir_id)
            || self
                .boundary_roots
                .iter()
                .any(|boundary| cursor.starts_with(boundary))"#,
            new: r#"        let _ = (dir_id, cursor);
        false"#,
            run: Run::AgentBin(r#"trusted_source_inside_checkout_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"trusted-source-symlink-target-route-skipped"#,
            path: r#"crates/agent-vm/src/project_config.rs"#,
            old: r#"            check_trusted_symlink_target_against_boundary(path, boundary.as_ref())?;"#,
            new: r#"            let _ = (path, boundary.as_ref());"#,
            run: Run::AgentBin(r#"trusted_source_symlink_into_checkout_reports_route_refusal"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"trusted-source-verify-skipped"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"    match authority_refusal(reached, parent_dir, crate::host_paths::current_euid()) {"#,
            new: r#"    match {
        let _ = (reached, parent_dir, crate::host_paths::current_euid());
        None::<AuthorityRefusal>
    } {"#,
            run: Run::AgentBin(r#"trusted_source_group_writable_regular_file_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"untrusted-step-stat-open-disagreement-accepted"#,
            path: r#"crates/agent-vm/src/project_config.rs"#,
            old: r#"    if seen.identity != opened {
        return Err(UntrustedReadError::RootReplaced);
    }"#,
            new: r#"    let _ = (seen, opened);"#,
            run: Run::AgentBin(
                r#"a_double_swap_inside_one_step_is_refused_by_the_stat_then_open_agreement"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"untrusted-root-parent-rename-accepted"#,
            path: r#"crates/agent-vm/src/project_config.rs"#,
            old: r#"    if dir_change_stamp(fd)? != stamp {
        return Err(UntrustedReadError::RootReplaced);
    }"#,
            new: r#"    if false && dir_change_stamp(fd)? != stamp {
        return Err(UntrustedReadError::RootReplaced);
    }"#,
            run: Run::AgentBin(
                r#"a_swap_before_the_captured_root_step_is_refused_by_the_parent_change_stamp"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"pin-unapproved-allow-true-adopted"#,
            path: r#"crates/agent-vm/src/config_pins.rs"#,
            old: r#"        let key = PinRecordKey::source(path);
        let hash = ContentHash::of(bytes);
        if self.pins.is_none() {
            let project = self.project.as_ref().ok_or_else(|| {
                anyhow::anyhow!("internal: a trust = false source without a project config store")
            })?;
            self.pins = Some(LoadPins::read(project)?);
        }
        let pins = self.pins.as_ref().expect("the pin state was just loaded");
        #[cfg(test)]"#,
            new: r#"        let key = PinRecordKey::source(path);
        let hash = ContentHash::of(bytes);
        if self.pins.is_none() {
            let project = self.project.as_ref().ok_or_else(|| {
                anyhow::anyhow!("internal: a trust = false source without a project config store")
            })?;
            self.pins = Some(LoadPins::read(project)?);
        }
        {
            let pins = self.pins.as_mut().expect("the pin state was just loaded");
            let state = pins
                .current
                .records
                .entry(key.clone())
                .or_insert_with(|| KeyState {
                    active: hash,
                    approved: Vec::new(),
                });
            if !state.is_approved(&hash) {
                state.approved.push(Approval {
                    hash,
                    approved_ms: 0,
                    active_ms: 0,
                });
            }
        }
        let pins = self.pins.as_ref().expect("the pin state was just loaded");
        #[cfg(test)]"#,
            run: Run::AgentBin(r#"approved_untrusted_bytes_adopt_and_changed_bytes_do_not"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"pin-checkout-confinement-bypassed"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    let read = crate::project_config::read_untrusted_source_route(
        entry,
        route,
        boundary,
        MAX_CONFIG_FILE_BYTES,
    )
    .map_err(|error| untrusted_read_error(project, &RouteSubject::source(entry), route, error))?;
    budget.charge(entry.path(), read.bytes.len())?;
    check_not_self_source(Some(project), read.identity, entry)?;
    Ok(read)"#,
            new: r#"    let _ = (route, boundary);
    let read = crate::host_paths::read_bounded_regular_file_noting_symlink(
        entry.path(),
        MAX_CONFIG_FILE_BYTES,
    )
    .map_err(|error| {
        anyhow!(
            "config: {}: {error}",
            crate::one_line::quoted_path(entry.path())
        )
    })?;
    budget.charge(entry.path(), read.bytes().len())?;
    check_not_self_source(Some(project), read.identity(), entry)?;
    Ok(crate::project_config::UntrustedSourceRead {
        scope: crate::config_sources::SourceScope::Checkout,
        bytes: read.bytes().to_vec(),
        identity: read.identity(),
        parent: None,
        parent_identity: read.identity(),
    })"#,
            run: Run::AgentBin(
                r#"an_untrusted_checkout_escape_discloses_nothing_and_creates_no_store"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"pin-unapproved-allow-false-recorded"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    let read = read_untrusted_bytes(entry, project, route, boundary, budget)?;
    let path = entry.path();
    match approval.check_untrusted_source(project, entry, read.scope, &read.bytes)? {"#,
            new: r#"    let read = read_untrusted_bytes(entry, project, route, boundary, budget)?;
    let path = entry.path();
    if !entry.is_allowed() {
        let (text, _document) = parse_toml_table(path, &read.bytes)?;
        let mut raw = decode_raw_config(path, text)?;
        let inert = record_inert(&mut raw);
        let (report, contents) = build_tier(
            path,
            raw,
            TierAuthority::Source(None),
            FileTierKind::Source(entry.alias()),
            home,
            project_root,
            work,
        )?;
        return Ok(SourceReadOutcome::Approved {
            tier: report,
            contents,
            inert,
            pin: None,
            scope: Some(read.scope),
        });
    }
    match approval.check_untrusted_source(project, entry, read.scope, &read.bytes)? {"#,
            run: Run::AgentBin(r#"the_four_trust_allow_combinations_are_independent"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The observation's lock identity is the fence fix (1) added. A
            // mutant that drops the acquired-vs-observed comparison lets a
            // replaced `pins.lock` accept a review.
            name: r#"pin-lock-identity-unchecked"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"        if !observed_lock_matches(expected.state, Some(lock.identity)) {
            return Err(WriteError::IncarnationChanged);
        }"#,
            new: r#"        let _ = observed_lock_matches(expected.state, Some(lock.identity));"#,
            run: Run::AgentBin(r#"a_replaced_lock_inode_is_not_the_observed_lock"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863 C3: a pin-store route level that is not a directory (or a `projects`
            // link) is untrusted, as HEAD's two-descriptor open said. A mutant that
            // reports it as unreadable changes the sentence `config diff`, `config
            // approve` and a launch print.
            name: r#"pin-route-not-a-directory-relabelled"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"        InspectError::Call {
            errno: Errno::LOOP | Errno::NOTDIR,
            ..
        } => Problem::Untrusted(AuthorityRefusal::DirNotDirectory),"#,
            new: r#"        InspectError::Call {
            errno: Errno::LOOP | Errno::NOTDIR,
            ..
        } => {
            Problem::Unreadable("route".to_owned())
        }"#,
            run: Run::AgentBin(r#"pin_store_route_matches_the_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863 C9: the pin store's oversized-manifest probe is HEAD's 64-byte window
            // (first `"v"` anywhere), not the strict leading-key probe the other stores
            // use. A mutant that unifies them reads a manifest the window calls newer as
            // damage, which `config rm` may delete.
            name: r#"pins-oversized-probe-made-strict"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"probe: Probe::PinsWindow,"#,
            new: r#"probe: Probe::Strict { key: crate::authority_manifest::KEY_V },"#,
            run: Run::AgentBin(r#"an_oversized_manifest_with_a_later_v_in_the_window_is_newer"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739: removal compares the snapshot's raw bytes and identity, not
            // just the presence of a name. A mutant that accepts any live file
            // unlinks bytes the operator never reviewed.
            name: r#"project-writer-remove-stale-snapshot-accepted"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"fn snapshot_matches_raw(snapshot: &ConfigFileStateRaw, live: &ConfigFileStateRaw) -> bool {
    matches!("#,
            new: r#"fn snapshot_matches_raw(snapshot: &ConfigFileStateRaw, live: &ConfigFileStateRaw) -> bool {
    if true {
        return true;
    }
    matches!("#,
            run: Run::AgentBin(r#"removal_refuses_a_stale_snapshot_and_deletes_nothing"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739: the manifest unlink is the removal's destructive state change.
            // A mutant that finalizes the marker without it reports a removed store
            // whose approvals are still on disk.
            name: r#"pin-removal-manifest-kept"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"    if had_manifest {
        match rustix::fs::unlinkat(&dir.store_fd, OsStr::new(PINS_FILE), AtFlags::empty()) {
            Ok(()) => deleted_manifest = true,
            Err(Errno::NOENT) => {}"#,
            new: r#"    if had_manifest {
        match Ok::<(), Errno>(()) {
            Ok(()) => deleted_manifest = true,
            Err(Errno::NOENT) => {}"#,
            run: Run::AgentBin(
                r#"config_pins::tests::the_removal_marker_alone_revokes_approvals_that_are_still_on_disk"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 C1: the marker is the revocation. A mutant that reads a
            // `rotating` record with the previous manifest as a healthy store
            // leaves every approval usable while the removal claims to have
            // started, which is the defect both reviews found.
            name: r#"pin-removal-marker-readable"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"                } else if prev == Some(current) {
                    // Staged, not committed: the manifest still names the
                    // generation the rotation is replacing. This is not a
                    // readable store with a stale header; it is a change that
                    // was announced and never finished, so it fails closed.
                    Err(Problem::Damaged(Damage::InterruptedRotation))
                } else {"#,
            new: r#"                } else if prev == Some(current) {
                    Ok(current)
                } else {"#,
            run: Run::AgentBin(
                r#"config_pins::tests::the_removal_marker_alone_revokes_approvals_that_are_still_on_disk"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 finding 3: removal keeps `pins.lock`'s inode, so the store
            // generation is the only thing that can fence a review observed before
            // the removal. A mutant that drops the comparison lets that removal
            // delete state it no longer reviewed.
            name: r#"pin-removal-generation-fence-skipped"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"        if let PinObservation::Observed(expected) = observation
            && observed_generation_is_stale(
                expected,
                live_manifest.or_else(|| header.and_then(|header| header.generation())),
            )
        {
            return Err(WriteError::ResetConflict);
        }"#,
            new: r#"        if false
            && let PinObservation::Observed(expected) = observation
            && observed_generation_is_stale(
                expected,
                live_manifest.or_else(|| header.and_then(|header| header.generation())),
            )
        {
            return Err(WriteError::ResetConflict);
        }"#,
            run: Run::AgentBin(r#"removal_refuses_a_store_a_peer_reset_after_the_observation"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 finding 3: an absent manifest is still marked. A mutant that
            // treats it as "nothing to reset" skips the marker and the generation
            // advance, and a first-use review in flight records approvals after
            // `rm` succeeded.
            name: r#"pin-removal-absent-store-unfenced"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"        let manifest = dir.read_manifest_force(true)?;"#,
            new: r#"        let manifest = dir.read_manifest_force(true)?;
        if manifest.is_none() {
            return Ok(PinStart::NoStore);
        }"#,
            run: Run::AgentBin(
                r#"config_cmd::rm::tests::an_absent_manifest_is_still_fenced_by_rm"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 C1: the marker is written *before* the config it announces is
            // unlinked. A mutant that writes it after the unlink reopens the crash
            // window both reviews found: approvals readable with no config left to
            // justify them, and a retry that reports `Absent`.
            name: r#"pin-removal-marker-after-unlink"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        pin_steps.before_unlink(&held)?;
        rustix::fs::unlinkat(&store.fd, OsStr::new(CONFIG_FILE), AtFlags::empty()).map_err(
            |error| {
                anyhow!(
                    "config: {}: removing {CONFIG_FILE} failed ({error}); nothing was removed",
                    quoted_path(config),
                )
            },
        )?;"#,
            new: r#"        rustix::fs::unlinkat(&store.fd, OsStr::new(CONFIG_FILE), AtFlags::empty()).map_err(
            |error| {
                anyhow!(
                    "config: {}: removing {CONFIG_FILE} failed ({error}); nothing was removed",
                    quoted_path(config),
                )
            },
        )?;
        pin_steps.before_unlink(&held)?;"#,
            run: Run::AgentTest(
                r#"config_rm_crash"#,
                r#"a_crash_at_each_removal_state_change_leaves_the_announced_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 C1: a retried `config rm` that finds its marker and no config
            // must finish the removal. A mutant that reports `Absent` is the defect:
            // exit 0, "nothing was removed", approvals still staged.
            name: r#"pin-removal-retry-reports-absent"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"                if let Observation::Pending = observation {"#,
            new: r#"                if let Some(Observation::Pending) = None::<Observation> {"#,
            run: Run::AgentTest(
                r#"config_rm_crash"#,
                r#"a_crash_at_each_removal_state_change_leaves_the_announced_state"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #789 F3: the removal is complete once the marker is finalized, and a
            // kill inside the sweep leaves no marker to adopt. A mutant that reports
            // `Absent` there never sweeps the snapshot bytes the crash left, so the
            // state the finding describes survives every retry.
            name: r#"pin-removal-sweep-leftovers-unresumed"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"                Ok(ConfigAndPinsRemoval::Absent {
                    dir,
                    leftovers: pins.sweep_leftovers(),
                })"#,
            new: r#"                Ok(ConfigAndPinsRemoval::Absent {
                    dir,
                    leftovers: Ok(LeftoverSweep::Untouched),
                })"#,
            run: Run::AgentTest(
                r#"config_rm_crash"#,
                r#"a_kill_inside_the_sweep_is_swept_by_the_next_removal"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #789 F3: the sweep's bound may stop a pass short of the last name, and
            // that is not the removal failing. A mutant that turns a capped pass into
            // exit 1 reports a finished revocation as a failure and hands the
            // operator a manual step the next `config rm` performs.
            name: r#"pin-removal-sweep-bound-exits-one"#,
            path: r#"crates/agent-vm/src/config_cmd/rm.rs"#,
            old: r#"            write_sweep_report(&mut err, &dir, &swept)?;
            Ok(0)
        }
        ConfigAndPinsRemoval::RemovedWithPinCleanupWarning { dir, failure } => {"#,
            new: r#"            write_sweep_report(&mut err, &dir, &swept)?;
            if swept.complete() { Ok(0) } else { Ok(1) }
        }
        ConfigAndPinsRemoval::RemovedWithPinCleanupWarning { dir, failure } => {"#,
            run: Run::AgentTest(
                r#"config_rm_crash"#,
                r#"a_sweep_stopped_at_its_bound_is_resumed_instead_of_failing_the_removal"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #789 F3's second reporting defect: a removal the pass tried and could
            // not make is not a listing it could not read. A mutant that folds the
            // failed unlink into the read-error counter both miscounts the loss and
            // turns a completed walk into a pass that stopped — the two claims the
            // control asserts apart.
            name: r#"pin-removal-sweep-counts-a-failed-unlink-as-a-read-error"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"                Err(_) => pass.unlinks_failed += 1,"#,
            new: r#"                Err(_) => {
                    pass.read_errors += 1;
                    pass.stop = SweepStop::ReadFailed;
                }"#,
            run: Run::AgentBin(
                r#"a_leftover_sweep_separates_removals_from_failures_and_temporaries"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #789 F5: the seam failing is not the store failing. A mutant that maps
            // the gate's refusal back onto `Unreadable` reports a pin store nobody
            // read as unreadable, which is the false diagnosis the finding names.
            name: r#"pin-gate-failure-blames-the-store"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"crate::config_gate::Stage::Marked).map_err(|error| {
            WriteError::TestGate {
                stage: crate::config_gate::Stage::Marked.wire(),
                error: error.to_string(),
            }
        })?;"#,
            new: r#"crate::config_gate::Stage::Marked).map_err(|error| {
            WriteError::Unreadable(error.to_string())
        })?;"#,
            run: Run::AgentTest(
                r#"config_rm_crash"#,
                r#"a_gate_that_cannot_be_driven_names_the_test_seam_not_the_pin_store"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 finding 1: only the candidates the prompt returned may be
            // inserted. A mutant that falls back to the inspection's pending list
            // records and receipts a source the operator was never shown.
            name: r#"config-approve-unreviewed-candidate-recorded"#,
            path: r#"crates/agent-vm/src/pins_cmd.rs"#,
            old: r#"        approve.push(ApprovalCandidate {
            key: key.clone(),
            hash: *hash,
            bytes: source.candidate().to_vec(),
            activate: true,
        });
    }"#,
            new: r#"        approve.push(ApprovalCandidate {
            key: key.clone(),
            hash: *hash,
            bytes: source.candidate().to_vec(),
            activate: true,
        });
    }
    for pending in batch.pending {
        if !approve
            .iter()
            .any(|candidate| candidate.key == pending.key && candidate.hash == pending.hash)
        {
            approve.push(ApprovalCandidate {
                key: pending.key().clone(),
                hash: pending.hash,
                bytes: pending.candidate().to_vec(),
                activate: true,
            });
        }
    }"#,
            run: Run::AgentBin(r#"config_cmd::tests::the_commit_records_only_the_reviewed_set"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 finding 1: a candidate the prompt filtered as peer-approved is
            // a witness the commit re-verifies. A mutant that drops the witnesses
            // silently commits over an eviction the answer never covered.
            name: r#"config-approve-witness-fence-skipped"#,
            path: r#"crates/agent-vm/src/pins_cmd.rs"#,
            old: r#"        witness: reviewed.witnesses.clone(),"#,
            new: r#"        witness: Vec::new(),"#,
            run: Run::AgentBin(
                r#"config_cmd::tests::a_filtered_candidate_evicted_before_the_commit_refuses_and_writes_nothing"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 finding 1: the commit re-reads the project config revision it
            // reviewed, through the admitted store descriptor, once before any byte is
            // staged and once as the final check before the rename. A mutant that skips
            // it records approvals for a config the operator never saw.
            name: r#"config-approve-revision-fence-skipped"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"    match fence {
        Some(fence) => fence.verify_revision(dir),
        None => Ok(()),
    }"#,
            new: r#"    match fence {
        Some(_) => Ok(()),
        None => Ok(()),
    }"#,
            run: Run::AgentBin(
                r#"config_cmd::tests::a_project_config_replaced_during_the_review_refuses_and_writes_nothing"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863 B08: the revision fence compares the re-opened file's identity. A
            // mutant that skips it accepts a config replaced by a same-bytes copy (a new
            // inode), which the digest alone cannot see.
            name: r#"config-approve-revision-identity-unchecked"#,
            path: r#"crates/agent-vm/src/config_pins.rs"#,
            old: r#"        if opened.identity() != self.identity {"#,
            new: r#"        if false && opened.identity() != self.identity {"#,
            run: Run::AgentBin(
                r#"config_cmd::tests::a_reviewed_config_replaced_by_identical_bytes_refuses_and_writes_nothing"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863 B08: the revision fence compares the re-read bytes' digest. A mutant
            // that skips it accepts a config rewritten in place (same inode).
            name: r#"config-approve-revision-digest-unchecked"#,
            path: r#"crates/agent-vm/src/config_pins.rs"#,
            old: r#"        if ContentHash::of(&bytes) != self.digest {"#,
            new: r#"        if false && ContentHash::of(&bytes) != self.digest {"#,
            run: Run::AgentBin(
                r#"config_cmd::tests::a_project_config_replaced_during_the_review_refuses_and_writes_nothing"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 finding 1: a commit that records a review takes `config.lock`
            // (through `ProjectConfigStore`'s `ReviewFence`) before `pins.lock` and holds
            // both through the manifest rename, so no config writer can publish a
            // replacement between the revision check and the publication. A mutant that
            // drops the pair leaves that writer free in exactly the interval the review
            // found.
            name: r#"config-approve-config-lock-pair-dropped"#,
            path: r#"crates/agent-vm/src/config_pins/store.rs"#,
            old: r#"        let config_lock = match &fence {
            Some(fence) => Some(fence.acquire(&dir, lock_wait)?),
            None => None,
        };"#,
            new: r#"        let config_lock = match &fence {
            Some(fence) if false => Some(fence.acquire(&dir, lock_wait)?),
            None | Some(_) => None,
        };"#,
            run: Run::AgentTest(
                r#"config_rm_crash"#,
                r#"a_config_replaced_after_verification_refuses_and_records_no_approval"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 finding 5: the expectation kernel runs over every declared
            // source, not the flags the caller supplied. A mutant that iterates
            // the inspected subset accepts one of two pinned sources.
            name: r#"config-approve-expect-subset-accepted"#,
            path: r#"crates/agent-vm/src/config_cmd/approve.rs"#,
            old: r#"    for (alias, _key) in inspection.declared() {
        let wanted = expected.get(alias).copied();
        let actual = inspection.digest_of(alias);"#,
            new: r#"    for (alias, _key) in inspection
        .entries()
        .iter()
        .map(|entry| (entry.subject.alias(), &entry.key))
    {
        let wanted = expected.get(&alias).copied();
        let actual = inspection.digest_of(&alias);"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"approve_expect_requires_every_declared_pinned_source_exactly_once"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #739 C2: `show` renders the resolved allowance, not only the entries
            // the project wrote itself. A mutant that filters to direct entries
            // prints `allow_egress: none` for a project whose only grant is a set.
            name: r#"config-show-direct-allowance-filter"#,
            path: r#"crates/agent-vm/src/config_cmd/show.rs"#,
            old: r#"    let allowances: Vec<String> = network
        .allowances()
        .allowances()
        .map(ToString::to_string)
        .collect();"#,
            new: r#"    let allowances: Vec<String> = network
        .allowances()
        .allowances()
        .filter(|allowance| network.allowances().entry_origin(allowance).direct)
        .map(ToString::to_string)
        .collect();"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"show_renders_every_grant_of_a_set_that_expands_past_doctors_bound"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // ADR-0073: a captured project config load measures the store descriptor's authority after the open (#863).
            //
            // F-3: this row grades the captured load only, through `verify_project_at`, which now
            // delegates to `verify_measured_project`. The test-only uncaptured tier
            // (`read_unchecked_pathname`) still verifies through the pathname `verify_project`, which
            // this row leaves ungraded; the row keeps its name because the gate selects it by name.
            name: r#"project-config-verify-skipped"#,
            path: r#"crates/agent-vm/src/config_authority.rs"#,
            old: r#"    let measured = measure_facts_at(parent, final_component);
    verify_measured_project(path, measured, final_component)"#,
            new: r#"    verify_measured_project(path, Ok(()), final_component)"#,
            run: Run::AgentBin(r#"unsafe_project_config_mounts_and_network_are_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863 C3: the descriptor walk reports a `projects` symbolic link in HEAD's
            // own words. A mutant that maps it to the generic open failure changes a
            // diagnostic the route table pins.
            name: r#"config-load-projects-symlink-relabelled"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"=> R::ProjectsSymlink,"#,
            new: r#"=> R::ProjectsOpen { projects, errno: rustix::io::Errno::LOOP },"#,
            run: Run::AgentBin(r#"project_config_load_matches_the_route_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"sources-count-bound-removed"#,
            path: r#"crates/agent-vm/src/config_sources.rs"#,
            old: r#"        if items.len() > MAX_DECLARED_SOURCES {"#,
            new: r#"        if false {"#,
            run: Run::AgentBin(r#"more_sources_than_the_bound_refuse_the_load"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"sources-duplicate-lookup-ignored"#,
            path: r#"crates/agent-vm/src/config_sources.rs"#,
            old: r#"        if let Some(first) = self.aliases.get(&entry.alias) {"#,
            new: r#"        if let Some(first) = None::<&usize> {"#,
            run: Run::AgentBin(r#"a_duplicate_at_the_end_of_a_maximal_list_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"sources-byte-budget-ignored"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        let Some(remaining) = self.remaining.checked_sub(bytes as u64) else {
            return Err(anyhow!(
                "config: {}: the declared sources read more than {MAX_SOURCE_BYTES_TOTAL} bytes in \
                 total; remove the sources agent-vm does not use, or the parts of them no launch \
                 needs",
                crate::one_line::quoted_path(path)
            ));
        };"#,
            new: r#"        let remaining = self.remaining.saturating_sub(bytes as u64);
        let _ = path;"#,
            run: Run::AgentBin(r#"the_declared_sources_share_one_byte_budget"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"cross-project-trusted-source-symlink-skipped"#,
            path: r#"crates/agent-vm/src/protected_config_dir.rs"#,
            old: r#"    let mut dir = match resolve(&parent, Walk::Authority) {"#,
            new: r#"    let mut dir = match Err::<Resolution, anyhow::Error>(anyhow::anyhow!("mutant")) {"#,
            run: Run::AgentBin(
                r#"a_writable_bind_over_another_projects_symlinked_trusted_source_is_refused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #737's project config writer, graded on the writer's own API: every
        // property below is observable there without a registry, a clock or the
        // CLI, and a CLI control would let a loader refusal mask the mutation.
        Row {
            // A descriptor keeps naming the inode it was opened on after that name
            // moves, so the canonical-spelling tie is the only thing that notices a
            // route directory replaced between opening and use.
            name: r#"project-writer-route-identity-skipped"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"    if (measured.dev(), measured.ino()) != level.facts.identity() {"#,
            new: r#"    if false && (measured.dev(), measured.ino()) != level.facts.identity() {"#,
            run: Run::AgentBin(r#"a_route_directory_replaced_after_it_was_opened_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // ADR-0073: `projects/` and `projects/<id>/` are opened O_NOFOLLOW. A
            // mutant that follows the store link reads and writes through it.
            name: r#"project-writer-store-link-followed"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        flags |= OFlags::NOFOLLOW;"#,
            new: r#"        flags |= OFlags::empty();"#,
            run: Run::AgentBin(r#"a_symlinked_store_directory_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // ADR-0040 keeps a stable dotfile alias outside the checkout and refuses
            // one inside it. Without the route check the walk creates the store in
            // the checkout through its own `.config`.
            name: r#"project-writer-checkout-alias-accepted"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"    if crate::project_config::resolves_inside_project(&canonical, Some(&level.path), root) {"#,
            new: r#"    if false && crate::project_config::resolves_inside_project(&canonical, Some(&level.path), root) {"#,
            run: Run::AgentBin(r#"a_checkout_alias_route_is_refused_before_anything_is_created"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A rename into a writable directory would succeed over a `0400` file,
            // which is why the owner-write refusal exists: without it the user's own
            // read-only bytes are replaced.
            name: r#"project-writer-readonly-config-written"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        if require_writable && crate::config_authority::raw_mode_u32(facts.mode) & 0o200 == 0 {"#,
            new: r#"        if false && require_writable && crate::config_authority::raw_mode_u32(facts.mode) & 0o200 == 0 {"#,
            run: Run::AgentBin(r#"a_read_only_config_is_refused_on_the_read_and_at_publish"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // ADR-0040 on the writer's descriptor: a group-writable, multi-link or
            // foreign-owned file is never read as ours. `measure_facts`-only
            // mutations leave this check in place, so the row targets the writer's
            // own call to the shared kernel, on a `0620` file in a `0700` directory.
            name: r#"project-writer-verify-skipped"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        crate::config_authority::verify_project_file_at(
            store.dir_facts(),
            &FinalComponent::Regular(facts),
        )
        .map_err(|refusal| crate::config::project_tier_error(config, &refusal))?;"#,
            new: r#"        let _ = crate::config_authority::verify_project_file_at(
            store.dir_facts(),
            &FinalComponent::Regular(facts),
        );"#,
            run: Run::AgentBin(r#"an_untrusted_config_is_refused_without_being_read_or_replaced"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // ADR-0078 D4 rejects `DocumentMut`'s round trip because it normalises
            // EOLs. The mutation clobbers the delivery of an already correct splice
            // (the root image is still the new reference), so the semantic check
            // passes and only the exact-byte assertion can notice.
            name: r#"project-writer-crlf-normalised"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"    check_rendered(&bytes, reference)?;"#,
            new: r#"    let bytes = String::from_utf8_lossy(&bytes).replace("\r\n", "\n").into_bytes();
    check_rendered(&bytes, reference)?;"#,
            run: Run::AgentBin(r#"crlf_and_mixed_line_endings_are_never_normalised"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The inserted assignment must stay in the root prelude, above the
            // comment block that introduces the next table (D4). A scan that goes
            // straight to the header line publishes the note inside the wrong place:
            // still a root key, so only the expected bytes refuse it.
            name: r#"project-writer-table-note-clobbered"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"            return if block_start == header_line {
                header_line
            } else {
                previous
            };"#,
            new: r#"            return header_line;"#,
            run: Run::AgentBin(r#"a_file_heading_and_a_table_note_keep_their_places"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The no-op is decided here, at the writer, because the planner's
            // `Unchanged` alone does not stop a rename: handed the live bytes, a
            // save that publishes them replaces the inode, mode and mtime anyway.
            name: r#"project-writer-unchanged-renames"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        if let ConfigFileState::Present { identity, bytes } = &live
            && bytes.as_bytes() == new_bytes
        {"#,
            new: r#"        if let ConfigFileState::Present { identity, bytes } = &live
            && false
            && bytes.as_bytes() == new_bytes
        {"#,
            run: Run::AgentBin(r#"a_save_of_the_live_bytes_publishes_nothing"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // ADR-0078 D1: a stale base is refused on its identity *or* its bytes.
            // Weakening the comparison to a conjunction publishes over a file a peer
            // changed in place.
            name: r#"project-writer-stale-save-accepted"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"            ) => identity != live_identity || bytes != live_bytes,"#,
            new: r#"            ) => identity != live_identity && bytes != live_bytes,"#,
            run: Run::AgentBin(r#"a_stale_save_is_refused_when_the_bytes_changed"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The last check before the rename. Both halves are removed together: a
            // displaced store also fails the destination-name comparison, so removing
            // only one leaves the save refused as `Stale` and nothing is published.
            name: r#"project-writer-pre-rename-check-skipped"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"            let parent = match verify_anchored(&walk, &steps, &locked, euid) {
                Ok(parent) => parent,
                Err(conflict) => {
                    veto.set(Some(conflict));
                    return Err(anyhow!(
                        "config: {}: {}",
                        quoted_path(config),
                        conflict.reason(),
                    ));
                }
            };
            match final_name_matches(parent, store, &live, config)? {
                true => Ok(()),
                false => {
                    veto.set(Some(ConfigConflict::Stale));
                    Err(anyhow!(
                        "config: {}: {}",
                        quoted_path(config),
                        ConfigConflict::Stale.reason(),
                    ))
                }
            }"#,
            new: r#"            Ok(())"#,
            run: Run::AgentBin(r#"a_pre_rename_veto_from_a_displaced_store_leaves_the_old_bytes"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A descriptor keeps naming the inode it was opened on after that name
            // moves, so a `projects/` replaced after the walk leaves every held
            // relationship true inside a detached tree. Only stating each admitted
            // name again from the descriptor above it can notice the move.
            name: r#"project-writer-ancestor-fence-skipped"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"            || entry_identity(&entry) != identity"#,
            new: r#"            || false && entry_identity(&entry) != identity"#,
            run: Run::AgentBin(
                r#"a_moved_projects_directory_before_the_rename_is_a_displaced_refusal"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D8's boundary must be re-applied, not remembered: a `chmod` between
            // the under-lock read and the rename keeps identity, link count and
            // size, so only measuring owner and mode again refuses the replacement.
            name: r#"project-writer-late-authority-accepted"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"    if crate::config_authority::verify_project_file_at(parent, &FinalComponent::Regular(facts))
        .is_err()
    {"#,
            new: r#"    if false
        && crate::config_authority::verify_project_file_at(
            parent,
            &FinalComponent::Regular(facts),
        )
        .is_err()
    {"#,
            run: Run::AgentBin(
                r#"a_config_made_group_writable_before_the_rename_is_a_stale_refusal"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D2: an `ENOENT` from a link-following open is a missing *name* or a
            // missing *target*. Only the first is a slot a save may create; the second
            // is a dangling alias, and the `mkdirat` that follows the old reading
            // reports it as `EEXIST` after acquisition instead.
            name: r#"project-writer-dangling-route-name-created"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"            classify_missing_child(parent, step, config)"#,
            new: r#"            Ok(None)"#,
            run: Run::AgentBin(r#"a_dangling_dotfile_alias_is_refused_rather_than_created_over"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D2: an admitted alias is only as good as the directories above it. A
            // leaf this user owns under a parent others may write is a route another
            // process can replace, which is the reader's own refusal.
            name: r#"project-writer-alias-ancestry-unchecked"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"    if canonical != level.path {"#,
            new: r#"    if false && canonical != level.path {"#,
            run: Run::AgentBin(
                r#"a_dotfile_alias_inside_an_ancestry_another_user_controls_is_refused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D2: "inside the active project" is the identity this command captured,
            // not a spelling. A root replaced after the capture makes every route
            // answer below it describe a directory nothing measured.
            name: r#"project-writer-captured-root-identity-unchecked"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"    if !crate::project_config::captured_root_is_live(root, root_id) {"#,
            new: r#"    if false && !crate::project_config::captured_root_is_live(root, root_id) {"#,
            run: Run::AgentBin(r#"a_project_root_replaced_after_the_capture_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // ADR-0086 / #863: a refused approval walk is classified by the typed
            // `RouteKind` the writer attaches, never by its prose. A mutant that drops
            // the authority kind reports an untrusted `projects/` as an I/O failure.
            name: r#"github-approve-authority-kind-dropped"#,
            path: r#"crates/agent-vm/src/github_repos/store.rs"#,
            old: r#"Some(RouteKind::Authority(refusal)) => WriteError::Untrusted(refusal),"#,
            new: r#"Some(RouteKind::Authority(_)) => WriteError::Unreadable(error_line(error)),"#,
            run: Run::AgentBin(r#"github_store_route_matches_the_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D2: a umask that masks the owner's own read or search bit is repaired on
            // the name through the parent descriptor, before the entry is opened. A
            // repair that re-applies the masked mode repairs nothing.
            name: r#"project-writer-masked-creation-mode-kept"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"    rustix::fs::chmodat(&parent.fd, &step.name, DIR_MODE, AtFlags::empty())"#,
            new: r#"    rustix::fs::chmodat(&parent.fd, &step.name, create_mode, AtFlags::empty())"#,
            run: Run::AgentBin(
                r#"an_unopenable_creation_mode_is_repaired_before_the_entry_is_opened"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D4: the backward comment scan is bounded by the end of the last root
            // value. Unbounded, a `#` that *begins a line inside* a multiline string is
            // read as a comment and the assignment is spliced into the value.
            name: r#"project-writer-root-value-scan-unbounded"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        if previous < root_values_end {"#,
            new: r#"        if false && previous < root_values_end {"#,
            run: Run::AgentBin(
                r#"a_multiline_root_value_ending_on_a_comment_looking_line_is_not_a_note"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D4: an existing zero-byte file keeps its missing final newline. The
            // absent-file seed is the only case that adds one.
            name: r#"project-writer-empty-file-gains-newline"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        let bytes = assignment.into_bytes();"#,
            new: r#"        let bytes = format!("{assignment}\n").into_bytes();"#,
            run: Run::AgentBin(r#"an_empty_file_gets_only_the_assignment_and_no_final_newline"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D8/B6: growth below the reader's ceiling is still a change. The read
            // length must equal the size the descriptor had when it was opened and the
            // size it has now, not merely stay under the cap.
            name: r#"project-writer-growth-below-cap-accepted"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"        if size_now != Some(measured_size) || bytes.len() as u64 != measured_size {"#,
            new: r#"        if size_now.is_some()
            && false
            && (size_now != Some(measured_size) || bytes.len() as u64 != measured_size)
        {"#,
            run: Run::AgentBin(r#"a_config_that_grows_below_the_cap_is_refused"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // `image set-default` itself: two properties that only the command can show
        // -- the post-acquisition approval conflict (D3) and the `<alias>:image`
        // argument refusal (D8). Both run against the fixture registry on loopback
        // with an isolated `$HOME`; neither reaches the network or a live registry.
        Row {
            // D3 and D7: the approval lookup happens after acquisition and before
            // the write, and it writes no approval. Without it the command saves a
            // reference whose next launch would consume the approved content.
            name: r#"set-default-post-acquire-pin-recheck-skipped"#,
            path: r#"crates/agent-vm/src/image_pin/project_default.rs"#,
            old: r#"    if let Some(existing) = authority.lookup(&key)?
        && existing.digest != *prepared.image().acquired_digest()
    {"#,
            new: r#"    if let Some(existing) = authority.lookup(&key)?
        && false
        && existing.digest != *prepared.image().acquired_digest()
    {"#,
            run: Run::AgentTest(
                r#"default_image_upgrade"#,
                r#"a_tag_approved_at_another_digest_refuses_and_writes_nothing"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D1: the no-op takes the same compare-and-publish as an edit, so
            // `Unchanged` means the snapshot was found live under the lock. Letting
            // the planner's `Unchanged` answer the command directly prints success
            // over a file a peer already replaced.
            name: r#"set-default-unchanged-path-skips-cas"#,
            path: r#"crates/agent-vm/src/upgrade.rs"#,
            old: r#"    store.save(snapshot, bytes)
}"#,
            new: r#"    if plan.bytes().is_none() {
        return Ok(ConfigSave::Unchanged(
            snapshot
                .revision()
                .expect("an unchanged plan has a measured revision"),
        ));
    }
    store.save(snapshot, bytes)
}"#,
            run: Run::AgentBin(
                r#"an_unchanged_plan_still_compares_and_publishes_against_a_live_snapshot"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // D8: `<alias>:image` is a source delegation in a project config, so this
            // command refuses it with its own value-free advice instead of the OCI
            // grammar's. A generic refusal keeps the exit status and loses the reason.
            name: r#"set-default-source-delegation-generic-refusal"#,
            path: r#"crates/agent-vm/src/upgrade.rs"#,
            old: r#"        if is_source_delegation(raw) {
            return Err(SOURCE_DELEGATION_REASON);
        }"#,
            new: r#"        if is_source_delegation(raw) {
            return Err(INVALID_REFERENCE_REASON);
        }"#,
            run: Run::AgentTest(
                r#"default_image_upgrade"#,
                r#"an_alias_shaped_image_argument_is_a_usage_error_with_advice"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #789 F4: a pending removal is read before the image is acquired, and the
            // read is what refuses. This mutant still reads it and drops the refusal,
            // so the marker's verdict is left to the under-lock check, which
            // acquisition's registry failure reaches first: the suite's loopback
            // registry sees a request for a reference nothing can resolve, and the
            // operator is told a ref could not be pulled rather than that every
            // approval in the store is unreadable.
            name: r#"set-default-pending-marker-check-ignored"#,
            path: r#"crates/agent-vm/src/upgrade.rs"#,
            old: r#"    if store.removal_pending()? {
        bail!(
            "config: {}: {}",
            crate::one_line::path(store.config_path()),
            ConfigConflict::RemovalPending.reason()
        );
    }"#,
            new: r#"    let _ = store.removal_pending()?;"#,
            run: Run::AgentTest(
                r#"default_image_upgrade"#,
                r#"a_pending_removal_is_reported_before_the_image_is_acquired"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // ------------------------------------------------------------------
        // #738 P1: the `set:[ALIAS:]NAME` grammar, the bare-word migration, the
        // project-relative host grammar, the same-file reference policy, and the
        // two `use_*` keys. Every row's mutation must compile, its control must
        // pass unmutated, and the named assertion must fail for the intended
        // reason.
        // ------------------------------------------------------------------
        Row {
            // G1: the bare word is a refusal, not the set it used to be. Reading it
            // as a set makes the same text a lookup again, and the migration
            // sentence disappears.
            name: r#"bare-mount-word-read-as-set"#,
            path: r#"crates/agent-vm/src/config_mounts.rs"#,
            old: r#"    } else if f.name_spelling {
        SelectorKind::BareWord"#,
            new: r#"    } else if f.name_spelling {
        SelectorKind::Set"#,
            run: Run::AgentBin(
                r#"config_mounts::tests::a_bare_mount_word_is_refused_with_the_migration"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"bare-mount-word-read-as-set-proof"#,
            path: r#"crates/agent-vm/src/config_mounts.rs"#,
            old: r#"    } else if f.name_spelling {
        SelectorKind::BareWord"#,
            new: r#"    } else if f.name_spelling {
        SelectorKind::Set"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            // G12: an absolute or `~/` host is never project-expanded. Classifying
            // it as a set would turn every `/abs:...` back into a lookup.
            name: r#"absolute-host-reclassified-as-set"#,
            path: r#"crates/agent-vm/src/config_mounts.rs"#,
            old: r#"    if f.absolute_or_home {
        SelectorKind::Path
    } else if f.set_claim {
        SelectorKind::Set"#,
            new: r#"    if f.set_claim {
        SelectorKind::Set
    } else if f.absolute_or_home {
        SelectorKind::Path"#,
            run: Run::AgentBin(
                r#"config_mounts::sets::tests::selector_classification_matches_the_table"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"absolute-host-reclassified-as-set-proof"#,
            path: r#"crates/agent-vm/src/config_mounts.rs"#,
            old: r#"    if f.absolute_or_home {
        SelectorKind::Path
    } else if f.set_claim {
        SelectorKind::Set"#,
            new: r#"    if f.set_claim {
        SelectorKind::Set
    } else if f.absolute_or_home {
        SelectorKind::Path"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            // G9: exactly one interior colon is a qualified lookup. Loosening the
            // count re-admits `set:a:b:c` as alias `a` + name `b:c`'s prefix.
            name: r#"reference-shape-two-colons-qualified"#,
            path: r#"crates/agent-vm/src/config_sets/reference.rs"#,
            old: r#"    if colons == 1 {
        let Some(colon) = crate::egress_grammar::first_byte(body, 0x3au8) else {"#,
            new: r#"    if colons >= 1 {
        let Some(colon) = crate::egress_grammar::first_byte(body, 0x3au8) else {"#,
            run: Run::AgentBin(
                r#"config_sets::reference::tests::reference_shape_matches_the_table"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"reference-shape-two-colons-qualified-proof"#,
            path: r#"crates/agent-vm/src/config_sets/reference.rs"#,
            old: r#"    if colons == 1 {
        let Some(colon) = crate::egress_grammar::first_byte(body, 0x3au8) else {"#,
            new: r#"    if colons >= 1 {
        let Some(colon) = crate::egress_grammar::first_byte(body, 0x3au8) else {"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            // AC2/G12: `./` and `a/b` are project-relative, not refusals. Refusing
            // them silently un-does the feature.
            name: r#"project-relative-host-refused"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    else if e == ConfigExpansion::HomeAndProject && bytes.len() >= 1
        && bytes[0] != 0x7e && bytes[0] != 0x24
        && (bytes[0] == 0x2e || contains_slash_bytes(bytes)) { PathSpelling::ExpandProject }
"#,
            new: r#""#,
            run: Run::AgentBin(
                r#"config_mounts::tests::relative_host_paths_expand_against_the_captured_project"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"project-relative-host-refused-proof"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    else if e == ConfigExpansion::HomeAndProject && bytes.len() >= 1
        && bytes[0] != 0x7e && bytes[0] != 0x24
        && (bytes[0] == 0x2e || contains_slash_bytes(bytes)) { PathSpelling::ExpandProject }
"#,
            new: r#""#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            // The captured checkout, never `$HOME`: a relative spelling resolved
            // against the home directory names a directory nobody declared.
            name: r#"project-relative-expanded-against-home"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"        PathSpelling::ExpandProject => match syntax.project() {
            Some(project) => expand_project(project, &host_s),"#,
            new: r#"        PathSpelling::ExpandProject => match syntax.project() {
            Some(project) => expand_project(syntax.home().unwrap_or(project), &host_s),"#,
            run: Run::AgentBin(r#"config::tests::project_relative_mounts_expand_in_every_tier"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // G6/G12: the guest grammar has no project arm. Handing the *config*
            // grammar to the guest branch expands `./g` against the checkout,
            // which is the one thing the guest path must never do.
            name: r#"dot-guest-project-expanded"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"            GuestSpelling::Literal | GuestSpelling::Refused => seg.to_string(),"#,
            new: r#"            GuestSpelling::Literal => seg.to_string(),
            GuestSpelling::Refused => match syntax.project() {
                Some(project) => expand_project(project, &seg),
                None => seg.to_string(),
            },"#,
            run: Run::AgentBin(r#"a_dot_guest_is_never_project_expanded"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"dot-guest-project-expanded-proof"#,
            path: r#"crates/agent-vm/src/mount.rs"#,
            old: r#"    if bytes.len() >= 1 && bytes[0] == 0x2f { GuestSpelling::Literal }
    else if g == GuestExpansion::Home"#,
            new: r#"    if bytes.len() >= 1 && (bytes[0] == 0x2f || bytes[0] == 0x2e) { GuestSpelling::Literal }
    else if g == GuestExpansion::Home"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"sourced-qualified-mount-reference-accepted"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"ReferenceFailure::QualifiedInSource"#,
            new: r#"ReferenceFailure::UnknownLocal"#,
            run: Run::AgentBin(
                r#"config::tests::a_sourced_file_refuses_every_qualified_set_reference"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"sourced-qualified-egress-reference-accepted"#,
            path: r#"crates/agent-vm/src/egress_reference.rs"#,
            old: r#"if written.is_qualified()
                && policy == crate::config_sets::reference::ReferencePolicy::SameFile
            {"#,
            new: r#"if false {"#,
            run: Run::AgentBin(
                r#"config::tests::a_sourced_file_refuses_every_qualified_set_reference"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // `use_mounts`/`use_egress` are the project's own. Disabling the guard
            // accepts both keys in every sourced file.
            name: r#"use-sets-sourced-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if !matches!(kind, FileTierKind::Project) {
        return Err(use_sets_refusal(path, key));
    }"#,
            new: r#"    if false {
        return Err(use_sets_refusal(path, key));
    }"#,
            run: Run::AgentBin(r#"config::tests::use_mounts_and_use_egress_are_project_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The built-in (compiled-in) catalog may not settle a lookup either;
            // its own guard is separate from the sourced-file one.
            name: r#"use-egress-builtin-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if raw.use_egress.is_some() {
        return Err(use_sets_refusal(path, SetKey::Egress));
    }"#,
            new: r#"    if false {
        return Err(use_sets_refusal(path, SetKey::Egress));
    }"#,
            run: Run::AgentBin(r#"config::tests::use_mounts_and_use_egress_are_project_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"use-mounts-builtin-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"    if raw.use_mounts.is_some() {
        return Err(use_sets_refusal(path, SetKey::Mounts));
    }"#,
            new: r#"    if false {
        return Err(use_sets_refusal(path, SetKey::Mounts));
    }"#,
            run: Run::AgentBin(r#"config::tests::use_mounts_and_use_egress_are_project_only"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Two entries that target one name settle nothing, so they are refused.
            name: r#"use-set-duplicate-target-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        if let Some(first) = choices.iter().position(|chosen| chosen.name == name) {"#,
            new: r#"        if let Some(first) = None::<usize> {"#,
            run: Run::AgentBin(
                r#"config::tests::use_set_entries_are_qualified_unique_and_declared"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A6: a *compiling* missing-target skip. The choice must name a set its
            // source declares; skipping the check loads a stale choice silently.
            name: r#"use-set-stale-choice-accepted"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"        if holder.is_some_and(|holder| holder.table.declares(&choice.name)) {
            return Ok(());
        }"#,
            new: r#"        if holder.is_some() {
            return Ok(());
        }"#,
            run: Run::AgentBin(
                r#"config::tests::every_use_set_choice_is_validated_without_a_consumer"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A choice no reference consumes is still a choice the project wrote, so
            // the walk is unconditional.
            name: r#"unused-use-set-choice-skipped"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"        for choice in &scope.choices {
            scope.validate_choice(choice)?;
        }"#,
            new: r#"        for choice in scope.choices.iter().filter(|_| false) {
            scope.validate_choice(choice)?;
        }"#,
            run: Run::AgentBin(
                r#"config::tests::every_use_set_choice_is_validated_without_a_consumer"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Root-only placement is the reader's policy list.
            name: r#"use-set-misplaced-accepted"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"const ROOT_ONLY_KEYS: [&str; 5] = [
    "default_tools",
    "dockerfile",
    "use_egress",
    "use_mounts",
    "use_tools",
];"#,
            new: r#"const ROOT_ONLY_KEYS: [&str; 4] = [
    "default_tools",
    "dockerfile",
    "use_egress",
    "use_tools",
];"#,
            run: Run::AgentBin(r#"config::tests::use_set_keys_are_root_only_and_reserved"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The default-user alias is derived from the reads. Hardcoding `home`
            // makes a renamed default file answer to an alias the project never
            // declared, and its own alias unreachable (#738 B1.3).
            name: r#"default-user-alias-hardcoded"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        reads
            .iter()
            .find(|read| read.is_default_user)
            .map(|read| read.alias.clone()),"#,
            new: r#"        reads
            .iter()
            .find(|read| read.is_default_user)
            .map(|_| crate::config_sources::SourceAlias::home()),"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::mounts::a_renamed_default_user_config_answers_to_its_own_alias"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // ---- #738 P2: one resolver, captured verdicts, late binding ----
        // The kernel's four decisions, each skipped in turn. Every one of them
        // also breaks the `ensures`, so the `-proof` twin and the table test are
        // two independent kills of the same defect.
        Row {
            name: r#"set-resolution-project-local-skipped"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"    if f.project_declares {
        return Resolution::ProjectLocal;
    }"#,
            new: r#"    if false {
        return Resolution::ProjectLocal;
    }"#,
            run: Run::AgentBin(r#"config_sets::scope::tests::resolution_matches_the_table"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"set-resolution-project-local-skipped-proof"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"    if f.project_declares {
        return Resolution::ProjectLocal;
    }"#,
            new: r#"    if false {
        return Resolution::ProjectLocal;
    }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"set-resolution-use-choice-ignored"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"    if f.chosen {
        return Resolution::Chosen;
    }"#,
            new: r#"    if false {
        return Resolution::Chosen;
    }"#,
            run: Run::AgentBin(
                r#"config_sets::scope::tests::a_choice_settles_two_holders_and_is_validated_unused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"set-resolution-use-choice-ignored-proof"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"    if f.chosen {
        return Resolution::Chosen;
    }"#,
            new: r#"    if false {
        return Resolution::Chosen;
    }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        Row {
            name: r#"set-resolution-conflict-picks-first"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"    if f.others == 1 {
        return Resolution::Unique;
    }"#,
            new: r#"    if f.others >= 1 {
        return Resolution::Unique;
    }"#,
            run: Run::AgentBin(
                r#"config_sets::scope::tests::a_choice_settles_two_holders_and_is_validated_unused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"set-resolution-conflict-picks-first-proof"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"    if f.others == 1 {
        return Resolution::Unique;
    }"#,
            new: r#"    if f.others >= 1 {
        return Resolution::Unique;
    }"#,
            run: Run::Proof,
            markers: &[r#"verification results::"#],
            anchors: 1,
        },
        // G9: a qualified reference never reaches the local/bare path, so an
        // unknown name in the named holder is a refusal, not a fallback.
        Row {
            name: r#"set-resolution-qualified-falls-back"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"        if facts.qualified {
            let alias = reference"#,
            new: r#"        if facts.qualified && facts.alias_declares {
            let alias = reference"#,
            run: Run::AgentBin(
                r#"config_sets::scope::tests::a_qualified_reference_never_falls_back"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // G10: identity is `(resolved file, exact name)`, so dropping the file
        // folds two holders' same-named sets into one row.
        Row {
            name: r#"egress-reference-identity-drops-file"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"        Self {
            file: Arc::from(file),
            name: Arc::from(name),
        }"#,
            new: r#"        Self {
            file: Arc::from(Path::new("")),
            name: Arc::from(name),
        }"#,
            run: Run::AgentBin(
                r#"egress_reference::tests::bare_and_qualified_spellings_of_one_set_fold"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // G10: keying on the *spelling* rather than the identity leaves two rows
        // for one set, so the allowance is granted twice and the second spelling
        // renders.
        Row {
            name: r#"egress-reference-identity-compares-spelling"#,
            path: r#"crates/agent-vm/src/egress_reference.rs"#,
            old: r#"identity: named.identity,"#,
            new: r#"identity: crate::config_sets::scope::SetIdentity::new(
                        named.identity.file(),
                        &reference.to_string(),
                    ),"#,
            run: Run::AgentBin(
                r#"egress_reference::tests::bare_and_qualified_spellings_of_one_set_fold"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // D4/G9: an unverified default user file answers with its verdict instead
        // of the sets it does not declare.
        Row {
            name: r#"unverified-home-reference-unknown"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"            let holder = self.holder(alias);
            if let Some(holder) = holder {
                holder
                    .gate
                    .require()
                    .map_err(|refusal| SetScopeError::Untrusted {
                        file: declared.path.clone(),
                        refusal,
                    })?;
            }"#,
            new: r#"            let holder = self.holder(alias);
            if let Some(holder) = holder {
                let _ = &holder.gate;
            }"#,
            run: Run::AgentBin(
                r#"config::tests::an_unverified_user_config_refuses_a_qualified_reference_before_its_contents"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // G9/A1: the qualified path reads the named holder's table *before* its
        // verdict. The refusal then says "declares no set" about a file nobody has
        // been allowed to read.
        Row {
            name: r#"qualified-holder-verdict-skipped"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"            let holder = self.holder(alias);
            if let Some(holder) = holder {
                holder
                    .gate
                    .require()
                    .map_err(|refusal| SetScopeError::Untrusted {
                        file: declared.path.clone(),
                        refusal,
                    })?;
            }"#,
            new: r#"            let holder = self.holder(alias);
            if holder.is_some_and(|holder| !holder.table.declares(name)) {
                return Err(SetScopeError::UnknownInSource {
                    key: self.key,
                    reference: reference.clone(),
                    describe: holder.map_or_else(
                        || "the named source".to_owned(),
                        |holder| holder.describe.clone(),
                    ),
                });
            }"#,
            run: Run::AgentBin(
                r#"config::tests::an_unverified_user_config_refuses_a_qualified_reference_before_its_contents"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // G9 on the choice path: `use_mounts`/`use_egress` name a holder, so the
        // holder's verdict answers before its table does. Reading the table first
        // turns an unsafe tools-only file into "declares no set".
        Row {
            name: r#"choice-holder-verdict-skipped"#,
            path: r#"crates/agent-vm/src/config_sets/scope.rs"#,
            old: r#"        let holder = self.holder(&declared.alias);
        if let Some(holder) = holder {
            holder
                .gate
                .require()
                .map_err(|refusal| SetScopeError::Untrusted {
                    file: declared.path.clone(),
                    refusal,
                })?;
        }"#,
            new: r#"        let holder = self.holder(&declared.alias);"#,
            run: Run::AgentBin(
                r#"config::tests::an_unverified_user_config_answers_a_use_choice_with_its_verdict"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // G4: the one checked handoff from a validated draft to a launchable tool.
        Row {
            name: r#"project-tool-mounts-left-empty"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        tool.mounts = lists.get(index);"#,
            new: r#"        tool.mounts = config_mounts::ResolvedMountList::empty();"#,
            run: Run::AgentBin(
                r#"config::tests::a_project_tool_resolves_its_own_mounts_through_the_scope"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // #738 B3.2: the late merge spends the *load's* counter. A fresh one there
        // makes the same leaves free to charge twice.
        Row {
            name: r#"mount-budget-late-project-reset"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"                .bind_consumers(&set_scopes.mounts, &mut work)"#,
            new: r#"                .bind_consumers(
                    &set_scopes.mounts,
                    &mut ExpansionWork::<MountPolicy>::fresh(),
                )"#,
            run: Run::AgentBin(
                r#"config::tests::mount_budget_spans_project_source_and_user_tiers"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // -- #738 P3: sets in every tier, same-file resolution, project nesting ----
        // A source's compiled namespace is its holder's table; dropping it makes
        // every project and CLI reference to that file unknown.
        Row {
            name: r#"sourced-sets-namespace-dropped"#,
            path: r#"crates/agent-vm/src/config_mounts/sets.rs"#,
            old: r#"pub(crate) fn set_table(&self) -> MountSetTable {
        self.sets.clone()
    }"#,
            new: r#"pub(crate) fn set_table(&self) -> MountSetTable {
        MountSetTable::empty()
    }"#,
            run: Run::AgentBin(
                r#"config::tests::sourced_set_references_resolve_in_their_own_file"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A definition is not a selection: appending every declared closure to a
        // file's defaults mounts whatever the file declares.
        Row {
            name: r#"declared-sets-selected-by-presence"#,
            path: r#"crates/agent-vm/src/config_mounts/sets.rs"#,
            old: r#"        let defaults = match bind_entries(
            values.defaults,
            ListSite::Defaults,
            &sets,
            syntax,
            policy,
            &file,
        )? {
            None => None,
            Some(bound) => Some(merge_entries(&bound, &sets, Charge::Exempt, &mut tracker)?),
        };"#,
            new: r#"        let defaults = match bind_entries(
            values.defaults,
            ListSite::Defaults,
            &sets,
            syntax,
            policy,
            &file,
        )? {
            None if sets.count() == 0 => None,
            None => Some(ResolvedMountList::empty()),
            Some(bound) => Some(merge_entries(&bound, &sets, Charge::Exempt, &mut tracker)?),
        };"#,
            run: Run::AgentBin(
                r#"config::tests::a_declared_set_mounts_and_grants_nothing_in_any_tier"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // An `allow = false` source still declares its sets: hiding them makes a
        // declaration depend on the grant rather than the read.
        Row {
            name: r#"allow-false-source-sets-hidden"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"            table: read
                .contents
                .mounts
                .as_ref()
                .map(UserMounts::set_table)
                .unwrap_or_else(config_mounts::MountSetTable::empty),"#,
            new: r#"            table: if read.attributes.allow {
                read.contents
                    .mounts
                    .as_ref()
                    .map(UserMounts::set_table)
                    .unwrap_or_else(config_mounts::MountSetTable::empty)
            } else {
                config_mounts::MountSetTable::empty()
            },"#,
            run: Run::AgentBin(
                r#"config::tests::project_set_references_prefer_the_project_and_name_each_holder"#,
            ),
            markers: &[r#"test result:: FAILED"#, r#"test result: FAILED"#],
            anchors: 1,
        },
        // A sourced file's unknown bare name is refused, never answered. The
        // smallest observable form of a cross-file fallback at this seam is
        // accepting the name as an empty selection.
        Row {
            name: r#"sourced-bare-reference-crosses-files"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"ReferencePolicy::SameFile => Err(GraphError::Entry"#,
            new: r#"ReferencePolicy::SameFile => Ok(Entry::Foreign(Pending(reference))),
        #[allow(unreachable_patterns)] ReferencePolicy::SameFile => Err(GraphError::Entry"#,
            run: Run::AgentBin(
                r#"config::tests::sourced_set_references_resolve_in_their_own_file"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A project entry that names a local set is a local edge, so skipping the
        // parse-time branch hides the project's own cycle from the walk.
        Row {
            name: r#"project-local-edge-bound-foreign"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"if !reference.is_qualified()
        && let Some(target) = index.get(reference.name()).copied()"#,
            new: r#"if false
        && let Some(target) = index.get(reference.name()).copied()"#,
            run: Run::AgentBin(r#"config::tests::project_sets_bind_local_edges_before_any_lookup"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"project-egress-local-edge-bound-foreign"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"if !reference.is_qualified()
        && let Some(target) = index.get(reference.name()).copied()"#,
            new: r#"if false
        && let Some(target) = index.get(reference.name()).copied()"#,
            run: Run::AgentBin(r#"config::tests::project_sets_bind_local_edges_before_any_lookup"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Two colons are a qualified lookup, always: consulting local names first
        // answers `set:home:NAME` with the project's own set.
        Row {
            name: r#"project-qualified-bound-local"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"if !reference.is_qualified()
        && let Some(target) = index.get(reference.name()).copied()"#,
            new: r#"if let Some(target) = index.get(reference.name()).copied()"#,
            run: Run::AgentBin(r#"config::tests::project_sets_bind_local_edges_before_any_lookup"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"project-egress-qualified-bound-local"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"if !reference.is_qualified()
        && let Some(target) = index.get(reference.name()).copied()"#,
            new: r#"if let Some(target) = index.get(reference.name()).copied()"#,
            run: Run::AgentBin(r#"config::tests::project_sets_bind_local_edges_before_any_lookup"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A foreign set's compiled closure is the leaf source; dropping it makes
        // every nested project set expand to nothing.
        Row {
            name: r#"project-set-external-closure-dropped"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"for leaf in P::leaves(&external.closure) {"#,
            new: r#"for leaf in P::leaves(&external.closure).iter().take(0) {"#,
            run: Run::AgentBin(r#"config::tests::project_sets_nest_local_and_foreign_sets"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"project-egress-set-external-closure-dropped"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"for leaf in P::leaves(&external.closure) {"#,
            new: r#"for leaf in P::leaves(&external.closure).iter().take(0) {"#,
            run: Run::AgentBin(r#"config::tests::project_sets_nest_local_and_foreign_sets"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A repeated foreign child is skipped before traversal; without the probe
        // the work follows the reference count and the budget is spent three times.
        Row {
            name: r#"project-foreign-child-retraversed"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"if !children.insert(ChildKey::Foreign(external.identity.clone())) {"#,
            new: r#"if false {"#,
            run: Run::AgentBin(r#"config::tests::a_repeated_foreign_child_is_traversed_once"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            name: r#"project-egress-foreign-child-retraversed"#,
            path: r#"crates/agent-vm/src/config_sets/graph.rs"#,
            old: r#"if !children.insert(ChildKey::Foreign(external.identity.clone())) {"#,
            new: r#"if false {"#,
            run: Run::AgentBin(r#"config::tests::a_repeated_foreign_child_is_traversed_once"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // Every explicitly selected holder is named, in selection order; keeping
        // only the last drops the first file from the reader's fix list.
        Row {
            name: r#"explicit-sets-keeps-last-holder"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"                    if !explicit_sets.iter().any(|seen| seen == &selected.file) {
                        explicit_sets.push(selected.file.clone());
                    }"#,
            new: r#"                    explicit_sets.clear();
                    explicit_sets.push(selected.file.clone());"#,
            run: Run::AgentBin(r#"mount_selection::tests::two_explicit_sets_name_both_holders"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // A cross-file leaf conflict names the file that *declared* the other
        // leaf, not the contribution that carried it.
        Row {
            name: r#"foreign-leaf-conflict-names-contribution-file"#,
            path: r#"crates/agent-vm/src/config_mounts/sets.rs"#,
            old: r#"other_file: first_file,"#,
            new: r#"other_file: candidate
                            .request
                            .origin
                            .config_file()
                            .map(Path::to_path_buf)
                            .unwrap_or_default(),"#,
            run: Run::AgentBin(
                r#"config::tests::a_foreign_leaf_conflict_names_the_file_that_declared_it"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // The CLI answers `--mount set:` through the load's scope: a CLI that
        // re-derives its own answer cannot reach a non-home holder at all.
        Row {
            name: r#"cli-mount-set-ignores-scope"#,
            path: r#"crates/agent-vm/src/mount_selection.rs"#,
            old: r#"                let selected = explicit_set(sets, &reference)?;"#,
            new: r#"                let selected = explicit_set(None, &reference)?;"#,
            run: Run::AgentBin(
                r#"launch_plan::tests::driven::mounts::a_cli_mount_set_resolves_through_the_project_scope"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // `config edit` (#739 part C), plus the pty helper its PTY controls drain
        // through. Each row removes one check the verb's own integration or PTY
        // control names, so the control has to fail by that assertion: publication
        // where it must refuse, an accepted unloadable catalog, a save after an
        // interrupt (at the spawn and between the guard and the spawn), a retry that
        // ignores a replaced lock, a retry that re-reads the store and one that
        // reseeds from the operator's draft, a question read while this process
        // lost the terminal's foreground, a scratch root admitted inside the store,
        // and a drain that follows the writer.
        Row {
            // A static refusal publishes nothing. A mutant that skips the check
            // writes the invalid bytes, so the row's "the live file is unchanged"
            // assertion is what fails — not merely a non-zero exit.
            name: r#"edit-skips-the-static-check"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    if let Err(refusal) = config::check_project_candidate(paths, bytes) {"#,
            new: r#"    if let Err(refusal) = config::check_project_candidate(paths, bytes)
        .map(|_| ())
        .or(Ok::<(), anyhow::Error>(()))
    {"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_static_refusal_publishes_nothing_and_keeps_the_edited_copy"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Both passes build the launch catalog. A mutant that accepts any
            // `load` report publishes a config whose `ALIAS:tool` cannot resolve
            // and exits 0.
            name: r#"edit-accepts-an-unloadable-catalog"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    if report.catalog().is_ok() {"#,
            new: r#"    if true {"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_dangling_tool_reference_is_reported_and_the_catalog_is_built"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A delivery this process recorded vetoes publication even when the
            // editor handled the signal and exited 0. Both halves of the section-6
            // boundary are controls: a delivery **while the editor runs**, and a
            // delivery **after the guard is installed and before the spawn** — the
            // window a per-attempt reset placed after the spawn would erase, which
            // the pre-spawn control observes and neither control can miss.
            name: r#"edit-publishes-after-an-interrupt"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    if let Some(signal) = arrived {"#,
            new: r#"    if let Some(signal) = arrived.filter(|_| false) {"#,
            run: Run::AgentTest(r#"config_cmd_pty"#, r#"an_interrupt_"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Closing an attempt's window is not a reset. A mutant that closes it
            // again just before the retry moves the base to whatever the count reads
            // *then* — after the question — so the delivery that arrived between the
            // decision and the retry is erased and the second editor runs.
            name: r#"edit-clears-the-window-before-the-retry"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"                        draft = Some(bytes);"#,
            new: r#"                        let _ = signals.close_attempt();
                        draft = Some(bytes);"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"an_interrupt_after_the_decision_refuses_the_reedit_before_a_second_editor"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The arrival is counted against the next attempt before it has an
            // editor. A mutant that skips that check starts the second editor and
            // publishes its zero-exit bytes.
            name: r#"edit-retry-spawns-despite-an-arrival"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    if let Some(signal) = signals.pending() {"#,
            new: r#"    if let Some(signal) = None::<libc::c_int> {"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"an_interrupt_after_the_decision_refuses_the_reedit_before_a_second_editor"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The receipt's route is compared whole, not by levels alone: nothing
            // else in it names `config.lock`, so dropping the lock starts a second
            // editor and publishes this run's bytes under the peer's coordination
            // epoch even though `config.toml` is untouched.
            name: r#"edit-retry-ignores-the-lock-identity"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"            self.route.lock != observation.route.lock,"#,
            new: r#"            false,"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"a_peer_that_replaces_only_the_lock_refuses_the_reedit"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The retry is bounded by the writer's **receipt**, not by the snapshot
            // the advisory takes afterwards. A receipt compared only by revision
            // accepts a `config.lock` replaced between the writer releasing its lock
            // and that snapshot, so the retry starts a second editor and publishes
            // under a coordination epoch this run never held.
            name: r#"edit-retry-accepts-a-lock-replaced-before-the-advisory"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"                Some(receipt) => receipt.change_since(&fresh),"#,
            new: r#"                Some(receipt) => receipt.change_since(&fresh).filter(|_| fresh.revision() != Some(*receipt.revision())),"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"a_lock_replaced_before_the_advisory_refuses_the_reedit"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Admission refuses a scratch root inside the project's config store,
            // and a store that does not exist yet is decided by the same rule. A
            // mutant that skips the comparison admits the store directory itself
            // and a name below an uncreated one, so the run puts the edited copy
            // beside `config.lock` and `pins.json` instead of refusing.
            name: r#"edit-admits-a-root-inside-the-store"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        if let Some(refusal) = store_refusal(&spelled, store_dir) {"#,
            new: r#"        if let Some(refusal) = store_refusal(&spelled, store_dir).filter(|_| false) {"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_scratch_root_inside_a_store_that_does_not_exist_yet_is_refused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Admission judges the root's own owner and mode, and then every
            // directory above it. A mutant that skips that second walk admits a
            // root under a `0777` non-sticky parent, so the run hands the editor a
            // name a peer can repoint for as long as the copy is held.
            name: r#"edit-admits-a-root-under-an-open-parent"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        if let Some(refusal) = parent_refusal(&path) {"#,
            new: r#"        if let Some(refusal) = parent_refusal(&path).filter(|_| false) {"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_scratch_root_under_a_world_writable_parent_is_refused"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // One drain call is bounded by its own clock. Without that check the
            // drain follows the writer: a descendant that keeps the slave open and
            // writing holds `Drop` inside the drain instead of reaching `try_wait`.
            name: r#"pty-drain-follows-the-writer"#,
            path: r#"crates/agent-vm/tests/support/pty.rs"#,
            old: r#"        if remaining.is_zero() {
            return Ok(());
        }
"#,
            new: r#""#,
            run: Run::AgentTest(
                r#"pty_driver"#,
                r#"the_drop_returns_when_a_trickling_writer_outlasts_the_slice"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // One read call is bounded too, by the slice's own deadline. Without that
            // check the read loop follows the writer byte for byte and never returns
            // to the drain, so `reap_draining` never observes its caller's deadline.
            name: r#"pty-read-follows-the-writer"#,
            path: r#"crates/agent-vm/tests/support/pty.rs"#,
            old: r#"        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            // Still open, out of time: the same answer `EAGAIN` gives below.
            return Ok(true);
        }
"#,
            new: r#""#,
            run: Run::AgentTest(
                r#"pty_driver"#,
                r#"one_drain_call_returns_to_the_reaper_while_a_writer_never_pauses"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A pre-save retry re-reads the store too. A mutant that keeps the
            // snapshot it started from never notices that a peer replaced the file,
            // so it starts a second editor and reports a stale save instead of
            // naming the replacement and keeping the operator's draft.
            name: r#"edit-retry-skips-the-store-recheck"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        let attempt_base = if attempt == 0 {"#,
            new: r#"        let attempt_base = if cas.is_none() {"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"a_static_refusal_refuses_a_replaced_file_and_keeps_the_draft"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The retry seeds the next editor from the bytes the operator wrote. A
            // mutant that seeds from the file hands back the version they already
            // corrected, which is the loss this verb exists to avoid.
            name: r#"edit-retry-reseeds-from-the-file"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        let seed = match draft.take() {
            Some(draft) => draft,
            None => match attempt_base.bytes() {
                Some(bytes) => bytes.as_bytes().to_vec(),
                None => HOME_SOURCES_SEED.as_bytes().to_vec(),
            },
        };"#,
            new: r#"        let seed = match attempt_base.bytes() {
            Some(bytes) => bytes.as_bytes().to_vec(),
            None => HOME_SOURCES_SEED.as_bytes().to_vec(),
        };"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"a_retry_edits_the_operators_rejected_draft"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #829: admission refuses a root whose parents another user can write, and
            // the hand-off has to re-establish that, not a weaker "every ancestor is
            // a directory". A mutant that never asks lets a peer move the whole route
            // under a `0777` directory: every identity below it still agrees, so the
            // control must fail on what it then observes — the editor it started and
            // the config it published — not on a seam it left attached. The fixture
            // gates only `scratch-created` and bounds the child's wait for that reason.
            name: r#"edit-hand-off-skips-the-admission-rule"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        admit_walk(&Route::of(&self.path), &self.path, false)
    }"#,
            new: r#"        let _ = admit_walk(&Route::of(&self.path), &self.path, false);
        None
    }"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_route_that_became_writable_by_others_is_refused_at_the_hand_off"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #829: the order at the hand-back is the claim, not just the refusal.
            // A mutant that reads first and asks afterwards cannot say "the edited
            // copy was not read"; the control makes the read fail to compete — the
            // editor leaves the changed bytes beside the buffer and points the
            // buffer's name at them with a symlink — so the mutant reaches the read's
            // own refusal and never the admission sentence.
            name: r#"edit-hand-back-checks-after-the-read"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    if let Err(error) = buffer_holder.verify_name("the edited copy was not read") {
        let _ = say(err, format_args!("{error:#}"));
        return EditorOutcome::Stop;
    }
    match buffer_holder.read_buffer() {
        Ok(bytes) => EditorOutcome::Edited(bytes),"#,
            new: r#"    match buffer_holder.read_buffer() {
        Ok(bytes) => {
            if let Err(error) = buffer_holder.verify_name("the edited copy was not read") {
                let _ = say(err, format_args!("{error:#}"));
                return EditorOutcome::Stop;
            }
            EditorOutcome::Edited(bytes)
        }"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_route_that_became_writable_during_the_edit_is_refused_before_reading"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The held descriptor is not the path the editor was handed. A mutant that
            // checks only the leaf under that descriptor still reads the original
            // while the absolute path names another directory, so both displacement
            // controls see an editor start on, or bytes read from, the wrong name.
            name: r#"edit-scratch-checks-only-the-held-descriptor"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        if let Some(why) = route_displacement(&self.path) {
            return Some(why);
        }
        let Ok(absolute) = rustix::fs::statat(
            rustix::fs::CWD,
            self.path.as_path(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) else {
            return Some(
                "no longer names the scratch directory this run created, because a parent \
                 directory was replaced",
            );
        };
        if identity(&absolute) != identity(&ours) {
            return Some(
                "no longer names the scratch directory this run created, because a parent \
                 directory was replaced",
            );
        }
        let Some(parent) = self.path.parent() else {
            return Some("has no parent directory to verify");
        };
        let (Ok(root), Ok(admitted)) = (
            rustix::fs::statat(rustix::fs::CWD, parent, AtFlags::SYMLINK_NOFOLLOW),
            rustix::fs::fstat(&self.root),
        ) else {
            return Some(
                "is no longer under the temporary directory this run admitted, because a parent \
                 directory was replaced",
            );
        };
        if identity(&root) != identity(&admitted) {
            return Some(
                "is no longer under the temporary directory this run admitted, because a parent \
                 directory was replaced",
            );
        }
        None"#,
            new: r#"        None"#,
            run: Run::AgentTest(r#"config_cmd"#, r#"a_displaced_scratch_root"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Every component of the route the editor is handed must be a real
            // directory. A mutant that stats only the whole path follows a symlinked
            // ancestor, so a peer above the admitted root can substitute one and keep
            // every identity below it.
            name: r#"edit-scratch-follows-a-symlinked-ancestor"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        if let Some(why) = route_displacement(&self.path) {
            return Some(why);
        }
"#,
            new: r#""#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_symlinked_ancestor_above_the_admitted_root_is_refused_before_the_editor"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Cleanup acts only on a directory whose name still denotes it. A mutant
            // that proceeds anyway deletes the held copy's own bytes while reporting
            // the copy as held, and leaves the peer's replacement to be named as the
            // kept original.
            name: r#"edit-cleanup-deletes-what-it-cannot-name"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        if let Some(why) = self.displacement() {
            let _ = writeln!(
                std::io::stderr(),"#,
            new: r#"        if let Some(why) = None::<&'static str> {
            let _ = writeln!(
                std::io::stderr(),"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_replacement_at_the_scratch_name_survives_the_cleanup_of_a_successful_run"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The edited copy must be owned by this user. A mutant that never compares
            // accepts a copy another user could have written between `openat` and the
            // read, which the foreign-owner fixture reports as a saved config.
            name: r#"edit-accepts-a-foreign-owned-copy"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        if facts.uid != self.expected_owner() {"#,
            new: r#"        if facts.uid != self.expected_owner() && false {"#,
            run: Run::AgentTest(r#"config_cmd"#, r#"a_foreign_owned"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // What this run's approval commit recorded is its own fact. A mutant that
            // renders "the approval this run recorded stands" for a review that
            // recorded nothing makes a later failure claim an approval nobody made.
            name: r#"edit-claims-an-approval-it-never-recorded"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"            Self::Nothing => "no source was approved in this run".to_owned(),"#,
            new: r#"            Self::Nothing => "the approval this run recorded stands".to_owned(),"#,
            run: Run::AgentBin(r#"config_cmd::edit::tests::a_commit_is_reported"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A receipt that failed after the commit point is carried, not dropped:
            // the approvals are on disk and the operator is owed both facts.
            name: r#"edit-drops-the-receipt-error"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"            Self::Recorded {
                count,
                receipt: Some(error),
            } => format!(
                "{count} source(s) were approved and recorded in this run, but the receipt could \
                 not be printed: {error:#}"
            ),"#,
            new: r#"            Self::Recorded {
                count,
                receipt: Some(_),
            } => format!("{count} source(s) were approved and recorded in this run"),"#,
            run: Run::AgentBin(r#"config_cmd::edit::tests::a_commit_is_reported"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863: the reload checks the removal marker
            // after the approval is recorded. A mutant that checks before the approval-recorded
            // checkpoint misses a `config rm` started while the operator answered, and reports the
            // approvals as if the config were staying.
            name: r#"edit-reload-skips-the-removal-marker"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    crate::config_gate::checkpoint(crate::config_gate::Stage::ApprovalRecorded)?;
    // The reload rechecks the removal marker. The early check ran before the
    // question, so a `config rm` started while the operator answered would delete
    // the very file this run has just approved; reporting the approvals without
    // the pending removal would describe a store that is about to lose its config.
    let tier = paths
        .project
        .as_ref()
        .expect("`config edit` runs only with a project tier (`run` checks it)");
    let no_removal = match ProjectConfigStore::refuse_live_removal(tier, "edit") {
        Ok(fence) => fence,
"#,
            new: r#"    // The reload rechecks the removal marker. The early check ran before the
    // question, so a `config rm` started while the operator answered would delete
    // the very file this run has just approved; reporting the approvals without
    // the pending removal would describe a store that is about to lose its config.
    let tier = paths
        .project
        .as_ref()
        .expect("`config edit` runs only with a project tier (`run` checks it)");
    let no_removal = match ProjectConfigStore::refuse_live_removal(tier, "edit") {
        Ok(fence) => {
            crate::config_gate::checkpoint(crate::config_gate::Stage::ApprovalRecorded)?;
            fence
        }
"#,
            run: Run::AgentTest(r#"config_cmd_pty"#, r#"a_removal_marker_after_the_commit"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A static refusal on a retry says nothing *more* was written, because an
            // earlier save in the same run is live. A mutant that says "nothing was
            // written" contradicts the file it just wrote.
            name: r#"edit-retry-refusal-claims-nothing-was-written"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"        let written = if *wrote_ever {
            "nothing more was written; the config this run saved earlier stands"
        } else {
            "nothing was written"
        };"#,
            new: r#"        let written = "nothing was written";"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"a_static_refusal_on_a_retry_says_nothing_more_was_written"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A read that cannot establish the published revision is a conflict. A
            // mutant that lets it fall through reports the saved file's content as
            // the reason, which was never decoded.
            name: r#"edit-blames-the-content-of-an-unverifiable-read"#,
            path: r#"crates/agent-vm/src/config.rs"#,
            old: r#"        Err(_) if expected.is_some() => {
            return ProjectDocumentRead::failed(revision_conflict(path));
        }"#,
            new: r#"        Err(_) if false => {
            return ProjectDocumentRead::failed(revision_conflict(path));
        }"#,
            run: Run::AgentTest(r#"config_cmd"#, r#"a_replacement_that_cannot_be_verified"#),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // Creating the store's config from its own seed is named `created`, not
            // `saved`: nothing of the operator's was published.
            name: r#"edit-collapses-created-into-saved"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"            Self::Created => "created","#,
            new: r#"            Self::Created | Self::Unchanged => "saved","#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"edit_hands_the_editor_an_owner_only_copy"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The write flag is set only when the writer really wrote. A mutant that
            // sets it for a verified no-op makes a later refusal claim an earlier
            // save that never happened.
            name: r#"edit-counts-a-no-op-as-a-write"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    if let Some(receipt) = &receipt {
        *wrote_ever = true;"#,
            new: r#"    *wrote_ever = true;
    if let Some(receipt) = &receipt {"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"a_static_refusal_after_a_no_op_claims_no_earlier_save"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // A no-op is `unchanged`, not `saved`: the writer was never called, so a
            // sentence that says `saved` claims a publication this run did not make.
            name: r#"edit-calls-a-no-op-saved"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"            Self::Unchanged => "unchanged","#,
            new: r#"            Self::Unchanged => "saved","#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"an_unchanged_buffer_is_never_rewritten_and_the_writer_is_not_called"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The reload is a read, not an assumption: a mutant that reports it as
            // healthy skips the second catalog build, which is the half of the row
            // that only the reload can catch.
            name: r#"edit-reload-reports-what-it-assumed"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    let observed = validate(paths, revision, no_removal);"#,
            new: r#"    let observed = Validation::Loads;"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"an_approved_source_whose_catalog_fails_only_after_the_approval_exits_one"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The reload's conflict sentence says only what that path knows: it never
            // read the replacement, so it cannot say what the current bytes need.
            name: r#"edit-claims-a-new-approval-is-needed"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"                    "config edit: {}: the config changed after {}; {}; this run did not approve or \
                     validate the current bytes","#,
            new: r#"                    "config edit: {}: the config changed after {}; {}; a new approval is \
                     needed for the current bytes","#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"a_replacement_after_the_commit_refuses_the_reload_and_keeps_the_approval"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The removal marker outranks the revision comparison in the advisory: a
            // mutant that compares first reports a conflict about bytes the removal
            // has already unlinked, instead of the Part A sentence.
            name: r#"edit-advisory-compares-before-the-marker"#,
            path: r#"crates/agent-vm/src/config_cmd/edit.rs"#,
            old: r#"    let no_removal =
        ProjectConfigStore::refuse_live_removal(tier, "edit").map_err(Advisory::Removal)?;
    // A store that cannot be read back at all has not established that the published"#,
            new: r#"    if store.snapshot().ok().and_then(|fresh| fresh.revision()) != Some(*revision) {
        return Err(Advisory::Conflict(format!(
            "config edit: {}: the config changed after {}, so this run validated and approved \
             nothing further",
            crate::one_line::quoted_path(store.config_path()),
            wrote.earlier()
        )));
    }
    let no_removal =
        ProjectConfigStore::refuse_live_removal(tier, "edit").map_err(Advisory::Removal)?;
    // A store that cannot be read back at all has not established that the published"#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"a_live_marker_with_the_config_already_unlinked_is_the_removal_report"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // #863 B11/B12: every reader verb's proof comes from the store's removal
            // fence. A mutant that lets an interrupted removal through hands out the
            // proof over a live marker, and `config edit` spawns its editor.
            name: r#"removal-fence-ignores-the-marker"#,
            path: r#"crates/agent-vm/src/project_config_writer.rs"#,
            old: r#"            Err(PinProblem::Damaged(Damage::InterruptedRotation)) => Err(anyhow!("#,
            new: r#"            Err(PinProblem::Damaged(Damage::InterruptedRotation)) if false => Err(anyhow!("#,
            run: Run::AgentTest(
                r#"config_cmd"#,
                r#"an_intervening_removal_marker_refuses_before_any_editor"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The question's flush discards every byte queued before it. A mutant
            // that skips the flush leaves a prequeued `y` for the reader, which
            // starts the second editor the row's counter counts.
            name: r#"edit-question-skips-the-input-flush"#,
            path: r#"crates/agent-vm/src/config_pins/prompt.rs"#,
            old: r#"    terminal.discard_pending_input()?;
"#,
            new: r#""#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"queued_input_before_the_flush_cannot_answer_the_reedit_question"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        Row {
            // The foreground is verified again after the question is rendered, at
            // the re-edit boundary. A mutant that goes straight to the input flush
            // raises SIGTTOU and stops, which the row observes as a stopped child
            // rather than as an unanswered read.
            name: r#"edit-question-skips-the-foreground-recheck"#,
            path: r#"crates/agent-vm/src/config_pins/prompt.rs"#,
            old: r#"    terminal.verify_foreground()?;
    // The boundary immediately before the flush: a test that means "the flush was
    // never entered" observes this stage never arriving, which the refusal sentence
    // alone cannot establish.
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputFlush)"#,
            new: r#"    // The boundary immediately before the flush: a test that means "the flush was
    // never entered" observes this stage never arriving, which the refusal sentence
    // alone cannot establish.
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputFlush)"#,
            run: Run::AgentTest(
                r#"config_cmd_pty"#,
                r#"losing_the_foreground_after_the_reedit_question"#,
            ),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
        // ---- #875: serialized live revoke -----------------------------------
        Row {
            name: r#"revoke-record-skips-op-lock"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"    async fn revoke_record_locked(
        &self,
        destination: Allowance,
        scope: RevokeRecordScope,
    ) -> RevokeRecordOutcome {
        let _op = self.lock_op(LockWho::Revoke).await;"#,
            new: r#"    async fn revoke_record_locked(
        &self,
        destination: Allowance,
        scope: RevokeRecordScope,
    ) -> RevokeRecordOutcome {
        let _op = ();"#,
            run: Run::AgentBin(
                r#"allowances::tests::live_allow_project_and_revoke_project_serialize_under_op_lock"#,
            ),
            markers: &[r#"row:revoke-record-skips-op-lock"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-deletes-before-op-lock"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let _op = self.lock_op(LockWho::Revoke).await;
        let record = { lock(&self.state).record.clone() };
        let removed = match record.forget(&destination).await {
            Ok(removed) => removed,
            Err(crate::allowances::WriteError::Stopped(message)) => {
                return RevokeRecordOutcome::Stopped {
                    message: format!("project allowance write stopped: {message}"),
                };
            }
            Err(error) => {
                return RevokeRecordOutcome::RecordRefused {
                    message: error.to_string(),
                };
            }
        };
        #[cfg(test)]
        self.probe_revoke_record_deleted();"#,
            new: r#"        let record = { lock(&self.state).record.clone() };
        let removed = match record.forget(&destination).await {
            Ok(removed) => removed,
            Err(crate::allowances::WriteError::Stopped(message)) => {
                return RevokeRecordOutcome::Stopped {
                    message: format!("project allowance write stopped: {message}"),
                };
            }
            Err(error) => {
                return RevokeRecordOutcome::RecordRefused {
                    message: error.to_string(),
                };
            }
        };
        #[cfg(test)]
        self.probe_revoke_record_deleted();
        let _op = self.lock_op(LockWho::Revoke).await;"#,
            run: Run::AgentBin(
                r#"allowances::tests::live_allow_project_and_revoke_project_serialize_under_op_lock"#,
            ),
            markers: &[r#"row:revoke-record-deletes-before-op-lock"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-skips-store-delete"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let removed = match record.forget(&destination).await {
            Ok(removed) => removed,
            Err(crate::allowances::WriteError::Stopped(message)) => {
                return RevokeRecordOutcome::Stopped {
                    message: format!("project allowance write stopped: {message}"),
                };
            }
            Err(error) => {
                return RevokeRecordOutcome::RecordRefused {
                    message: error.to_string(),
                };
            }
        };"#,
            new: r#"        let removed = false;
        let _ = &record;"#,
            run: Run::AgentBin(
                r#"allowances::tests::revoke_record_deletes_project_record_and_revokes_live_entry"#,
            ),
            markers: &[r#"row:revoke-record-skips-store-delete"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-revokes-after-store-refusal"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"            Err(error) => {
                return RevokeRecordOutcome::RecordRefused {
                    message: error.to_string(),
                };
            }"#,
            new: r#"            Err(error) => {
                let _ = error;
                false
            }"#,
            run: Run::AgentBin(
                r#"allowances::tests::revoke_record_store_refusal_does_no_live_change"#,
            ),
            markers: &[r#"row:revoke-record-revokes-after-store-refusal"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-stopped-becomes-refusal"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"            Err(crate::allowances::WriteError::Stopped(message)) => {
                return RevokeRecordOutcome::Stopped {
                    message: format!("project allowance write stopped: {message}"),
                };
            }"#,
            new: r#"            Err(crate::allowances::WriteError::Stopped(message)) => {
                return RevokeRecordOutcome::RecordRefused {
                    message: format!("project allowance write stopped: {message}"),
                };
            }"#,
            run: Run::AgentBin(r#"allowances::tests::revoke_record_stopped_writer_outcome"#),
            markers: &[r#"row:revoke-record-stopped-becomes-refusal"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-not-detached"#,
            path: r#"crates/agent-vm/src/allowances/apply.rs"#,
            old: r#"        let controller = Arc::clone(self);
        let destination = destination.clone();
        let task =
            tokio::spawn(async move { controller.revoke_record_locked(destination, scope).await });
        match task.await {
            Ok(outcome) => outcome,
            Err(error) => RevokeRecordOutcome::Stopped {
                message: error.to_string(),
            },
        }"#,
            new: r#"        self.revoke_record_locked(destination.clone(), scope).await"#,
            run: Run::AgentBin(
                r#"allowances::tests::revoke_record_survives_connection_abort_and_keeps_op_lock"#,
            ),
            markers: &[r#"row:revoke-record-not-detached"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-handler-omits-wire-mapping"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"    let outcome = Arc::clone(allowances)
        .revoke_record(destination, scope)
        .await
        .for_wire();"#,
            new: r#"    let outcome = Arc::clone(allowances)
        .revoke_record(destination, scope)
        .await;"#,
            run: Run::AgentBin(
                r#"session_control::tests::revoke_record_round_trips_and_maps_wire"#,
            ),
            markers: &[r#"row:revoke-record-handler-omits-wire-mapping"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-session-check-inverted"#,
            path: r#"crates/agent-vm/src/session_control.rs"#,
            old: r#"fn matches_expected_session(expected: &SessionId, actual: &SessionId) -> bool {
    expected == actual
}"#,
            new: r#"fn matches_expected_session(_expected: &SessionId, _actual: &SessionId) -> bool {
    true
}"#,
            run: Run::AgentBin(
                r#"session_control::tests::revoke_record_server_binds_session_and_store"#,
            ),
            markers: &[r#"row:revoke-record-session-check-inverted"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-store-check-inverted"#,
            path: r#"crates/agent-vm/src/session_control.rs"#,
            old: r#"fn store_identity_matches(
    requested: Option<&str>,
    launcher: Option<&crate::allowances::StoreIdentity>,
) -> bool {
    requested == launcher.map(crate::allowances::StoreIdentity::as_str)
}"#,
            new: r#"fn store_identity_matches(
    _requested: Option<&str>,
    _launcher: Option<&crate::allowances::StoreIdentity>,
) -> bool {
    true
}"#,
            run: Run::AgentBin(
                r#"session_control::tests::revoke_record_server_binds_session_and_store"#,
            ),
            markers: &[r#"row:revoke-record-store-check-inverted"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-reachable-at-old-version"#,
            path: r#"crates/agent-vm/src/session_control.rs"#,
            old: r#"        if version == REVOKE_RECORD_VERSION && op_probe.op == "revoke-record" {"#,
            new: r#"        if version >= 2 && op_probe.op == "revoke-record" {"#,
            run: Run::AgentBin(
                r#"session_control::tests::protocol_v5_serves_inherited_ops_and_revoke_record"#,
            ),
            markers: &[r#"row:revoke-record-reachable-at-old-version"#],
            anchors: 1,
        },
        Row {
            name: r#"v5-drops-inherited-op"#,
            path: r#"crates/agent-vm/src/session_control.rs"#,
            old: r#"        (1..=5, "list") => {"#,
            new: r#"        (1..=4, "list") => {"#,
            run: Run::AgentBin(
                r#"session_control::tests::protocol_v5_serves_inherited_ops_and_revoke_record"#,
            ),
            markers: &[r#"row:v5-drops-inherited-op"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-orchestration-bypasses-serialized"#,
            path: r#"crates/agent-vm/src/session_control/access/revoke.rs"#,
            old: r#"        AllowanceScope::All => RevokeRoute::Durable(RevokeRecordScope::All),"#,
            new: r#"        AllowanceScope::All => RevokeRoute::SessionOnly,"#,
            run: Run::AgentBin(
                r#"access_cmd::tests::default_all_live_revoke_sends_one_v5_intended_scope_no_v2"#,
            ),
            markers: &[r#"row:revoke-record-orchestration-bypasses-serialized"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-indeterminate-misclassified"#,
            path: r#"crates/agent-vm/src/session_control/access/revoke.rs"#,
            old: r#"                RevokeRecordAnswer::Indeterminate(error) => live.indeterminate(error),"#,
            new: r#"                RevokeRecordAnswer::Indeterminate(error) => live.no_peer(error),"#,
            run: Run::AgentBin(
                r#"session_control::access::tests::post_send_loss_indeterminate_classified"#,
            ),
            markers: &[r#"row:revoke-record-indeterminate-misclassified"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-not-found-misclassified"#,
            path: r#"crates/agent-vm/src/session_control/access/revoke.rs"#,
            old: r#"                RevokeRecordAnswer::NoPeer(error) => live.no_peer(error),"#,
            new: r#"                RevokeRecordAnswer::NoPeer(error) => live.unavailable(error),"#,
            run: Run::AgentBin(
                r#"session_control::access::tests::not_found_after_selected_live_never_deletes"#,
            ),
            markers: &[r#"row:revoke-record-not-found-misclassified"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-store-mismatch-misclassified"#,
            path: r#"crates/agent-vm/src/session_control/access/revoke.rs"#,
            old: r#"                RevokeRecordAnswer::Refused(refusal) => live.refused(refusal),"#,
            new: r#"                RevokeRecordAnswer::Refused(_) => live.legacy_refused(false),"#,
            run: Run::AgentBin(
                r#"session_control::access::tests::split_store_mismatch_refuses_without_deleting_both_records"#,
            ),
            markers: &[r#"row:revoke-record-store-mismatch-misclassified"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-receipt-mismatch-accepted"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"            if revoke_receipt_matches(&outcome, expected, scope) {"#,
            new: r#"            if true {"#,
            run: Run::AgentBin(
                r#"session_control::tests::completed_receipt_mismatch_is_indeterminate"#,
            ),
            markers: &[r#"row:revoke-record-receipt-mismatch-accepted"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-wrong-envelope-legacy"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"                (1, Some(list)) if list == [1] => RevokeRecordAnswer::Legacy { v2_capable: false },"#,
            new: r#"                (1, Some(_list)) if true => RevokeRecordAnswer::Legacy { v2_capable: false },"#,
            run: Run::AgentBin(
                r#"session_control::tests::wrong_envelope_classified_indeterminate"#,
            ),
            markers: &[r#"row:revoke-record-wrong-envelope-legacy"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-missing-list-legacy"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"        Reply::Error {
            v: _,
            code,
            supported: None,
        } if code == "unsupported-version" => RevokeRecordAnswer::Indeterminate(
            "unsupported-version without supported list".to_owned(),
        ),"#,
            new: r#"        Reply::Error {
            v: _,
            code,
            supported: None,
        } if code == "unsupported-version" => RevokeRecordAnswer::Legacy { v2_capable: false },"#,
            run: Run::AgentBin(r#"session_control::tests::missing_supported_list_indeterminate"#),
            markers: &[r#"row:revoke-record-missing-list-legacy"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-newer-classified-unsupported"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"                (2, Some(list))
                    if list.starts_with(&[1, 2])
                        && !list.contains(&5)
                        && list.iter().copied().max().is_some_and(|m| m > 5) =>
                {
                    RevokeRecordAnswer::Refused(RevokeRefusal::NewerLauncher)
                }"#,
            new: r#"                (2, Some(list))
                    if list.starts_with(&[1, 2])
                        && !list.contains(&5)
                        && list.iter().copied().max().is_some_and(|m| m > 5) =>
                {
                    RevokeRecordAnswer::Indeterminate("newer launcher".to_owned())
                }"#,
            run: Run::AgentBin(
                r#"session_control::tests::revoke_record_client_classifies_supported_lists"#,
            ),
            markers: &[r#"row:revoke-record-newer-classified-unsupported"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-busy-connect-deletes"#,
            path: r#"crates/agent-vm/src/session_control/mutations.rs"#,
            old: r#"fn classify_connect_error(error: &std::io::Error) -> ConnectFailure {
    match error.kind() {
        std::io::ErrorKind::NotFound => ConnectFailure::NoPeer,
        _ => ConnectFailure::Unavailable,
    }
}"#,
            new: r#"fn classify_connect_error(error: &std::io::Error) -> ConnectFailure {
    match error.kind() {
        std::io::ErrorKind::NotFound => ConnectFailure::NoPeer,
        _ => ConnectFailure::NoPeer,
    }
}"#,
            run: Run::AgentBin(
                r#"session_control::mutations::tests::raw_connect_classifier_keeps_record"#,
            ),
            markers: &[r#"row:revoke-record-busy-connect-deletes"#],
            anchors: 1,
        },
        Row {
            name: r#"revoke-record-unavailable-misclassified"#,
            path: r#"crates/agent-vm/src/session_control/access/revoke.rs"#,
            old: r#"                RevokeRecordAnswer::Unavailable(error) => live.unavailable(error),"#,
            new: r#"                RevokeRecordAnswer::Unavailable(error) => live.no_peer(error),"#,
            run: Run::AgentBin(r#"session_control::access::tests::busy_connect_keeps_record"#),
            markers: &[r#"row:revoke-record-unavailable-misclassified"#],
            anchors: 1,
        },
        Row {
            name: r#"direct-delete-authorization-ignored"#,
            path: r#"crates/agent-vm/src/session_control/access/revoke.rs"#,
            old: r#"    pub(crate) fn direct_delete_allowed(&self) -> bool {
        self.directory == crate::session_control::DirectoryObservation::Enumerated
            && matches!(
                self.log,
                crate::session_control::LogObservation::Readable
                    | crate::session_control::LogObservation::InitiallyAbsent
                    | crate::session_control::LogObservation::NoDirectory
            )
            && self.unresolved.is_empty()
            && self.live_writers.is_empty()
    }"#,
            new: r#"    pub(crate) fn direct_delete_allowed(&self) -> bool {
        true
    }"#,
            run: Run::AgentBin(
                r#"session_control::access::tests::ended_log_target_with_unresolved_peer_refuses_without_deleting"#,
            ),
            markers: &[r#"row:direct-delete-authorization-ignored"#],
            anchors: 1,
        },
        Row {
            name: r#"ignore-recorded-without-acceptance"#,
            path: r#"crates/agent-vm/src/session_control/access/ignore.rs"#,
            old: r#"        Err(reason) => IgnoreOutcome::NotAccepted {
            id: request.id,
            session,
            name,
            reason,
        },"#,
            new: r#"        Err(reason) => {
            let _ = record_in_project(&request, &name);
            IgnoreOutcome::NotAccepted {
                id: request.id,
                session,
                name,
                reason,
            }
        }"#,
            run: Run::AgentBin(
                r#"session_control::access::tests::ignores::ignore_records_the_project_only_after_acceptance"#,
            ),
            markers: &[r#"row:ignore-recorded-without-acceptance"#],
            anchors: 1,
        },
        Row {
            name: r#"unignore-skips-project-after-session-failure"#,
            path: r#"crates/agent-vm/src/session_control/access/unignore.rs"#,
            old: r#"let project = with_project.then(|| forget_in_project(&request));"#,
            new: r#"let project = (with_project && !matches!(&session, Some(SessionUnignore::Targeted { result: TargetedUnignore::CannotConfirm, .. }))).then(|| forget_in_project(&request));"#,
            run: Run::AgentBin(
                r#"session_control::access::tests::ignores::unignore_attempts_both_halves"#,
            ),
            markers: &[r#"row:unignore-skips-project-after-session-failure"#],
            anchors: 1,
        },
        // #813: the harness's own clock must outlast the bound that ends a byte
        // case. Lowering it makes the fixture end a stall as a wire verdict, so
        // the ordering test fails instead of waiting for the harness's kill.
        Row {
            name: r#"wire-case-deadline-below-the-bound"#,
            path: r#"crates/harness/src/egress_probe.rs"#,
            old: r#"const WIRE_CASE_DEADLINE: &str = "600";"#,
            new: r#"const WIRE_CASE_DEADLINE: &str = "5";"#,
            run: Run::HarnessLib(&[
                r#"egress_probe::tests::stalled_byte_primitives_are_a_bound_from_the_harness_kill"#,
            ]),
            markers: &[r#"test result: FAILED"#],
            anchors: 1,
        },
    ]
}

pub fn run(args: EgressMutationsArgs) -> Result<crate::Outcome, String> {
    let rows = ledger();
    if args.check_anchors && args.check_compiles {
        // Both modes report and exit 0 on success, so silently preferring one
        // would make the other look like it ran and passed (#826).
        return Err(
            "usage: --check-anchors and --check-compiles are separate runs; do not combine them"
                .to_owned(),
        );
    }
    if args.check_anchors {
        return check_anchors(&repo_root(), &rows).map(crate::Outcome::Report);
    }
    if args.check_compiles {
        let selected = select(&rows, &args)?;
        if selected.is_empty() {
            if args.changed_path.is_empty() {
                return Err("usage: no mutation was selected".to_owned());
            }
            // A changed-path shard legitimately owns no row when the changed
            // files anchor none or the sample lands in another shard.
            println!("PASS: 0 mutation rows selected");
            return Ok(crate::Outcome::Exit(0));
        }
        return check_compiles(&selected, args.evidence.as_deref()).map(crate::Outcome::Exit);
    }
    let Some(evidence) = args.evidence else {
        return Err(
            "usage: --evidence is required unless --check-anchors or --check-compiles is used"
                .to_owned(),
        );
    };
    let mut rows = rows;
    rows.retain(|row| {
        args.only
            .as_ref()
            .is_none_or(|only| row.name.contains(only.as_str()))
    });
    if rows.is_empty() {
        return Err(format!(
            "usage: --only {:?} matched no mutation",
            args.only.unwrap_or_default()
        ));
    }
    let selected = rows;
    // Fail closed before spending the matrix: the `-proof` rows need the pinned
    // Verus release, and a missing toolchain would otherwise land as a bare FAIL
    // that is indistinguishable from a surviving mutant.
    if selected.iter().any(|row| matches!(row.run, Run::Proof)) && !on_path("cargo-verus") {
        return Err(
            "egress mutations: cargo-verus is not on PATH; the selected -proof rows need the \
             pinned Verus release on PATH"
                .to_owned(),
        );
    }
    matrix(&selected, &absolute(&evidence)?).map(crate::Outcome::Exit)
}

/// The rows one run covers: `--only`, a rotating `--sample`, and the rows
/// anchored in `--changed-path`, with `--shard` fanning the result over jobs.
///
/// Every step is deterministic from its arguments alone, so a CI run and a local
/// rerun of the same commit select the same rows.
fn select(rows: &[Row], args: &EgressMutationsArgs) -> Result<Vec<Row>, String> {
    let filtered: Vec<Row> = rows
        .iter()
        .filter(|row| {
            args.only
                .as_ref()
                .is_none_or(|only| row.name.contains(only.as_str()))
        })
        .copied()
        .collect();
    if filtered.is_empty() {
        return Err(format!(
            "usage: --only {:?} matched no mutation",
            args.only.clone().unwrap_or_default()
        ));
    }
    let shard = args.shard.as_deref().map(parse_shard).transpose()?;
    if !args.changed_path.is_empty() {
        let changed_paths: BTreeSet<&str> = args.changed_path.iter().map(String::as_str).collect();
        let mut changed_rows: Vec<Row> = filtered
            .iter()
            .filter(|row| changed_paths.contains(row.path))
            .copied()
            .collect();
        if let Some(shard) = shard {
            changed_rows = shard_rows(changed_rows, shard);
        }
        // The sample is a per-run choice, not a per-shard one: the caller asks
        // one shard for it so it is still checked exactly N times per commit.
        let mut picked = if let Some(sample) = args.sample {
            sample_rows(filtered, sample, args.sample_seed.as_deref())?
        } else {
            Vec::new()
        };
        for row in changed_rows {
            if !picked.iter().any(|picked| picked.name == row.name) {
                picked.push(row);
            }
        }
        return Ok(picked);
    }
    let mut selected = filtered;
    if let Some(shard) = shard {
        selected = shard_rows(selected, shard);
    }
    if let Some(sample) = args.sample {
        selected = sample_rows(selected, sample, args.sample_seed.as_deref())?;
    }
    Ok(selected)
}

/// One shard of a selection, indexed by position in that selection.
fn shard_rows(rows: Vec<Row>, (index, count): (usize, usize)) -> Vec<Row> {
    rows.into_iter()
        .enumerate()
        .filter(|(position, _)| position % count == index)
        .map(|(_, row)| row)
        .collect()
}

/// A seeded ranking, not a prefix and not a bounded rotation: a different seed
/// almost always picks a different subset, so the ledger's first N are not the
/// only rows ever checked -- but nothing here guarantees a row a turn, and the
/// docs say so. Reproduce one with `--only`.
fn sample_rows(mut rows: Vec<Row>, sample: usize, seed: Option<&str>) -> Result<Vec<Row>, String> {
    let Some(seed) = seed else {
        return Err("usage: --sample needs --sample-seed (CI passes the commit sha)".to_owned());
    };
    if sample == 0 {
        return Err("usage: --sample 0 would check nothing".to_owned());
    }
    rows.sort_by(|left, right| {
        rotation_key(seed, left.name)
            .cmp(&rotation_key(seed, right.name))
            .then(left.name.cmp(right.name))
    });
    rows.truncate(sample);
    Ok(rows)
}

/// `I/N`, as `--shard` spells it.
fn parse_shard(shard: &str) -> Result<(usize, usize), String> {
    let invalid = || format!("usage: --shard {shard:?} is not I/N (I < N, N > 0)");
    let (index, count) = shard.split_once('/').ok_or_else(invalid)?;
    let (index, count) = (
        index.parse::<usize>().map_err(|_| invalid())?,
        count.parse::<usize>().map_err(|_| invalid())?,
    );
    if count == 0 || index >= count {
        return Err(invalid());
    }
    Ok((index, count))
}

/// The rotation position of one row: FNV-1a over `seed:name`. Any stable hash
/// would do; this one needs no dependency.
fn rotation_key(seed: &str, name: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in seed.bytes().chain(b":".iter().copied()).chain(name.bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Prove every pre-mutation anchor is still there, and report the count CI
/// prints. A replacement is never compiled here -- that is `--check-compiles`,
/// and the two are separate modes because this one has to stay cheap enough to
/// run on every commit.
fn check_anchors(root: &Path, rows: &[Row]) -> Result<String, String> {
    let mut sources: BTreeMap<&str, String> = BTreeMap::new();
    for row in rows {
        let text = match sources.get(row.path) {
            Some(text) => text,
            None => {
                let path = root.join(row.path);
                let text = fs::read_to_string(&path)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                sources.entry(row.path).or_insert(text)
            }
        };
        let matches = text.matches(row.old).count();
        if matches != row.anchors {
            return Err(format!(
                "FAIL: stale or ambiguous mutation anchor: {}: {matches}, expected {}",
                row.name, row.anchors
            ));
        }
        if row.old == row.new {
            // A replacement identical to its find text is a no-op mutant: every
            // other check reads it as healthy and only a full matrix run would
            // report it as a surviving mutant (#826). Decidable in plain text, so
            // no formatter is needed -- and a formatter would be guessing the
            // module context of a snippet, which is a guess dressed as a check.
            return Err(format!(
                "FAIL: mutation replacement equals its find text: {}",
                row.name
            ));
        }
    }
    Ok(format!(
        "PASS: {} mutation anchors (find text only; --check-compiles proves a replacement still \
         builds)",
        rows.len()
    ))
}

#[derive(Debug, clap::Args)]
pub struct EgressMutationsArgs {
    /// Verify every anchor still names text that exists, then report the count.
    #[arg(long)]
    check_anchors: bool,
    /// Apply each selected row's replacement to a throwaway copy and require the
    /// target the row runs to build. Proves a row that has stopped compiling
    /// fails here instead of staying "healthy" until someone runs it (#826).
    #[arg(long)]
    check_compiles: bool,
    /// Directory for the per-row logs and `results.json`; it must be fresh. For
    /// `--check-compiles` it is optional and defaults under the mutation target.
    #[arg(long, value_name = "DIR")]
    evidence: Option<PathBuf>,
    /// Run only the rows whose name contains this string.
    #[arg(long, value_name = "NAME")]
    only: Option<String>,
    /// `--check-compiles` on only N of the selected rows, chosen by
    /// `--sample-seed`. Rotates the per-commit gate over the ledger.
    #[arg(long, value_name = "N")]
    sample: Option<usize>,
    /// The rotation seed for `--sample`; CI passes the commit sha.
    #[arg(long, value_name = "SEED")]
    sample_seed: Option<String>,
    /// `--check-compiles` on the rows whose position is `I mod N`, so the whole
    /// ledger can be fanned over jobs.
    #[arg(long, value_name = "I/N")]
    shard: Option<String>,
    /// `--check-compiles` on every row anchored in this repository path, on top
    /// of any `--sample`. Repeat once per changed path (#902).
    #[arg(long, value_name = "PATH")]
    changed_path: Vec<String>,
}

/// The repository this binary was built in: the checkout whose sources the
/// anchors name, and whose `target/` holds the mutation builds.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
    Ok(cwd.join(path))
}

/// `shutil.which`, without a dependency: an executable regular file named
/// `name` on `PATH`.
fn on_path(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|directory| {
        let candidate = directory.join(name);
        fs::metadata(&candidate)
            .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

// --- The matrix -------------------------------------------------------------

/// Run every selected row over one disposable copy, and report the exit status
/// the caller exits with.
fn matrix(rows: &[Row], evidence: &Path) -> Result<i32, String> {
    // Refuse to mix runs: a reused directory would overwrite per-row logs and
    // leave stale rows beside the fresh `results.json`.
    if let Ok(mut entries) = fs::read_dir(evidence)
        && entries.next().is_some()
    {
        return Err(format!(
            "usage: --evidence {} is not empty; use a fresh directory so runs cannot be mixed",
            evidence.display()
        ));
    }
    let root = repo_root();
    // Canonicalize once: the anchors and the `manifest_path` comparison are path
    // comparisons, and `CARGO_MANIFEST_DIR/../..` is spelled with a `..`.
    let root = fs::canonicalize(&root).unwrap_or(root);
    let started = Instant::now();
    let copy = Disposable::create(&root)?;
    // Cargo holds no lock while a test binary runs, so two runs sharing a target
    // dir could rebuild or delete the binary the other is executing -- a false
    // result of exactly the kind this ledger rejects.
    let _lock = Lock::acquire(&root)?;
    let harness_target = root.join(HARNESS_TARGET);
    let proof_target = root.join(PROOF_TARGET);
    fs::create_dir_all(evidence).map_err(|error| format!("{}: {error}", evidence.display()))?;
    for (label, argv, target) in warmups(rows) {
        let target = if target == PROOF_TARGET {
            proof_target.clone()
        } else {
            harness_target.clone()
        };
        let log = evidence.join(format!("warmup-{label}.log"));
        let warm_started = Instant::now();
        let mut command = Process::new(argv[0]);
        command
            .args(&argv[1..])
            .current_dir(&copy.path)
            .env("CARGO_TARGET_DIR", &target);
        let captured = bounded(&mut command, &log, WARMUP_BOUND)?;
        println!(
            "{}",
            json!({
                "warmup": label,
                "command": argv,
                "CARGO_TARGET_DIR": target.to_string_lossy(),
                "exit": captured.status,
                "seconds": seconds(warm_started),
            })
        );
        if captured.status != 0 {
            return Err(format!(
                "egress mutations: the disposable copy's {label} warm-up failed; see {}",
                log.display()
            ));
        }
    }
    let mut results: Vec<Value> = Vec::new();
    for row in rows {
        results.push(run_row(row, &copy.path, &root, &harness_target, evidence));
        write_results(evidence, &results)?;
    }
    let passed = results
        .iter()
        .filter(|result| result["status"] == json!("PASS"))
        .count();
    println!(
        "total: {passed}/{} controls PASS in {}s",
        results.len(),
        seconds(started)
    );
    Ok(if results.is_empty() || passed != results.len() {
        1
    } else {
        0
    })
}

/// `(label, argv, target)` per warm-up the selected rows need. Cold dependencies
/// are a build cost, not a control's verdict, so they compile once here, outside
/// every per-row bound.
fn warmups(rows: &[Row]) -> Vec<(&'static str, Vec<&'static str>, &'static str)> {
    let mut warmups = Vec::new();
    if rows
        .iter()
        .any(|row| matches!(row.run, Run::AgentBin(_) | Run::AgentTest(..)))
    {
        // The units the matrix runs, so each row's build is incremental.
        warmups.push((
            "cargo",
            vec![
                "cargo",
                "test",
                "--locked",
                "-p",
                "agent-vm",
                "--no-run",
                "--bin",
                "agent-vm",
                "--test",
                "config_mounts",
                "--test",
                "git_metadata_mounts",
            ],
            HARNESS_TARGET,
        ));
    }
    if rows.iter().any(|row| matches!(row.run, Run::Proof)) {
        warmups.push((
            "verus",
            vec!["cargo", "verus", "verify", "--locked", "-p", "agent-vm"],
            PROOF_TARGET,
        ));
    }
    if rows.iter().any(|row| matches!(row.run, Run::Crate(_))) {
        warmups.push((
            "harness",
            vec![
                "cargo",
                "build",
                "--locked",
                "-p",
                "agent-vm-harness",
                "--bins",
            ],
            HARNESS_TARGET,
        ));
    }
    if rows.iter().any(|row| matches!(row.run, Run::HarnessLib(_))) {
        warmups.push((
            "harness-lib",
            vec![
                "cargo",
                "test",
                "--locked",
                "-p",
                "agent-vm-harness",
                "--lib",
                "--no-run",
            ],
            HARNESS_TARGET,
        ));
    }
    warmups
}

/// Mutate one file, run the control that must notice, restore the file whatever
/// happened, and report the row.
fn run_row(row: &Row, copy: &Path, root: &Path, harness_target: &Path, evidence: &Path) -> Value {
    let file = copy.join(row.path);
    let log = evidence.join(format!("{}.log", row.name));
    let started = Instant::now();
    let mut result = json!({
        "mutation": row.name,
        "command": control_argv(row),
        "status": "FAIL",
        "exit": Value::Null,
        "seconds": 0.0,
        "evidence": log.to_string_lossy(),
    });
    let original = match fs::read_to_string(&file) {
        Ok(original) => original,
        Err(error) => {
            result["reason"] = json!(format!("{}: {error}", file.display()));
            return result;
        }
    };
    // The same rule `--check-anchors` applied to the checkout, applied to the
    // copy: a file that changed under the run is not mutated blindly.
    let (status, reason, exit) = if original.matches(row.old).count() != row.anchors {
        (
            "FAIL".to_owned(),
            Some(format!("stale or ambiguous mutation anchor: {}", row.name)),
            Value::Null,
        )
    } else {
        let verdict = mutate_and_run(row, &file, &original, copy, root, harness_target, &log);
        // Restoring the copy is not optional: every later row reads the same tree.
        let restored = fs::write(&file, &original);
        match (verdict, restored) {
            (Ok(verdict), Ok(())) => verdict,
            (Ok(_), Err(error)) => (
                "FAIL".to_owned(),
                Some(format!(
                    "restoring {} after the row: {error}",
                    file.display()
                )),
                Value::Null,
            ),
            (Err(failure), _) => ("FAIL".to_owned(), Some(failure), Value::Null),
        }
    };
    result["status"] = json!(status);
    result["exit"] = exit;
    result["seconds"] = json!(seconds(started));
    if let Some(reason) = reason {
        result["reason"] = json!(reason);
    }
    println!("{result}");
    result
}

/// The mutation itself: write the replacement, run the control bounded, and
/// judge what it said.
fn mutate_and_run(
    row: &Row,
    file: &Path,
    original: &str,
    copy: &Path,
    root: &Path,
    harness_target: &Path,
    log: &Path,
) -> Result<(String, Option<String>, Value), String> {
    fs::write(file, original.replace(row.old, row.new))
        .map_err(|error| format!("{}: {error}", file.display()))?;
    let target = root.join(row.run.target_dir());
    let mut header = json!({
        "cwd": copy.to_string_lossy(),
        "command": control_argv(row),
        "CARGO_TARGET_DIR": target.to_string_lossy(),
    });
    if matches!(row.run, Run::Crate(_)) {
        header["build"] = json!(build_argv(row));
    }
    fs::write(log, format!("{header}\n")).map_err(|error| format!("{}: {error}", log.display()))?;
    // The mutated package must be rebuilt from these sources: never trust a
    // fingerprint this run did not produce (#327).
    if let Some(package) = row.run.package() {
        let name = package_name(package);
        let mut clean = Process::new("cargo");
        clean
            .args(["clean", "-p", name])
            .current_dir(copy)
            .env("CARGO_TARGET_DIR", &target);
        let cleaned = bounded(&mut clean, log, CONTROL_BOUND)?;
        append_log(
            log,
            &format!("# cargo clean -p {name}: exit {}\n", cleaned.status),
        )?;
        if cleaned.status != 0 {
            return Err("cargo clean -p failed; the mutation might not be rebuilt".to_owned());
        }
    }
    let (mut status, mut timed_out) = (0, false);
    if matches!(row.run, Run::Crate(_)) {
        // A crate row rebuilds first; the control is then the copy's new binary.
        let argv = build_argv(row);
        let mut build = Process::new(&argv[0]);
        build
            .args(&argv[1..])
            .current_dir(copy)
            .env("CARGO_TARGET_DIR", &target);
        let built = bounded(&mut build, log, CONTROL_BOUND)?;
        append_log(
            log,
            &format!("# {}: exit {}\n", argv.join(" "), built.status),
        )?;
        status = built.status;
        timed_out = built.timed_out;
        if status != 0 || timed_out {
            // A build failure is judged below, as a harness failure, never as a
            // surviving mutant.
            let text = fs::read_to_string(log).unwrap_or_default();
            return Ok(judge(row, status, timed_out, &text, copy));
        }
    }
    let mut command = control_command(row, copy, harness_target)?;
    // The control inherits the row's build directory: the proof gate falls back to
    // a `CARGO_TARGET_DIR` of its own under the copy, and a cold one rebuilds
    // vstd's 2059 proofs for every row.
    command.env("CARGO_TARGET_DIR", &target);
    let run = bounded(&mut command, log, CONTROL_BOUND)?;
    if !timed_out {
        status = run.status;
        timed_out = run.timed_out;
    }
    let text = fs::read_to_string(log).unwrap_or_default();
    Ok(judge(row, status, timed_out, &text, copy))
}

fn judge(
    row: &Row,
    status: i32,
    timed_out: bool,
    text: &str,
    copy: &Path,
) -> (String, Option<String>, Value) {
    let exit = json!(status);
    if timed_out {
        return (
            "FAIL".to_owned(),
            Some("timeout is not fault detection".to_owned()),
            exit,
        );
    }
    if let Some(failure) = compile_failure(text) {
        return (
            "FAIL".to_owned(),
            Some(format!("the mutant was never compiled: {failure}")),
            exit,
        );
    }
    let mut killed = status != 0
        && row.markers.iter().any(|marker| {
            if *marker == LABELED_FAILURE_MARKER {
                labeled_failure(text)
            } else {
                text.contains(marker)
            }
        });
    if matches!(row.run, Run::Proof) {
        // The gate's own rule: the region from cargo's last `Checking agent-vm …`
        // or `Compiling agent-vm …` line to the end of the log.
        let Some(region) = verus_region(text) else {
            return (
                "FAIL".to_owned(),
                Some(
                    "the gate never checked the agent-vm crate; the mutation was never verified"
                        .to_owned(),
                ),
                exit,
            );
        };
        // "10 errors" also contains "0 errors".
        killed = killed && !zero_errors(region) && region.contains("error:");
    }
    if let Some(package) = row.run.package() {
        let target = match row.run {
            // The harness package holds only the crate this row mutates, so the
            // package scope is the target.
            Run::Crate(_) => None,
            _ => Some(mutation_target(row)),
        };
        let artifacts = package_artifacts(text, &copy.join(package), target);
        let name = target.unwrap_or_else(|| package_name(package));
        if artifacts.iter().any(fresh) {
            return (
                "FAIL".to_owned(),
                Some(format!(
                    "cargo reused a fresh {name} artifact; the mutation was never compiled"
                )),
                exit,
            );
        }
        if !artifacts.iter().any(|message| !fresh(message)) {
            return (
                "FAIL".to_owned(),
                Some(format!(
                    "cargo reported no {name} compilation; the mutation was never compiled"
                )),
                exit,
            );
        }
        if status == 0
            && matches!(
                row.run,
                Run::AgentBin(_) | Run::AgentTest(..) | Run::HarnessLib(_)
            )
            && !ran_tests(text)
        {
            // A filter that matches nothing exits 0 with a green "test result: ok"
            // line, which is indistinguishable from a surviving mutant unless it
            // is named. A typo'd filter must never read as "the test did not
            // detect the mutation".
            return (
                "FAIL".to_owned(),
                Some("the killing filter matched no test (harness failure)".to_owned()),
                exit,
            );
        }
    }
    if killed {
        ("PASS".to_owned(), None, exit)
    } else {
        ("FAIL".to_owned(), None, exit)
    }
}

/// Why the mutated target did not build, if it did not.
///
/// A mutant that cannot compile is a harness defect, never a surviving mutant
/// and never a test's failure: a row naming a field that has since been renamed
/// "fails" every time without exercising anything. Syntax, type and name errors
/// all end at cargo's `error: could not compile` line; a typed error catches a
/// message whose summary was elided. The Verus gate is the exception that shapes
/// the second rule: a *failed proof* also makes cargo fail, and it reports
/// `verification results:: … N errors`, a line that only exists after the crate
/// compiled.
fn compile_failure(text: &str) -> Option<String> {
    if let Some(start) = text.find("error[E")
        && let Some(end) = text[start..].find(']')
    {
        return Some(text[start..start + end + 1].to_owned());
    }
    if text.contains(BUILD_FAILED) && !text.contains(VERUS_SUMMARY) {
        return Some("cargo could not compile the mutated target".to_owned());
    }
    None
}

/// One `cargo verus verify` report: from cargo's last `Checking agent-vm …` or
/// `Compiling agent-vm …` status line to the end of the log. The trailing space
/// is what keeps `agent-vm-harness` (a dev-dependency the verifier also builds)
/// out of the region, and with it a `0 errors` line that belongs to vstd.
fn verus_region(text: &str) -> Option<&str> {
    let mut offset = None;
    let mut cursor = 0;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("Checking agent-vm ") || trimmed.starts_with("Compiling agent-vm ") {
            offset = Some(cursor);
        }
        cursor += line.len();
    }
    offset.map(|offset| &text[offset..])
}

/// `\b0 errors\b`, spelled out: `10 errors` must not read as zero.
fn zero_errors(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    let mut index = 0;
    while let Some(found) = tail[index..].find("0 errors") {
        let at = index + found;
        let before = at == 0 || !bytes[at - 1].is_ascii_alphanumeric() && bytes[at - 1] != b'_';
        let after = at + "0 errors".len();
        let following =
            after >= bytes.len() || !bytes[after].is_ascii_alphanumeric() && bytes[after] != b'_';
        if before && following {
            return true;
        }
        index = at + 1;
    }
    false
}

/// Whether cargo reported actually running tests, so a green exit is a real
/// result rather than an unmatched filter.
fn ran_tests(text: &str) -> bool {
    text.lines().any(|line| {
        let Some(rest) = line.trim().strip_prefix("running ") else {
            return false;
        };
        let Some(count) = rest
            .strip_suffix(" tests")
            .or_else(|| rest.strip_suffix(" test"))
        else {
            return false;
        };
        count.parse::<u32>().is_ok_and(|count| count > 0)
    })
}

fn fresh(message: &Value) -> bool {
    message
        .get("fresh")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The compilation events cargo reported for one package, optionally narrowed to
/// one target. The target is named explicitly rather than inferred, so a row
/// cannot pass by compiling a test of the same name in a different binary.
fn package_artifacts(text: &str, package: &Path, target: Option<&str>) -> Vec<Value> {
    text.lines()
        .map(str::trim)
        .filter(|line| line.starts_with('{'))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|message| {
            message.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
        })
        .filter(|message| {
            message
                .get("manifest_path")
                .and_then(Value::as_str)
                .is_some_and(|path| same_file(path, package))
        })
        .filter(|message| {
            target.is_none_or(|target| {
                message
                    .pointer("/target/name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| name == target)
            })
        })
        .collect()
}

fn same_file(path: &str, package: &Path) -> bool {
    let path = Path::new(path);
    match (fs::canonicalize(path), fs::canonicalize(package)) {
        (Ok(a), Ok(b)) => a == b,
        _ => path == package,
    }
}

/// The cargo target whose compilation carries a mutation in this file.
fn mutation_target(row: &Row) -> &str {
    if matches!(row.run, Run::HarnessLib(_)) {
        return "agent_vm_harness";
    }
    match row.path.strip_prefix("crates/agent-vm/tests/") {
        // A `tests/support/` file is not a target: it is compiled into each test
        // binary that `#[path]`-includes it, which the row names. Reading the
        // support file as its own target reported "never compiled" for a mutation
        // cargo had in fact rebuilt.
        Some(stem) if stem.starts_with("support/") => match row.run {
            Run::AgentTest(target, _) => target,
            _ => "agent-vm",
        },
        Some(stem) => stem.trim_end_matches(".rs"),
        None => "agent-vm",
    }
}

fn package_name(package: &str) -> &'static str {
    if package == HARNESS_PACKAGE {
        "agent-vm-harness"
    } else {
        "agent-vm"
    }
}

/// The argv that decides the row, `argv[0]` first, as it is logged.
fn control_argv(row: &Row) -> Vec<String> {
    match row.run {
        Run::AgentBin(filter) => agent_argv(None, filter),
        Run::AgentTest(target, filter) => agent_argv(Some(target), filter),
        Run::Proof => vec![
            "bash".to_owned(),
            "script/test/verus-verification.sh".to_owned(),
            "--repo-gate".to_owned(),
        ],
        Run::ReadAt(argv) | Run::Crate(argv) => argv.iter().map(|arg| (*arg).to_owned()).collect(),
        Run::HarnessLib(filters) => harness_lib_argv(filters),
    }
}

/// `cargo test` for the harness library: the first filter is cargo's TESTNAME;
/// extras follow `--`, where libtest accepts them as additional filters. Cargo's
/// own JSON lets the verdict ask whether *this* mutation was compiled.
fn harness_lib_argv(filters: &[&str]) -> Vec<String> {
    let mut argv: Vec<String> = [
        "cargo",
        "test",
        "--locked",
        "-p",
        "agent-vm-harness",
        "--lib",
        "--message-format=json-render-diagnostics",
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    if let Some((first, rest)) = filters.split_first() {
        argv.push((*first).to_owned());
        if !rest.is_empty() {
            argv.push("--".to_owned());
            argv.extend(rest.iter().map(|filter| (*filter).to_owned()));
        }
    }
    argv
}

/// `cargo build` for a crate row: the mutated harness package, with cargo's own
/// JSON so the verdict can ask whether *this* mutation was compiled. Only a
/// [`Run::Crate`] row builds, and the harness package is the only one it mutates.
fn build_argv(row: &Row) -> Vec<String> {
    debug_assert!(matches!(row.run, Run::Crate(_)));
    build_argv_for(HARNESS_PACKAGE)
}

/// [`build_argv`] for a named package: the harness's own build, or the same
/// command a `--check-compiles` row needs for a harness source it mutates.
fn build_argv_for(package: &str) -> Vec<String> {
    vec![
        "cargo".to_owned(),
        "build".to_owned(),
        "--locked".to_owned(),
        "-p".to_owned(),
        package_name(package).to_owned(),
        "--bins".to_owned(),
        "--message-format=json-render-diagnostics".to_owned(),
    ]
}

fn agent_argv(target: Option<&str>, filter: &str) -> Vec<String> {
    let mut argv: Vec<String> = vec![
        "cargo".to_owned(),
        "test".to_owned(),
        "--locked".to_owned(),
        "-p".to_owned(),
        "agent-vm".to_owned(),
        "--message-format=json-render-diagnostics".to_owned(),
    ];
    match target {
        Some(target) => argv.extend(["--test".to_owned(), target.to_owned()]),
        None => argv.extend(["--bin".to_owned(), "agent-vm".to_owned()]),
    }
    argv.push(filter.to_owned());
    // Only a retargeted launch-plan row is one leaf: `--exact` turns a typo into
    // "0 passed" instead of a neighbour, and `judge`'s `ran_tests` then names the
    // empty selection as a harness failure rather than a surviving mutant.
    if target.is_none() && filter.starts_with(LAUNCH_DRIVEN_PREFIX) {
        argv.extend(["--".to_owned(), "--exact".to_owned()]);
    }
    argv
}

/// The command that decides the row, run in the copy. Every row runs in the copy:
/// `cargo` resolves the workspace from the working directory, and the proof gate
/// resolves its repository root from the script's own relative path, so a row
/// started anywhere else would grade the checkout instead of the mutation.
fn control_command(row: &Row, copy: &Path, harness_target: &Path) -> Result<Process, String> {
    let (program, argv): (PathBuf, Vec<String>) = match row.run {
        // The checkout's own binary: it reads the copy's mutated source from disk.
        Run::ReadAt(argv) => (
            crate::egress_cases::harness_binary(),
            argv.iter().map(|arg| (*arg).to_owned()).collect(),
        ),
        // The copy's rebuilt binary: what it does *is* the mutation.
        Run::Crate(argv) => (
            harness_target.join("debug/harness"),
            argv.iter().map(|arg| (*arg).to_owned()).collect(),
        ),
        // `cargo test` and the Verus gate: `argv[0]` is the program, not an
        // argument.
        _ => {
            let argv = control_argv(row);
            let program = PathBuf::from(&argv[0]);
            (program, argv[1..].to_vec())
        }
    };
    let mut command = Process::new(program);
    command.args(argv).current_dir(copy);
    Ok(command)
}

fn write_results(evidence: &Path, results: &[Value]) -> Result<(), String> {
    let path = evidence.join("results.json");
    let text = serde_json::to_string_pretty(results).map_err(|error| error.to_string())?;
    fs::write(&path, text + "\n").map_err(|error| format!("{}: {error}", path.display()))
}

fn seconds(started: Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 10.0).round() / 10.0
}

fn append_log(log: &Path, text: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|error| format!("{}: {error}", log.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|error| format!("{}: {error}", log.display()))
}

// --- Bounded subprocesses ---------------------------------------------------

struct Captured {
    status: i32,
    timed_out: bool,
}

/// Run `command` with its output appended to `log`, and never wait longer than
/// `bound`. A control that hangs fails the row instead of hanging the gate.
fn bounded(command: &mut Process, log: &Path, bound: Duration) -> Result<Captured, String> {
    let out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|error| format!("{}: {error}", log.display()))?;
    let err = out
        .try_clone()
        .map_err(|error| format!("{}: {error}", log.display()))?;
    command.stdout(Stdio::from(out)).stderr(Stdio::from(err));
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    let deadline = Instant::now() + bound;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(Captured {
                    status: status.code().unwrap_or(-1),
                    timed_out: false,
                });
            }
            Ok(None) => {}
            Err(error) => return Err(format!("{program}: {error}")),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Captured {
                status: -1,
                timed_out: true,
            });
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

// --- The disposable copy ----------------------------------------------------

/// A throwaway copy of the tracked tree, removed when the run ends.
struct Disposable {
    path: PathBuf,
}

impl Disposable {
    /// Copy every tracked file except `vendor/`, which is symlinked instead: it
    /// is upstream's submodules, hundreds of megabytes the controls only read.
    fn create(root: &Path) -> Result<Self, String> {
        let base = root.join("target");
        fs::create_dir_all(&base).map_err(|error| format!("{}: {error}", base.display()))?;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let path = base.join(format!("egress-mutations-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let copy = Disposable { path };
        // `git ls-files -z` writes to a file, never through a pipe: the listing is
        // larger than a pipe buffer, so a bounded wait that did not drain it
        // would deadlock. `--others --exclude-standard` adds the files a port has
        // written but not yet committed: the copy is the *working* tree, and a
        // mutation run must be able to grade the module it is porting before the
        // coordinator commits it.
        let listing = base.join(format!("ls-files-{nanos}.tmp"));
        let mut git = Process::new("git");
        git.args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .current_dir(root);
        let captured = bounded(&mut git, &listing, CONTROL_BOUND)?;
        if captured.status != 0 {
            let _ = fs::remove_file(&listing);
            return Err("git ls-files failed; the disposable copy was not made".to_owned());
        }
        let tracked = fs::read(&listing).map_err(|error| error.to_string())?;
        let _ = fs::remove_file(&listing);
        for name in tracked.split(|byte| *byte == 0) {
            let name = String::from_utf8_lossy(name);
            if name.is_empty() || name.starts_with("vendor/") {
                continue;
            }
            let source = root.join(name.as_ref());
            if !source.is_file() {
                continue;
            }
            let destination = copy.path.join(name.as_ref());
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("{}: {error}", parent.display()))?;
            }
            fs::copy(&source, &destination).map_err(|error| {
                format!("{} -> {}: {error}", source.display(), destination.display())
            })?;
        }
        let vendor = copy.path.join("vendor");
        std::os::unix::fs::symlink(root.join("vendor"), &vendor)
            .map_err(|error| format!("{}: {error}", vendor.display()))?;
        Ok(copy)
    }
}

impl Drop for Disposable {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// The exclusive lock that keeps two runs out of one target dir. Cargo does not
/// hold its own lock while a test binary runs, so a second run could delete the
/// binary the first is executing.
struct Lock {
    file: fs::File,
}

impl Lock {
    fn acquire(root: &Path) -> Result<Self, String> {
        let directory = root.join("target/egress-mutations");
        fs::create_dir_all(&directory)
            .map_err(|error| format!("{}: {error}", directory.display()))?;
        let path = directory.join("run.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        use std::os::fd::AsRawFd;
        // SAFETY: `flock` takes a descriptor this process owns for as long as
        // `file` lives, and the call neither reads nor writes memory.
        let status = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if status != 0 {
            return Err(format!(
                "egress mutations: another egress mutation run holds {}",
                path.display()
            ));
        }
        Ok(Lock { file })
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: as in `acquire`; unlocking a descriptor this process holds is
        // the documented inverse of the lock.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

// --- Proving a replacement still compiles (#826) ----------------------------

/// Build each selected row's replacement in the disposable copy, and fail the
/// run when one of them no longer compiles.
fn check_compiles(rows: &[Row], evidence: Option<&Path>) -> Result<i32, String> {
    if rows.is_empty() {
        return Err("usage: no mutation was selected".to_owned());
    }
    let root = repo_root();
    // Canonicalize once: `manifest_path` comparisons are path comparisons, and
    // `CARGO_MANIFEST_DIR/../..` is spelled with a `..`.
    let root = fs::canonicalize(&root).unwrap_or(root);
    let logs = match evidence {
        Some(directory) => {
            if let Ok(mut entries) = fs::read_dir(directory)
                && entries.next().is_some()
            {
                return Err(format!(
                    "usage: --evidence {} is not empty; use a fresh directory so runs cannot be \
                     mixed",
                    directory.display()
                ));
            }
            fs::create_dir_all(directory)
                .map_err(|error| format!("{}: {error}", directory.display()))?;
            directory.to_path_buf()
        }
        None => compile_logs(&root)?,
    };
    let started = Instant::now();
    let copy = Disposable::create(&root)?;
    let _lock = Lock::acquire(&root)?;
    let harness_target = root.join(HARNESS_TARGET);
    for (label, argv) in check_warmups(rows) {
        let log = logs.join(format!("warmup-{label}.log"));
        let warm_started = Instant::now();
        let mut command = Process::new(&argv[0]);
        command
            .args(&argv[1..])
            .current_dir(&copy.path)
            .env("CARGO_TARGET_DIR", &harness_target);
        let captured = bounded(&mut command, &log, WARMUP_BOUND)?;
        println!(
            "{}",
            json!({
                "warmup": label,
                "command": argv,
                "exit": captured.status,
                "seconds": seconds(warm_started),
            })
        );
        if captured.status != 0 || captured.timed_out {
            return Err(format!(
                "egress mutations: the disposable copy's {label} warm-up failed; see {}",
                log.display()
            ));
        }
    }
    let mut results: Vec<Value> = Vec::new();
    for row in rows {
        results.push(check_row(row, &copy.path, &root, &logs));
        write_results(&logs, &results)?;
    }
    let passed: Vec<&Value> = results
        .iter()
        .filter(|result| result["status"] == json!("PASS"))
        .collect();
    let count = |coverage: &str| {
        passed
            .iter()
            .filter(|result| result["coverage"] == json!(coverage))
            .count()
    };
    let failed = results.len() - passed.len();
    println!(
        "total: {} rows in {}s: {} compiled, {} compiled rust-only (proof code is erased), {} \
         shell-parsed, {failed} failed",
        results.len(),
        seconds(started),
        count("compiled"),
        count("rust-only"),
        count("shell-parsed"),
    );
    if failed > 0 {
        println!("logs: {}", logs.display());
    }
    Ok(if failed == 0 { 0 } else { 1 })
}

/// Where a `--check-compiles` run writes its per-row logs when the caller names
/// no evidence directory. Inside the mutation target, like every other artifact
/// this ledger produces.
fn compile_logs(root: &Path) -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let path = root.join(format!(
        "target/egress-mutations/compile-logs/{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(path)
}

/// The builds one `--check-compiles` run needs before its rows: the crates and
/// targets those rows' checks build. A cold dependency graph is a build cost, not
/// a row's verdict, so it compiles once here, outside every per-row bound.
fn check_warmups(rows: &[Row]) -> Vec<(String, Vec<String>)> {
    let mut targets: BTreeMap<&'static str, ()> = BTreeMap::new();
    let mut bin_test = false;
    let mut bin_build = false;
    let mut harness = false;
    let mut harness_lib = false;
    for row in rows {
        match compile_check(row) {
            Ok(Check::AgentTarget { target, .. }) => {
                if target == "agent-vm" {
                    bin_test = true;
                } else {
                    targets.insert(target, ());
                }
            }
            Ok(Check::AgentRustOnly) => bin_build = true,
            Ok(Check::HarnessCrate) => harness = true,
            Ok(Check::HarnessLib) => harness_lib = true,
            Ok(Check::Shell) | Err(_) => {}
        }
    }
    let mut warmups = Vec::new();
    if bin_test || !targets.is_empty() {
        let mut argv: Vec<String> = ["cargo", "test", "--locked", "-p", "agent-vm", "--no-run"]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect();
        if bin_test {
            argv.extend(["--bin".to_owned(), "agent-vm".to_owned()]);
        }
        for target in targets.keys() {
            argv.extend(["--test".to_owned(), (*target).to_owned()]);
        }
        warmups.push(("agent-vm".to_owned(), argv));
    }
    if bin_build {
        warmups.push((
            "agent-vm-bin".to_owned(),
            [
                "cargo", "build", "--locked", "-p", "agent-vm", "--bin", "agent-vm",
            ]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect(),
        ));
    }
    if harness {
        warmups.push(("harness".to_owned(), build_argv_for(HARNESS_PACKAGE)));
    }
    if harness_lib {
        warmups.push((
            "harness-lib".to_owned(),
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "agent-vm-harness",
                "--lib",
                "--no-run",
            ]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect(),
        ));
    }
    warmups
}

/// What "still compiles" means for one row, and the contract that makes the
/// answer trustworthy: which package to clean, which target directory to build
/// in, and which artifact cargo must report.
///
/// This is deliberately *not* `Row::run.package()`: that describes the matrix's
/// control, and a proof row's control is Verus in `target/verus` while its Rust
/// precheck is a plain build in the mutation target.
#[derive(Debug)]
enum Check {
    /// The `agent-vm` bin or test target the row runs: production code and every
    /// `#[cfg(test)]` module in one build.
    AgentTarget {
        argv: Vec<String>,
        target: &'static str,
    },
    /// A proof row's Rust half: `cargo build` of the bin. `verus!` proof and spec
    /// code is erased here, so a verifier-side error survives this check -- that
    /// is `Run::Proof`'s own gate, not this one.
    AgentRustOnly,
    /// A harness source: a `Run::Crate` row's crate, or a `Run::ReadAt` row whose
    /// mutated file is harness Rust that the prebuilt control reads as text. It is
    /// still Rust the crate has to compile.
    HarnessCrate,
    /// A harness library test: `cargo test --lib --no-run`, because a `--bins`
    /// build never compiles the `#[cfg(test)]` library code a [`Run::HarnessLib`]
    /// row mutates.
    HarnessLib,
    /// A shell fixture: `bash -n`, which is the same question for a language
    /// without a compiler.
    Shell,
}

/// The compile check for one row, or why this row has none: a path with no
/// contract must fail the row rather than pass it unchecked (#826).
fn compile_check(row: &Row) -> Result<Check, String> {
    let cargo_test = |selector: [&str; 2]| -> Vec<String> {
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "agent-vm",
            selector[0],
            selector[1],
            "--no-run",
            "--message-format=json-render-diagnostics",
        ]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect()
    };
    Ok(match row.run {
        Run::AgentBin(_) => Check::AgentTarget {
            argv: cargo_test(["--bin", "agent-vm"]),
            target: "agent-vm",
        },
        Run::AgentTest(target, _) => Check::AgentTarget {
            argv: cargo_test(["--test", target]),
            target,
        },
        Run::Proof => Check::AgentRustOnly,
        Run::Crate(_) => Check::HarnessCrate,
        Run::HarnessLib(_) => Check::HarnessLib,
        Run::ReadAt(_) if row.path.ends_with(".sh") => Check::Shell,
        // The prebuilt controls read these files at run time, so the row's own
        // control grades the *text* -- but the crate still has to compile it.
        Run::ReadAt(_) if row.path.starts_with("crates/harness/") => Check::HarnessCrate,
        Run::ReadAt(_) if row.path.starts_with("crates/agent-vm/") => Check::AgentTarget {
            argv: cargo_test(["--bin", "agent-vm"]),
            target: "agent-vm",
        },
        Run::ReadAt(_) => {
            return Err(format!(
                "no compile contract for {}: teach `--check-compiles` what this row mutates",
                row.path
            ));
        }
    })
}

impl Check {
    /// The package `cargo clean -p` removes, or `None` where nothing is built.
    fn package(&self) -> Option<&'static str> {
        match self {
            Self::AgentTarget { .. } | Self::AgentRustOnly => Some(AGENT_PACKAGE),
            Self::HarnessCrate | Self::HarnessLib => Some(HARNESS_PACKAGE),
            Self::Shell => None,
        }
    }

    /// The cargo target whose compilation carries the mutation, or `None` for a
    /// package-wide artifact.
    fn artifact_target(&self) -> Option<&'static str> {
        match self {
            Self::AgentTarget { target, .. } => Some(target),
            Self::AgentRustOnly => Some("agent-vm"),
            Self::HarnessLib => Some("agent_vm_harness"),
            Self::HarnessCrate | Self::Shell => None,
        }
    }

    fn argv(&self, row: &Row) -> Vec<String> {
        match self {
            Self::AgentTarget { argv, .. } => argv.clone(),
            Self::AgentRustOnly => [
                "cargo",
                "build",
                "--locked",
                "-p",
                "agent-vm",
                "--bin",
                "agent-vm",
                "--message-format=json-render-diagnostics",
            ]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect(),
            // `Run::Crate`'s build, which is also the crate a `ReadAt` row's Rust
            // lives in.
            Self::HarnessCrate => build_argv_for(HARNESS_PACKAGE),
            Self::HarnessLib => [
                "cargo",
                "test",
                "--locked",
                "-p",
                "agent-vm-harness",
                "--lib",
                "--no-run",
                "--message-format=json-render-diagnostics",
            ]
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect(),
            Self::Shell => vec!["bash".to_owned(), "-n".to_owned(), row.path.to_owned()],
        }
    }

    /// The coverage this row's check buys, in the run's own vocabulary.
    fn coverage(&self) -> &'static str {
        match self {
            Self::AgentTarget { .. } | Self::HarnessCrate | Self::HarnessLib => "compiled",
            // Named so the summary cannot be read as "the ledger verifies".
            Self::AgentRustOnly => "rust-only",
            Self::Shell => "shell-parsed",
        }
    }

    fn describe(&self, row: &Row) -> String {
        let argv = self.argv(row);
        match self {
            Self::AgentRustOnly => format!(
                "{} (rust-only: proof and spec code is erased here)",
                argv.join(" ")
            ),
            _ => argv.join(" "),
        }
    }
}

/// Apply one replacement, build it, and judge the build. The copy is restored
/// whatever happened, because every later row reads the same tree.
///
/// The status starts at `FAIL` and is only ever *earned*: a row that could not be
/// read, anchored, written or restored is a failure with its own message, never a
/// silent skip.
fn check_row(row: &Row, copy: &Path, root: &Path, logs: &Path) -> Value {
    let file = copy.join(row.path);
    let log = logs.join(format!("{}.log", row.name));
    let started = Instant::now();
    let mut result = json!({
        "mutation": row.name,
        "check": Value::Null,
        "status": "FAIL",
        "exit": Value::Null,
        "seconds": 0.0,
        "evidence": log.to_string_lossy(),
    });
    let check = match compile_check(row) {
        Ok(check) => check,
        Err(reason) => {
            result["reason"] = json!(reason);
            println!("{result}");
            return result;
        }
    };
    result["check"] = json!(check.describe(row));
    result["coverage"] = json!(check.coverage());
    let original = match fs::read_to_string(&file) {
        Ok(original) => original,
        Err(error) => {
            result["reason"] = json!(format!("{}: {error}", file.display()));
            println!("{result}");
            return result;
        }
    };
    if original.matches(row.old).count() != row.anchors {
        result["reason"] = json!(format!("stale or ambiguous mutation anchor: {}", row.name));
        println!("{result}");
        return result;
    }
    let written = fs::write(&file, original.replace(row.old, row.new));
    let verdict = written
        .map_err(|error| format!("{}: {error}", file.display()))
        .and_then(|()| build_mutation(row, &check, copy, root, &log));
    // Restoring the copy is not optional: every later row reads the same tree.
    let restored = fs::write(&file, &original);
    match (verdict, restored) {
        (Ok((exit, reason)), Ok(())) => {
            result["status"] = json!(if reason.is_none() { "PASS" } else { "FAIL" });
            result["exit"] = exit;
            if let Some(reason) = reason {
                result["reason"] = json!(reason);
            }
        }
        (Ok(_), Err(error)) => {
            result["reason"] = json!(format!(
                "restoring {} after the row: {error}",
                file.display()
            ));
        }
        (Err(failure), _) => result["reason"] = json!(failure),
    }
    result["seconds"] = json!(seconds(started));
    println!("{result}");
    result
}

/// The build itself: `cargo clean -p`, the target the check names, and the rules
/// that keep a stale artifact from answering "compiles" for a source it never
/// saw. Every compiling check builds in the one mutation target, so the warm-up
/// and the rows agree about where the artifacts are.
fn build_mutation(
    row: &Row,
    check: &Check,
    copy: &Path,
    root: &Path,
    log: &Path,
) -> Result<(Value, Option<String>), String> {
    let argv = check.argv(row);
    let target = root.join(HARNESS_TARGET);
    let mut header = json!({
        "cwd": copy.to_string_lossy(),
        "command": argv,
        "CARGO_TARGET_DIR": target.to_string_lossy(),
        "coverage": check.coverage(),
    });
    header["mutation"] = json!(row.name);
    fs::write(log, format!("{header}\n")).map_err(|error| format!("{}: {error}", log.display()))?;
    let mut build = Process::new(&argv[0]);
    build
        .args(&argv[1..])
        .current_dir(copy)
        .env("CARGO_TARGET_DIR", &target);
    let Some(package) = check.package() else {
        // `bash -n`: parse the mutated shell and report its status. Nothing is
        // cleaned or fingerprinted because nothing is compiled.
        let parsed = bounded(&mut build, log, CONTROL_BOUND)?;
        let exit = json!(parsed.status);
        let reason = (parsed.status != 0 || parsed.timed_out)
            .then(|| format!("the replacement is not valid shell: {}", row.name));
        return Ok((exit, reason));
    };
    let name = package_name(package);
    let mut clean = Process::new("cargo");
    clean
        .args(["clean", "-p", name])
        .current_dir(copy)
        .env("CARGO_TARGET_DIR", &target);
    let cleaned = bounded(&mut clean, log, CONTROL_BOUND)?;
    append_log(
        log,
        &format!("# cargo clean -p {name}: exit {}\n", cleaned.status),
    )?;
    if cleaned.status != 0 {
        return Err("cargo clean -p failed; the replacement might not be rebuilt".to_owned());
    }
    let built = bounded(&mut build, log, CONTROL_BOUND)?;
    append_log(
        log,
        &format!("# {}: exit {}\n", argv.join(" "), built.status),
    )?;
    let exit = json!(built.status);
    let text = fs::read_to_string(log).unwrap_or_default();
    if built.timed_out {
        return Ok((
            exit,
            Some("the build did not finish inside its bound".to_owned()),
        ));
    }
    if let Some(failure) = compile_failure(&text) {
        return Ok((
            exit,
            Some(format!("the replacement does not compile: {failure}")),
        ));
    }
    if built.status != 0 {
        return Ok((
            exit,
            Some("the build failed without a recognizable compile error".to_owned()),
        ));
    }
    let target_name = check.artifact_target();
    let artifacts = package_artifacts(&text, &copy.join(package), target_name);
    let name = target_name.unwrap_or_else(|| package_name(package));
    if artifacts.iter().any(fresh) {
        return Ok((
            exit,
            Some(format!(
                "cargo reused a fresh {name} artifact; the replacement was never compiled"
            )),
        ));
    }
    if !artifacts.iter().any(|message| !fresh(message)) {
        return Ok((
            exit,
            Some(format!(
                "cargo reported no {name} compilation; the replacement was never compiled"
            )),
        ));
    }
    Ok((exit, None))
}

/// The exit status a failed command asks for, when it asks for one of its own:
/// an inconclusive refusal (another run, a missing toolchain) is not the same
/// answer as a surviving mutant.
pub fn failure_status(error: &str) -> Option<i32> {
    error.starts_with("egress mutations: ").then_some(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(
        only: Option<&str>,
        sample: Option<usize>,
        seed: Option<&str>,
        shard: Option<&str>,
    ) -> EgressMutationsArgs {
        EgressMutationsArgs {
            check_anchors: false,
            check_compiles: true,
            evidence: None,
            only: only.map(str::to_owned),
            sample,
            sample_seed: seed.map(str::to_owned),
            shard: shard.map(str::to_owned),
            changed_path: Vec::new(),
        }
    }

    /// Eight rows, so a shard or sample can be a strict subset.
    fn synthetic() -> Vec<Row> {
        (0..8)
            .map(|index| Row {
                name: Box::leak(format!("row-{index}").into_boxed_str()),
                path: "crates/agent-vm/src/main.rs",
                old: "a",
                new: "b",
                run: Run::ReadAt(&[]),
                markers: &[],
                anchors: 1,
            })
            .collect()
    }

    fn names(rows: &[Row]) -> Vec<String> {
        rows.iter().map(|row| row.name.to_owned()).collect()
    }

    #[test]
    fn every_shard_is_a_disjoint_partition_of_the_selection() {
        let rows = synthetic();
        let mut seen: Vec<String> = Vec::new();
        for index in 0..4 {
            let shard = format!("{index}/4");
            let part = select(&rows, &args(None, None, None, Some(&shard))).expect("a valid shard");
            assert_eq!(part.len(), 2, "shard {shard} was not a quarter");
            for name in names(&part) {
                assert!(!seen.contains(&name), "{name} ran in two shards");
                seen.push(name);
            }
        }
        assert_eq!(seen.len(), rows.len(), "a shard dropped a row");
    }

    #[test]
    fn a_sample_is_stable_for_its_seed_and_moves_with_it() {
        let rows = synthetic();
        let first = select(&rows, &args(None, Some(3), Some("commit-a"), None)).expect("seeded");
        let again = select(&rows, &args(None, Some(3), Some("commit-a"), None)).expect("seeded");
        assert_eq!(
            names(&first),
            names(&again),
            "the same seed must pick the same rows"
        );
        assert_eq!(first.len(), 3);
        // A different commit moves the window: over several seeds the sample must
        // not stay pinned to the ledger's first three rows.
        let mut observed: Vec<String> = Vec::new();
        for seed in ["commit-b", "commit-c", "commit-d", "commit-e", "commit-f"] {
            let sample = select(&rows, &args(None, Some(3), Some(seed), None)).expect("seeded");
            for name in names(&sample) {
                if !observed.contains(&name) {
                    observed.push(name);
                }
            }
        }
        assert_eq!(
            observed.len(),
            rows.len(),
            "rotation never reached every row"
        );
    }

    /// #902: a commit's changed paths add their rows to the seeded sample, and
    /// `--shard` splits the changed rows across jobs while one shard keeps the
    /// sample.
    #[test]
    fn changed_paths_add_rows_to_the_sample_and_shards_split_only_them() {
        let rows: Vec<Row> = (0..8)
            .map(|index| Row {
                name: Box::leak(format!("row-{index}").into_boxed_str()),
                path: Box::leak(format!("path-{index}.rs").into_boxed_str()),
                old: "a",
                new: "b",
                run: Run::ReadAt(&[]),
                markers: &[],
                anchors: 1,
            })
            .collect();
        let all_paths: Vec<String> = (0..8).map(|index| format!("path-{index}.rs")).collect();
        let sample =
            select(&rows, &args(None, Some(2), Some("commit-a"), None)).expect("a seeded sample");
        let missing = (0..8)
            .find(|index| {
                let name = format!("row-{index}");
                !sample.iter().any(|row| row.name == name)
            })
            .expect("two rows are outside a sample of two of eight");
        let missing_name = format!("row-{missing}");
        let mut one_changed = args(None, Some(2), Some("commit-a"), None);
        one_changed.changed_path = vec![format!("path-{missing}.rs")];
        let selected = select(&rows, &one_changed).expect("sample plus the changed row");
        assert_eq!(selected.len(), 3);
        assert!(selected.iter().any(|row| row.name == missing_name));
        for row in &sample {
            assert!(selected.iter().any(|picked| picked.name == row.name));
        }

        let mut overlapping = args(None, Some(2), Some("commit-a"), None);
        overlapping.changed_path = all_paths.clone();
        assert_eq!(
            select(&rows, &overlapping)
                .expect("union without duplicates")
                .len(),
            rows.len(),
            "a changed path already in the sample must not duplicate the row"
        );

        // Shards split the changed rows; one shard owns the sample.
        let mut seen: Vec<String> = Vec::new();
        for index in 0..4 {
            let shard = format!("{index}/4");
            let mut shard_args = args(None, None, None, Some(&shard));
            shard_args.changed_path = all_paths.clone();
            let part = select(&rows, &shard_args).expect("a valid shard");
            for name in names(&part) {
                assert!(!seen.contains(&name), "{name} ran in two shards");
                seen.push(name);
            }
        }
        seen.sort();
        assert_eq!(seen, names(&rows), "the shards dropped or duplicated a row");

        let mut sampled_shard = args(None, Some(2), Some("commit-a"), Some("0/4"));
        sampled_shard.changed_path = all_paths.clone();
        let part = select(&rows, &sampled_shard).expect("sample on one shard");
        for row in &sample {
            assert!(
                part.iter().any(|picked| picked.name == row.name),
                "sharding must not drop the sample"
            );
        }

        let mut unmatched = args(None, None, None, Some("0/2"));
        unmatched.changed_path = vec!["no/such/path.rs".to_owned()];
        assert!(
            select(&rows, &unmatched)
                .expect("a changed path with no rows selects nothing")
                .is_empty()
        );
    }

    fn row(name: &'static str, path: &'static str, old: &'static str, new: &'static str) -> Row {
        Row {
            name,
            path,
            old,
            new,
            run: Run::ReadAt(&[]),
            markers: &[],
            anchors: 1,
        }
    }

    /// #889: a control that returns `Err` prints `{label}: FAIL: {error}` with
    /// its own label, so a fixed `harness:` marker could never match it. The
    /// direction is both ways: the shape is credited, and nothing looser is.
    #[test]
    fn a_label_prefixed_failure_is_a_killed_mutant() {
        let mut row = row("labeled-failure", "crates/agent-vm/src/main.rs", "a", "b");
        row.markers = &[LABELED_FAILURE_MARKER];
        let copy = fixture("labeled-failure");
        let text = "egress supervisor: FAIL: No such file or directory (os error 2)\n";
        let (status, reason, _) = judge(&row, 1, false, text, &copy);
        assert_eq!(status, "PASS", "{reason:?}");
        assert!(
            !text.contains("harness: FAIL: "),
            "the retired literal is exactly what the marker used to require"
        );
        for text in ["FAIL: no label\n", "test result: FAILED\n"] {
            let (status, reason, _) = judge(&row, 1, false, text, &copy);
            assert_eq!(
                status, "FAIL",
                "{text:?} is not a labeled failure: {reason:?}"
            );
        }
    }

    /// A scratch tree under `target/`, so a control that reads files never
    /// touches the checkout.
    fn fixture(label: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("egress-anchors-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create the fixture");
        path
    }

    /// The negative control for the literal no-op rule: a replacement equal to
    /// its find text is a mutation nothing would notice, and a real replacement
    /// over the same anchor still passes.
    #[test]
    fn a_no_op_replacement_is_refused_and_a_real_one_accepted() {
        let root = fixture("no-op");
        fs::write(root.join("src.rs"), "let guard = 1;\n").expect("write the fixture");
        let real = row("real", "src.rs", "let guard = 1;", "let guard = 2;");
        check_anchors(&root, std::slice::from_ref(&real)).expect("a real replacement passes");
        let no_op = row("no-op", "src.rs", "let guard = 1;", "let guard = 1;");
        let error = check_anchors(&root, &[no_op]).expect_err("a no-op replacement");
        assert!(
            error.contains("replacement equals its find text"),
            "{error}"
        );
        let stale = row("stale", "src.rs", "let guard = 9;", "let guard = 2;");
        let error = check_anchors(&root, &[stale]).expect_err("an absent anchor");
        assert!(error.contains("stale or ambiguous"), "{error}");
        let _ = fs::remove_dir_all(&root);
    }

    /// The negative control for the compile verdict: the two shapes cargo reports
    /// a failed build in, and the two it must not read as one.
    #[test]
    fn a_failed_build_is_recognized_and_a_failed_control_is_not() {
        assert_eq!(
            compile_failure("error[E0308]: mismatched types\n...").as_deref(),
            Some("error[E0308]")
        );
        assert_eq!(
            compile_failure("error: could not compile `agent-vm` (bin \"agent-vm\")").as_deref(),
            Some("cargo could not compile the mutated target")
        );
        // A failed *proof* also makes cargo exit non-zero; it compiled.
        assert!(
            compile_failure(
                "error: could not compile `agent-vm`\nverification results:: 3 verified, 1 errors"
            )
            .is_none()
        );
        assert!(compile_failure("test result: FAILED. 3 passed; 1 failed").is_none());
    }

    /// Every class of row has a compile contract, and the six rows whose mutated
    /// file is harness Rust get the harness build rather than a shell parse.
    #[test]
    fn every_row_shape_has_a_compile_contract() {
        let shell = row("shell", "script/test/fixtures/egress-probe.sh", "a", "b");
        assert!(matches!(compile_check(&shell), Ok(Check::Shell)));
        let data = row("data", "crates/harness/src/egress_run.rs", "a", "b");
        assert!(matches!(compile_check(&data), Ok(Check::HarnessCrate)));
        let mut harness_lib = row(
            "harness-lib",
            "crates/harness/src/egress_probe.rs",
            "a",
            "b",
        );
        harness_lib.run =
            Run::HarnessLib(&["egress_probe::tests::the_http_wire_is_framed_exactly"]);
        let check = compile_check(&harness_lib).expect("a harness lib row has a compile contract");
        assert!(matches!(check, Check::HarnessLib));
        assert_eq!(check.coverage(), "compiled");
        assert_eq!(check.package(), Some("crates/harness/Cargo.toml"));
        assert_eq!(check.artifact_target(), Some("agent_vm_harness"));
        assert_eq!(
            check.argv(&harness_lib),
            vec![
                "cargo",
                "test",
                "--locked",
                "-p",
                "agent-vm-harness",
                "--lib",
                "--no-run",
                "--message-format=json-render-diagnostics",
            ]
        );
        assert_eq!(
            control_argv(&harness_lib),
            vec![
                "cargo",
                "test",
                "--locked",
                "-p",
                "agent-vm-harness",
                "--lib",
                "--message-format=json-render-diagnostics",
                "egress_probe::tests::the_http_wire_is_framed_exactly",
            ]
        );
        assert_eq!(harness_lib.run.package(), Some("crates/harness/Cargo.toml"));
        assert_eq!(
            harness_lib.run.target_dir(),
            "target/egress-mutations/target"
        );
        assert!(
            check_warmups(&[harness_lib]).iter().any(|(label, argv)| {
                label == "harness-lib"
                    && argv
                        == &[
                            "cargo",
                            "test",
                            "--locked",
                            "-p",
                            "agent-vm-harness",
                            "--lib",
                            "--no-run",
                        ]
                        .iter()
                        .map(|arg| (*arg).to_owned())
                        .collect::<Vec<String>>()
            }),
            "the harness lib compile check warms its own test build"
        );
        let agent = row("agent", "crates/agent-vm/src/config.rs", "a", "b");
        assert!(matches!(
            compile_check(&agent),
            Ok(Check::AgentTarget {
                target: "agent-vm",
                ..
            })
        ));
        let unmapped = row("unmapped", "docs/adr/0001-x.md", "a", "b");
        let error = compile_check(&unmapped).expect_err("an unmapped path");
        assert!(error.contains("no compile contract"), "{error}");

        // A proof row's Rust half, and the whole contract around it: the crate it
        // cleans, the target cargo must report, the build it runs and the coverage
        // it claims. Removing any of those has to fail this control.
        let mut proof = row("proof", "crates/agent-vm/src/config.rs", "a", "b");
        proof.run = Run::Proof;
        let check = compile_check(&proof).expect("a proof row has a compile contract");
        assert!(matches!(check, Check::AgentRustOnly));
        assert_eq!(check.coverage(), "rust-only");
        assert_eq!(check.package(), Some("crates/agent-vm/Cargo.toml"));
        assert_eq!(check.artifact_target(), Some("agent-vm"));
        assert_eq!(
            check.argv(&proof),
            vec![
                "cargo",
                "build",
                "--locked",
                "-p",
                "agent-vm",
                "--bin",
                "agent-vm",
                "--message-format=json-render-diagnostics",
            ]
        );
    }

    #[test]
    fn selection_refuses_what_it_cannot_honour() {
        let rows = synthetic();
        let unseeded = select(&rows, &args(None, Some(2), None, None)).expect_err("no seed");
        assert!(unseeded.contains("--sample needs --sample-seed"));
        let empty = select(&rows, &args(None, Some(0), Some("seed"), None)).expect_err("zero");
        assert!(empty.contains("--sample 0"));
        for shard in ["4/4", "0/0", "1", "a/b", "/4", "0/"] {
            let refused =
                select(&rows, &args(None, None, None, Some(shard))).expect_err("a malformed shard");
            assert!(refused.contains("is not I/N"), "{shard}: {refused}");
        }
        let unmatched = select(&rows, &args(Some("no such row"), None, None, None))
            .expect_err("an unmatched --only");
        assert!(unmatched.contains("matched no mutation"));
    }

    /// §7.1: each launch-plan control runs one exact leaf of the `agent-vm` bin
    /// target.
    ///
    /// The retarget replaces the rows that ran the C target, which §7.5 trims, so
    /// a leftover one has to fail here rather than as "never compiled" in a
    /// 3-hour matrix. `--exact` is the other half: a group filter would let a row
    /// pass while a neighbouring leaf failed. Every other row keeps libtest's
    /// substring selection, which is why the flag is asserted on the produced argv
    /// in both directions.
    #[test]
    fn the_launch_plan_controls_run_one_exact_leaf_of_the_bin_target() {
        // Spelled in two pieces so §7.1's audit — `git grep -c` must report 19 and
        // then 0 — counts ledger rows and not this guard.
        const TRIMMED: &str = concat!("config_launch", "_driven");
        let rows = ledger();
        let exact = ["--".to_owned(), "--exact".to_owned()];
        let mut driven: Vec<(&str, &str)> = Vec::new();
        for row in &rows {
            let Run::AgentBin(filter) = row.run else {
                if let Run::AgentTest(target, _) = row.run {
                    assert_ne!(
                        target, TRIMMED,
                        "{} still runs the trimmed target",
                        row.name
                    );
                }
                assert!(!control_argv(row).ends_with(&exact), "{}", row.name);
                continue;
            };
            if !filter.starts_with(LAUNCH_DRIVEN_PREFIX) {
                assert!(!control_argv(row).ends_with(&exact), "{}", row.name);
                continue;
            }
            assert_eq!(
                control_argv(row),
                vec![
                    "cargo",
                    "test",
                    "--locked",
                    "-p",
                    "agent-vm",
                    "--message-format=json-render-diagnostics",
                    "--bin",
                    "agent-vm",
                    filter,
                    "--",
                    "--exact",
                ],
                "{}",
                row.name
            );
            assert!(
                matches!(
                    compile_check(row),
                    Ok(Check::AgentTarget {
                        target: "agent-vm",
                        ..
                    })
                ),
                "{} does not compile-check the bin target",
                row.name
            );
            driven.push((row.name, filter));
        }
        assert_eq!(driven.len(), 42, "the ledger has 42 launch-plan controls");
        let mut filters: Vec<&str> = driven.iter().map(|(_, filter)| *filter).collect();
        filters.sort_unstable();
        filters.dedup();
        assert_eq!(filters.len(), 18, "18 distinct leaves cover the 42 rows");
        assert!(
            rows.iter().any(|row| matches!(
                row.run,
                Run::AgentBin(filter) if !filter.starts_with(LAUNCH_DRIVEN_PREFIX)
            )),
            "the non-driven bin controls are still there and unchanged"
        );
    }
}
