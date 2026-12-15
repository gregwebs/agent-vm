//! The project allowance record, read side: one facade over one authority file.
//!
//! `$HOME/.config/agent-vm/allowances.json` holds **project allowances** — egress
//! authority bound to one project's path identity (CONTEXT.md). This module is
//! its whole read side: the launch takes [`for_launch`]'s view into the one
//! policy computation, `agent-vm access` asks [`ProjectAllowances::covers`] which
//! refusals a record names, and `agent-vm doctor` prints [`doctor_section`].
//! PR 2's writer and runtime `apply` land behind this same facade.
//!
//! Three functions, one query and three accessors are the entire interface. That
//! is the deletion test: without this module the schema, the trust measurement,
//! the reopen rule, damage classification, the coverage table and all of the
//! wording would reappear in `run.rs`, `access_cmd.rs` and `doctor.rs`.
//!
//! # Three levels, kept apart (ADR-0065 P5)
//!
//! * **Recorded** — a usable record for this project names the entry's
//!   destination. This is [`ProjectAllowances::covers`]: pure, syntactic, and the
//!   only level this release computes.
//! * **Admissible** — the runtime's own evaluator would admit the flow under a
//!   policy containing that record. Never computed in production; it exists as
//!   the tests' oracle.
//! * **Applied** — this session's runtime had the record in force. Unknowable
//!   here, which is why the ACTION cell says "not confirmed for this session"
//!   rather than claiming the session allowed anything.
//!
//! `covers` errs towards *not recorded* wherever it cannot be exact, and every
//! conservative negative has a named test. It is deliberately not a mirror of
//! the runtime's destination predicate: it compares destinations only
//! like-for-like, which is what makes the claim shrink-only.
//!
//! # A broken store never fails a launch
//!
//! Every state other than `Absent` produces exactly one notice, and every one of
//! them leaves the launch with its configured authority. The two launch
//! refusals that exist are the guard's (ADR-0065 E1/E2), not this module's.

mod apply;
mod store;

#[cfg(test)]
pub(crate) use apply::{GrantRefusalReason, NextLaunchReason};
/// The live allowance controller: one policy computation, one confirmed swap.
pub(crate) use apply::{
    GrantResult, LiveAllowances, Offer, PolicyUpdater, PromptGrant, ReportStream, RevokeResult,
    SessionAllowancesSnapshot, WireAllowance, demoted_sentence,
};

/// The store's file name, spelled once: the guard measures the same file this
/// module reads, so a rename cannot leave one of them looking at a path that no
/// longer exists.
pub(crate) use store::FILE;
/// The store's record bound, shared with the live next-launch answer set.
pub(crate) use store::MAX_RECORDS;
/// The writer's handle, opaque outside this facade: no caller can name a path
/// into the host configuration directory or inspect a [`store::Store`].
pub(crate) use store::StoreHandle;

use std::path::{Path, PathBuf};

use anyhow::anyhow;
use serde::{Deserialize, Serialize};

use microsandbox_network::policy::{
    Action, Destination as RuleDestination, Direction, DomainName, NetworkPolicy, Protocol, Rule,
};

use crate::authority_manifest::refusal_clause;
use crate::egress_grammar::AllowanceError;
use crate::egress_hostname::{HostnameAllowance, InterceptedPorts, domain_rules};
use crate::egress_policy::Allowance;
use crate::image_pin::ProjectId;
use crate::project::ProjectDir;
use crate::refusal::{Destination, GuestName, Kind, RefusalEntry};

/// How many unusable destinations the one warning names before it counts the
/// rest. Three is enough to identify a typo or a stale spelling; the rest are a
/// number, because a hand-edited file can hold thousands (ADR-0065 §5.3).
const NAMED_UNUSABLE: usize = 3;

/// One usable record: a canonical destination and when it was recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectAllowance {
    destination: Allowance,
    recorded_ms: i64,
}

impl ProjectAllowance {
    pub(crate) fn destination(&self) -> &Allowance {
        &self.destination
    }

    pub(crate) fn recorded_ms(&self) -> i64 {
        self.recorded_ms
    }
}

/// One project's usable records, deduplicated by parsed value, in file order.
///
/// This is D7's set: the facade hands the policy computation a set and the
/// computation merges it, so neither side names the other's authority type.
#[derive(Debug, Default)]
pub(crate) struct ProjectAllowances {
    entries: Vec<ProjectAllowance>,
}

impl ProjectAllowances {
    /// Test-only since the live controller adopts whole records; kept as the
    /// set's own view so a test can name what it holds without reaching into it.
    #[cfg(test)]
    pub(crate) fn destinations(&self) -> impl Iterator<Item = &Allowance> {
        self.entries.iter().map(ProjectAllowance::destination)
    }

    /// The whole records, for the live controller's boot adoption: it needs the
    /// record's timestamp as well as its destination, and only the records this
    /// launch actually adopted (B1).
    pub(crate) fn entries(&self) -> &[ProjectAllowance] {
        &self.entries
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// ADR-0065 P5's *recorded* level: does a usable record for this project
    /// name this refusal's destination?
    ///
    /// The first matching record in file order wins, because that is the record
    /// the ACTION cell names. Every gate below is syntactic — protocol, port,
    /// CIDR membership, exact name, and the runtime's own site/name-source
    /// vocabulary — so the answer never depends on the launch policy, the DNS
    /// cache or any session state.
    pub(crate) fn covers(&self, entry: &RefusalEntry) -> Option<Coverage<'_>> {
        if entry.key.kind != Kind::NetworkDenial || entry.layer == "platform" {
            return None;
        }
        let ports = self.intercepted_ports();
        match &entry.key.destination {
            // A DNS query names no address, so only a name rule can answer, and
            // the runtime's own pure predicate is the probe (ADR-0065 §5.3).
            Destination::DnsName { name } => {
                if entry.last_site != "dns-query" {
                    return None;
                }
                let domain: DomainName = name.parse().ok()?;
                self.entries
                    .iter()
                    .find(|record| admits_dns_query(record, &domain, ports.as_ref()))
                    .map(Coverage::Recorded)
            }
            _ => {
                let probe = probe(entry)?;
                self.entries
                    .iter()
                    .find(|record| {
                        rules_of(record, ports.as_ref())
                            .iter()
                            .any(|rule| admits(rule, &probe))
                    })
                    .map(Coverage::Recorded)
            }
        }
    }

    /// A set built from spellings: the seam `network`'s and `access`'s tests
    /// use to hand the policy computation records without a file. Test-only,
    /// because a production caller must never assemble a set the schema did not
    /// check.
    #[cfg(test)]
    pub(crate) fn for_tests(spellings: &[&str]) -> Self {
        let mut entries: Vec<ProjectAllowance> = Vec::new();
        for text in spellings {
            let destination = Allowance::parse(text).expect(text);
            if !entries.iter().any(|held| held.destination == destination) {
                entries.push(ProjectAllowance {
                    destination,
                    recorded_ms: 0,
                });
            }
        }
        Self { entries }
    }

    /// The port set a hostname record's rules are built from: every recorded
    /// hostname contributes, exactly as the launch's own producer does, so a
    /// bare recorded name covers the ports a *recorded* `tcp://NAME:PORT` adds
    /// and no others (ADR-0065 §4.3).
    fn intercepted_ports(&self) -> Option<InterceptedPorts> {
        let names: Vec<HostnameAllowance> = self
            .entries
            .iter()
            .filter_map(|record| match &record.destination {
                Allowance::Address(_) => None,
                Allowance::Hostname(hostname) => Some(hostname.clone()),
            })
            .collect();
        InterceptedPorts::for_hostnames(&names)
    }
}

/// ADR-0065 P5's levels, now that a live session can confirm one. "Admissible"
/// is never a variant: it exists only as a test oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Coverage<'a> {
    /// A usable record names the destination; this session's runtime has not
    /// confirmed a post-refusal revision for it.
    Recorded(&'a ProjectAllowance),
    /// This session's runtime confirmed a revision **after** the refusal, so the
    /// allowance was in force when the flow was refused.
    Applied {
        scope: AllowanceScope,
        destination: Allowance,
        recorded_ms: i64,
        revision: u64,
        /// Set when a `--project` grant was applied to the live session and then
        /// demoted to session scope because the store write failed (Ruling 2, N2).
        not_recorded_error: Option<String>,
    },
}

/// One live session's in-memory allowance: a destination and when it was granted.
/// Never written to disk (R5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionAllowance {
    destination: Allowance,
    granted_ms: i64,
}

impl SessionAllowance {
    pub(crate) fn new(destination: Allowance, granted_ms: i64) -> Self {
        Self {
            destination,
            granted_ms,
        }
    }

    pub(crate) fn destination(&self) -> &Allowance {
        &self.destination
    }

    pub(crate) fn granted_ms(&self) -> i64 {
        self.granted_ms
    }
}

/// Which allowance table a grant, revoke or coverage query names.
///
/// `All` is the revoke-only selection of both tables; grant and coverage carry
/// only `Session` or `Project`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum AllowanceScope {
    Session,
    Project,
    All,
}

impl AllowanceScope {
    /// The scope a destination's entry lives in. Project wins when both tables
    /// name it: that is the entry that survives this launch.
    pub(crate) fn of_tables(in_project: bool) -> Self {
        if in_project {
            Self::Project
        } else {
            Self::Session
        }
    }

    pub(crate) fn removes_session(self) -> bool {
        matches!(self, Self::Session | Self::All)
    }

    pub(crate) fn removes_project(self) -> bool {
        matches!(self, Self::Project | Self::All)
    }
}

impl std::fmt::Display for AllowanceScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Session => "session",
            Self::Project => "project",
            Self::All => "all",
        })
    }
}

impl std::str::FromStr for AllowanceScope {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "session" => Ok(Self::Session),
            "project" => Ok(Self::Project),
            "all" => Ok(Self::All),
            _ => Err("unknown allowance scope"),
        }
    }
}

/// Why a refusal entry cannot become an allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CannotAllow {
    /// Not a tenant network denial: a platform rule or another kind of refusal.
    NotNetworkDenial(String),
    /// A hostname the runtime only ever saw through plain HTTP, so no port can
    /// filter it without also admitting every name on that port.
    PlainHttpHostname,
    /// A destination whose site this release will not turn into a rule.
    SiteNotAllowable { site: String },
    /// The spelling does not parse as an allowance.
    InvalidDestination(AllowanceError),
}

impl CannotAllow {
    /// One escaped line for a terminal.
    pub(crate) fn line(&self) -> String {
        let text = match self {
            Self::NotNetworkDenial(reason) => {
                format!("this refusal is not a network denial this command can allow ({reason})")
            }
            Self::PlainHttpHostname => {
                "this hostname was seen over plain HTTP, so an allowance cannot name a port for \
                 it without allowing every name on that port"
                    .to_owned()
            }
            Self::SiteNotAllowable { site } => {
                // The site is the runtime's wire value as a forged record may
                // carry it, so it is escaped here, at the one place the variant
                // becomes text — the same policy `RefusalEntry::reason()` uses.
                // The caller prints this line as it is (#598).
                let site = crate::config::escape_str(site);
                format!(
                    "this refusal was observed at {site}, which this command cannot turn into an allowance"
                )
            }
            Self::InvalidDestination(error) => {
                format!("this refusal's destination is not a form agent-vm can allow ({error})")
            }
        };
        crate::one_line::text(&text).to_string()
    }
}

impl std::fmt::Display for CannotAllow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.line())
    }
}

/// Everything one command learned about the store, ready to render.
///
/// The notice is part of the value rather than something the caller derives, so
/// no caller can reveal a store problem twice or in two words.
#[derive(Debug)]
pub(crate) struct ProjectView {
    /// Where a `--project` grant is written. Carried with the view so the file it
    /// read and the file it writes are one path (Ruling 1, B3).
    store: StoreHandle,
    file: Option<PathBuf>,
    allowances: ProjectAllowances,
    notice: Option<String>,
}

/// Resolve the host store handle (`$HOME/.config/agent-vm`) **without** reading
/// `allowances.json`, so `LiveSession::start` receives it before `for_launch`
/// reads the file (ADR-0064 AC9, Ruling 1).
pub(crate) fn host_store_handle() -> StoreHandle {
    StoreHandle::host()
}

impl ProjectView {
    pub(crate) fn store_handle(&self) -> StoreHandle {
        self.store.clone()
    }

    pub(crate) fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    pub(crate) fn allowances(&self) -> &ProjectAllowances {
        &self.allowances
    }

    /// Escaped, one line, with no `warning: ` prefix: the caller owns that
    /// framing, and it differs per command.
    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// An empty view: a command with no store.
    ///
    /// `access ignores` reads adoption and never a grant tier, so it builds this
    /// instead of opening `allowances.json` — a damaged store must not change or
    /// silence a listing that never asked it anything.
    pub(crate) fn empty() -> Self {
        Self {
            store: StoreHandle::without_a_store(),
            file: None,
            allowances: ProjectAllowances::default(),
            notice: None,
        }
    }

    /// A view with records and, optionally, a notice: the seam `access`'s tests
    /// use to render a covered row without a file.
    #[cfg(test)]
    pub(crate) fn for_tests(spellings: &[&str], recorded_ms: i64, notice: Option<&str>) -> Self {
        let mut allowances = ProjectAllowances::for_tests(spellings);
        for entry in &mut allowances.entries {
            entry.recorded_ms = recorded_ms;
        }
        Self {
            store: StoreHandle::without_a_store(),
            file: Some(PathBuf::from("/home/a/.config/agent-vm/allowances.json")),
            allowances,
            notice: notice.map(str::to_owned),
        }
    }

    /// Write a `--project` grant on `tokio::task::spawn_blocking` (Ruling 4, M3).
    ///
    /// The caller is a launcher or a CLI branch on a Tokio worker, and the store
    /// write waits on a filesystem lock: holding a worker for that would stall
    /// every other task on the same runtime.
    pub(crate) async fn record_async(
        &self,
        project: &ProjectDir,
        destination: &Allowance,
        recorded_ms: i64,
    ) -> anyhow::Result<ProjectAllowance> {
        record(self.store.clone(), project, destination, recorded_ms).await
    }

    /// Delete a project record on `tokio::task::spawn_blocking`. `Ok(true)` means
    /// a record was removed.
    pub(crate) async fn forget_async(
        &self,
        project: &ProjectId,
        destination: &Allowance,
    ) -> anyhow::Result<bool> {
        forget(self.store.clone(), project, destination).await
    }

    /// A view at a temporary directory, with a handle that writes to the same
    /// place it read: the seam every writer test uses.
    #[cfg(test)]
    pub(crate) fn at_dir_for_tests(dir: &Path, project: &ProjectId) -> Self {
        let store = store::Store::at(dir);
        let mut view = from_read(store.read(), store.file(), project);
        view.store = StoreHandle::at_for_tests(dir);
        view
    }
}

/// Store one project allowance, off the runtime's worker threads.
pub(crate) async fn record(
    store: StoreHandle,
    project: &ProjectDir,
    destination: &Allowance,
    recorded_ms: i64,
) -> anyhow::Result<ProjectAllowance> {
    let id = ProjectId::of(project).as_str().to_owned();
    // The path, not its text: the writer owns the UTF-8 gate (R8), so a
    // non-UTF-8 project is refused inside `record_path` before anything is locked.
    let path = project.path().to_owned();
    let written = destination.clone();
    let requested = destination.clone();
    let outcome =
        tokio::task::spawn_blocking(move || store.record_path(&id, &path, &written, recorded_ms))
            .await
            .map_err(|error| anyhow!("the project allowance write stopped: {error}"))?
            .map_err(|error| anyhow!("{}", error.line()))?;
    Ok(ProjectAllowance {
        destination: requested,
        recorded_ms: outcome.recorded_ms(),
    })
}

/// Delete one project allowance, off the runtime's worker threads.
pub(crate) async fn forget(
    store: StoreHandle,
    project: &ProjectId,
    destination: &Allowance,
) -> anyhow::Result<bool> {
    let id = project.as_str().to_owned();
    let destination = destination.clone();
    let outcome = tokio::task::spawn_blocking(move || store.forget(&id, &destination))
        .await
        .map_err(|error| anyhow!("the project allowance write stopped: {error}"))?
        .map_err(|error| anyhow!("{}", error.line()))?;
    Ok(matches!(outcome, store::ForgetOutcome::Removed))
}

/// The launch's view: this project's recorded allowances, or why there are none.
pub(crate) fn for_launch(project: &ProjectDir) -> ProjectView {
    host_view(&ProjectId::of(project))
}

/// The same view for a command that has only the identity.
pub(crate) fn host_view(project: &ProjectId) -> ProjectView {
    let (store, host_error) = host_store();
    view(store.as_ref(), host_error, project)
}

fn host_store() -> (Option<store::Store>, Option<anyhow::Error>) {
    match store::Store::host() {
        Ok(store) => (store, None),
        Err(error) => (None, Some(error)),
    }
}

/// One read, one classification, one notice at most.
fn view(
    store: Option<&store::Store>,
    host_error: Option<anyhow::Error>,
    project: &ProjectId,
) -> ProjectView {
    let Some(store) = store else {
        // `$HOME` unset is not a problem to report: no user config is read at
        // all then (ADR-0038), so there is nothing to be wrong with.
        return ProjectView {
            store: StoreHandle::without_a_store(),
            file: None,
            allowances: ProjectAllowances::default(),
            notice: host_error.map(|error| {
                format!(
                    "project allowances not read: {}",
                    crate::one_line::text(&format!("{error:#}"))
                )
            }),
        };
    };
    let mut view = from_read(store.read(), store.file(), project);
    view.store = StoreHandle::of(store);
    view
}

/// The classification turned into a view. Separate from [`view`] so a test can
/// drive every read state without a filesystem, which is what keeps the wording
/// and the selection testable on their own.
fn from_read(read: store::Read, file: PathBuf, project: &ProjectId) -> ProjectView {
    let (allowances, notice) = match read {
        store::Read::Absent => (ProjectAllowances::default(), None),
        store::Read::Current { records, .. } => {
            let (allowances, unusable) = select(&records, project);
            let notice = unusable_notice(&file, &unusable);
            (allowances, notice)
        }
        store::Read::Newer { v, .. } => (
            ProjectAllowances::default(),
            Some(format!(
                "project allowances not applied: {} was written by a newer agent-vm (version {v}); this version applies none of it",
                crate::one_line::quoted_path(&file)
            )),
        ),
        store::Read::NotUsed(problem) => (
            ProjectAllowances::default(),
            Some(problem_notice(&file, &problem)),
        ),
    };
    ProjectView {
        // Attached by `view`, which holds the store; a test's `from_read` view
        // writes only through `at_dir_for_tests`.
        store: StoreHandle::without_a_store(),
        file: Some(file),
        allowances,
        notice,
    }
}

/// This project's usable records and the spellings that did not parse.
///
/// A record for another project is neither: it is not an error and not ours
/// (ADR-0065 P2), which is what makes a moved or copied project inherit nothing.
fn select(
    records: &[store::StoredRecord],
    project: &ProjectId,
) -> (ProjectAllowances, Vec<(String, AllowanceError)>) {
    let mut entries: Vec<ProjectAllowance> = Vec::new();
    let mut unusable: Vec<(String, AllowanceError)> = Vec::new();
    for record in records
        .iter()
        .filter(|record| record.project == project.as_str())
    {
        match Allowance::parse(&record.destination) {
            Ok(destination) => {
                // Canonical value, not text: `10.0.0.5` and `10.0.0.5/32` are
                // one allowance, exactly as `resolve` deduplicates them.
                if !entries.iter().any(|held| held.destination == destination) {
                    entries.push(ProjectAllowance {
                        destination,
                        recorded_ms: record.recorded_ms,
                    });
                }
            }
            Err(error) => {
                if !unusable.iter().any(|(text, _)| text == &record.destination) {
                    unusable.push((record.destination.clone(), error));
                }
            }
        }
    }
    (ProjectAllowances { entries }, unusable)
}

/// The one warning for records this build cannot parse.
fn unusable_notice(file: &Path, unusable: &[(String, AllowanceError)]) -> Option<String> {
    let (first, rest) = unusable.split_first()?;
    let named: Vec<String> = std::iter::once(first)
        .chain(rest.iter())
        .take(NAMED_UNUSABLE)
        .map(|(text, error)| format!("\"{}\" ({error})", crate::config::escape_str(text)))
        .collect();
    let mut sentence = format!(
        "{} project allowance(s) in {} not applied: {}",
        unusable.len(),
        crate::one_line::quoted_path(file),
        named.join(", ")
    );
    if unusable.len() > NAMED_UNUSABLE {
        sentence.push_str(&format!(" and {} more", unusable.len() - NAMED_UNUSABLE));
    }
    Some(sentence)
}

/// The one warning for a file that exists but is not in force (ADR-0065 §5.3).
fn problem_notice(file: &Path, problem: &store::Problem) -> String {
    let file = crate::one_line::quoted_path(file);
    match problem {
        store::Problem::Damaged(damage) => format!(
            "project allowances not applied: {file} could not be used ({}); this version does not repair it — move it aside to start over",
            damage.clause()
        ),
        store::Problem::Untrusted(refusal) => format!(
            "project allowances not applied: {file} {}; a guest or another account may have written it, so review it before removing it",
            refusal_clause(refusal)
        ),
        store::Problem::Unreadable(error) => {
            format!("project allowances not applied: {file} could not be read ({error})")
        }
        store::Problem::Unsettled => format!(
            "project allowances not applied: {file} changed while being read; the next launch reads it again"
        ),
    }
}

/// What one refusal entry would have to name, when it names something this
/// query can compare at all.
enum Target<'a> {
    Address(std::net::IpAddr),
    Name(&'a str),
}

struct Probe<'a> {
    protocol: Protocol,
    port: Option<u16>,
    target: Target<'a>,
}

/// The entry's destination as a comparable probe, or `None` when this release
/// never answers "recorded" for that shape (ADR-0065 §5.3's gated sites).
fn probe(entry: &RefusalEntry) -> Option<Probe<'_>> {
    match &entry.key.destination {
        Destination::Address {
            protocol,
            ip: Some(ip),
            port,
        } if matches!(entry.last_site.as_str(), "tcp-syn" | "udp" | "icmp") => Some(Probe {
            protocol: wire_protocol(protocol)?,
            port: *port,
            // `to_canonical` is the runtime's `normalize_ip_addr`: a v4-mapped
            // v6 address is the v4 address for a `Cidr` rule.
            target: Target::Address(ip.to_canonical()),
        }),
        Destination::Host {
            protocol,
            name,
            port: Some(port),
        } if protocol == "tcp"
            && matches!(entry.last_site.as_str(), "tls-sni" | "tcp-hostname")
            && entry.name.as_ref().is_some_and(|name| name.source == "sni") =>
        {
            Some(Probe {
                protocol: Protocol::Tcp,
                port: Some(*port),
                target: Target::Name(name),
            })
        }
        _ => None,
    }
}

/// The runtime's wire protocol value, for the four a rule can filter on.
fn wire_protocol(wire: &str) -> Option<Protocol> {
    match wire {
        "tcp" => Some(Protocol::Tcp),
        "udp" => Some(Protocol::Udp),
        "icmpv4" => Some(Protocol::Icmpv4),
        "icmpv6" => Some(Protocol::Icmpv6),
        _ => None,
    }
}

/// One record's rules, from the launch's own producers.
///
/// Nothing here re-implements rule assembly: an address record's rule is
/// `EgressAllowance::rule`, and a hostname record's are `domain_rules` over the
/// recorded port set.
fn rules_of(record: &ProjectAllowance, ports: Option<&InterceptedPorts>) -> Vec<Rule> {
    match &record.destination {
        Allowance::Address(address) => vec![address.rule()],
        Allowance::Hostname(hostname) => match ports {
            Some(ports) => domain_rules(std::slice::from_ref(hostname), ports),
            None => Vec::new(),
        },
    }
}

/// The record-level syntactic test.
///
/// Destinations are compared only like-for-like — `Cidr` against an address,
/// `Domain` against a name — so a rule that the runtime would match through the
/// DNS cache, or a `Cidr` rule against a hostname probe, is *never* recorded.
/// That is the conservative direction: it can only refuse to claim coverage.
fn admits(rule: &Rule, probe: &Probe<'_>) -> bool {
    rule.action == Action::Allow
        && matches!(rule.direction, Direction::Egress | Direction::Any)
        && (rule.protocols.is_empty() || rule.protocols.contains(&probe.protocol))
        && match probe.port {
            None => rule.ports.is_empty(),
            Some(port) => {
                rule.ports.is_empty() || rule.ports.iter().any(|range| range.contains(port))
            }
        }
        && match (&rule.destination, &probe.target) {
            (RuleDestination::Cidr(network), Target::Address(address)) => {
                network.contains(*address)
            }
            (RuleDestination::Domain(domain), Target::Name(name)) => domain.as_str() == *name,
            _ => false,
        }
}

/// A DNS query answered by one record: the runtime's pure predicate over that
/// record's own rules, which is a probe of the grammar and not the launch policy.
fn admits_dns_query(
    record: &ProjectAllowance,
    name: &DomainName,
    ports: Option<&InterceptedPorts>,
) -> bool {
    let policy = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: rules_of(record, ports),
    };
    policy.evaluate_dns_query(name, Protocol::Udp, 53) == Action::Allow
}

/// The decision facts of one attempt, and nothing else.
///
/// Two callers ask the same question from different material: `access allow` (and
/// the prompt, and `doctor`) has a whole `RefusalEntry`, while ingestion has only
/// the runtime record it just decoded and no row yet. Passing the facts keeps a
/// future rule from reading an ID, a timestamp, a revision or a count that the
/// record path would have had to invent.
pub(crate) struct GrantableAttempt<'a> {
    /// The runtime's platform-vs-tenant wire value.
    pub(crate) layer: &'a str,
    pub(crate) kind: Kind,
    pub(crate) destination: &'a Destination,
    /// The latest attempt's site, which is the only one a decision may read.
    pub(crate) site: &'a str,
    /// The latest attempt's guest-supplied name evidence.
    pub(crate) evidence: Option<&'a GuestName>,
}

impl<'a> GrantableAttempt<'a> {
    /// The attempt one row records.
    pub(crate) fn of(entry: &'a RefusalEntry) -> Self {
        Self {
            layer: &entry.layer,
            kind: entry.key.kind,
            destination: &entry.key.destination,
            site: &entry.last_site,
            evidence: entry.name.as_ref(),
        }
    }
}

/// What one attempt could become, before the row-only reason text is attached.
///
/// Separate from [`CannotAllow`] for exactly one reason: a "[not a] network
/// denial" refusal carries the row's own sentence, and only a caller with a row
/// can render it. Splitting the decision from that attachment is what lets the
/// record path reuse the decision with no row at all.
pub(crate) enum Grantable {
    Allowance(Allowance),
    NotNetworkDenial,
    /// A hostname the runtime only ever saw through plain HTTP.
    PlainHttpHostname,
    /// A destination whose site this release will not turn into a rule.
    SiteNotAllowable {
        site: String,
    },
    /// The spelling does not parse as an allowance.
    InvalidDestination(AllowanceError),
}

/// The allowance this attempt would become, or why it cannot become one.
///
/// This is the one place the two vocabularies meet: the refusal feed's
/// destination and the grammar's `Allowance`. The result is checked to round-trip
/// through the same canonical comparison `covers` uses, so a name this command
/// would grant is a name `covers` can later recognise.
pub(crate) fn grantable_attempt(attempt: &GrantableAttempt<'_>) -> Grantable {
    if attempt.layer == "platform" || attempt.kind != Kind::NetworkDenial {
        return Grantable::NotNetworkDenial;
    }
    match attempt.destination {
        Destination::DnsName { name } => {
            if attempt.site != "dns-query" {
                return Grantable::SiteNotAllowable {
                    site: attempt.site.to_owned(),
                };
            }
            let Ok(domain) = name.parse::<DomainName>() else {
                return Grantable::InvalidDestination(AllowanceError::MalformedAddress);
            };
            let allowance = match Allowance::parse(name) {
                Ok(allowance) => allowance,
                Err(error) => return Grantable::InvalidDestination(error),
            };
            if !matches!(&allowance, Allowance::Hostname(hostname) if hostname.domain() == &domain)
            {
                return Grantable::InvalidDestination(AllowanceError::MalformedAddress);
            }
            Grantable::Allowance(allowance)
        }
        Destination::Host {
            protocol,
            name,
            port: Some(port),
        } => {
            if protocol != "tcp"
                || !matches!(attempt.site, "tls-sni" | "tcp-hostname")
                || !attempt
                    .evidence
                    .is_some_and(|evidence| evidence.source == "sni")
            {
                return Grantable::PlainHttpHostname;
            }
            let spelling = format!("tcp://{name}:{port}");
            let allowance = match Allowance::parse(&spelling) {
                Ok(allowance) => allowance,
                Err(error) => return Grantable::InvalidDestination(error),
            };
            if !matches!(&allowance, Allowance::Hostname(hostname) if hostname.domain().as_str() == name)
            {
                return Grantable::InvalidDestination(AllowanceError::MalformedAddress);
            }
            Grantable::Allowance(allowance)
        }
        Destination::Host { .. } => Grantable::PlainHttpHostname,
        Destination::Address {
            protocol,
            ip: Some(ip),
            port,
        } => {
            if !matches!(attempt.site, "tcp-syn" | "udp" | "icmp") {
                return Grantable::SiteNotAllowable {
                    site: attempt.site.to_owned(),
                };
            }
            let ip = ip.to_canonical();
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            let spelling = match (protocol.as_str(), port) {
                ("tcp" | "udp", Some(port)) => format!("{protocol}://[{ip}/{prefix}]:{port}"),
                ("tcp" | "udp", None) => format!("{protocol}://{ip}/{prefix}"),
                ("icmpv4" | "icmpv6", None) => format!("{ip}/{prefix}"),
                _ => {
                    return Grantable::SiteNotAllowable {
                        site: attempt.site.to_owned(),
                    };
                }
            };
            match Allowance::parse(&spelling) {
                Ok(allowance) => Grantable::Allowance(allowance),
                Err(error) => Grantable::InvalidDestination(error),
            }
        }
        Destination::Address { ip: None, .. } => Grantable::SiteNotAllowable {
            site: attempt.site.to_owned(),
        },
    }
}

/// [`grantable_attempt`] for a row, with the row's own sentence attached to the
/// one refusal that needs it.
pub(crate) fn grantable_destination(entry: &RefusalEntry) -> Result<Allowance, CannotAllow> {
    match grantable_attempt(&GrantableAttempt::of(entry)) {
        Grantable::Allowance(allowance) => Ok(allowance),
        Grantable::NotNetworkDenial => Err(CannotAllow::NotNetworkDenial(entry.reason())),
        Grantable::PlainHttpHostname => Err(CannotAllow::PlainHttpHostname),
        Grantable::SiteNotAllowable { site } => Err(CannotAllow::SiteNotAllowable { site }),
        Grantable::InvalidDestination(error) => Err(CannotAllow::InvalidDestination(error)),
    }
}

/// Whether one record admits this entry, over an explicit port set.
///
/// `covers` computes the port set from the records it holds; a live session must
/// compute it over every *confirmed* hostname in both tables first (m3), so the
/// per-record test is separate and takes that set.
fn entry_admitted_by(
    record: &ProjectAllowance,
    entry: &RefusalEntry,
    ports: Option<&InterceptedPorts>,
) -> bool {
    match &entry.key.destination {
        Destination::DnsName { name } => {
            if entry.last_site != "dns-query" {
                return false;
            }
            match name.parse::<DomainName>() {
                Ok(domain) => admits_dns_query(record, &domain, ports),
                Err(_) => false,
            }
        }
        _ => match probe(entry) {
            Some(probe) => rules_of(record, ports)
                .iter()
                .any(|rule| admits(rule, &probe)),
            None => false,
        },
    }
}

impl ProjectView {
    /// ADR-0065 P5's *applied* level: a confirmed live revision, or the recorded
    /// fallback.
    ///
    /// A revision confirms an allowance only when it is **greater than** the
    /// refusal's own `last_revision`: a record in force at boot (`rev 1`) did not
    /// apply to a flow the runtime refused at `rev 1`. `None` never confirms.
    /// The port set is computed over every confirmed hostname in both tables
    /// before either table is searched (m3), so a hostname confirmed in one table
    /// makes the other table's rule for the same port work.
    pub(crate) fn covers_in_session<'a>(
        &'a self,
        entry: &RefusalEntry,
        live: Option<&crate::allowances::apply::SessionAllowancesSnapshot>,
    ) -> Option<Coverage<'a>> {
        if entry.key.kind != Kind::NetworkDenial || entry.layer == "platform" {
            return None;
        }
        if let Some(snapshot) = live {
            let confirmed_hostnames: Vec<HostnameAllowance> = snapshot
                .project
                .iter()
                .chain(snapshot.session.iter())
                .filter(|item| item.revision.is_some())
                .filter_map(|item| match Allowance::parse(&item.destination).ok()? {
                    Allowance::Hostname(hostname) => Some(hostname),
                    Allowance::Address(_) => None,
                })
                .collect();
            let ports = InterceptedPorts::for_hostnames(&confirmed_hostnames);

            for (scope, item) in snapshot
                .project
                .iter()
                .map(|item| (AllowanceScope::Project, item))
                .chain(
                    snapshot
                        .session
                        .iter()
                        .map(|item| (AllowanceScope::Session, item)),
                )
            {
                let Some(revision) = item.revision else {
                    continue;
                };
                // M7: only a revision after the refusal confirms it.
                let confirmed_after_refusal = revision > entry.last_revision;
                if !confirmed_after_refusal {
                    continue;
                }
                let Ok(destination) = Allowance::parse(&item.destination) else {
                    continue;
                };
                let record = ProjectAllowance {
                    destination: destination.clone(),
                    recorded_ms: item.granted_ms,
                };
                if entry_admitted_by(&record, entry, ports.as_ref()) {
                    return Some(Coverage::Applied {
                        scope,
                        destination,
                        recorded_ms: item.granted_ms,
                        revision,
                        not_recorded_error: item.not_recorded_error.clone(),
                    });
                }
            }
        }
        self.allowances.covers(entry)
    }
}

#[cfg(test)]
mod tests;

// ---------------------------------------------------------------------------
// `agent-vm doctor`
// ---------------------------------------------------------------------------

/// The doctor section and, when the store is not in use, the error that makes
/// doctor exit nonzero *after* printing every later section.
///
/// `doctor` reports what is on the host rather than what a launch would do, so
/// this reads the same one store the launch reads and names every state —
/// including the ones that are not this build's fault. A store this build cannot
/// use is a failure to report; a newer file, an unparseable destination and an
/// orphan are facts, not failures.
pub(crate) fn doctor_section(project: Option<&ProjectDir>) -> (String, Option<anyhow::Error>) {
    let (store, host_error) = host_store();
    doctor_section_from(
        store.as_ref().map(store::Store::file),
        store.as_ref().map(store::Store::read),
        host_error,
        project.map(ProjectId::of),
    )
}

/// The classification turned into a section. Separate from [`doctor_section`] so
/// a test can drive every read state, `Unsettled` included, without a writer to
/// race: the state and the failure it returns are one decision, and a mutant
/// that printed the notice without the failure would otherwise survive.
fn doctor_section_from(
    file: Option<PathBuf>,
    read: Option<store::Read>,
    host_error: Option<anyhow::Error>,
    project: Option<ProjectId>,
) -> (String, Option<anyhow::Error>) {
    let mut section = String::from("==> project allowances\n");
    let (Some(file), Some(read)) = (file, read) else {
        match host_error {
            // No `$HOME` means no user config is read at all (ADR-0038), so
            // there is no store to be wrong — but a user who set `$HOME` to
            // something unusable needs to know why nothing was read.
            None => section.push_str("file: not checked ($HOME is not set)"),
            Some(error) => {
                section.push_str(&format!(
                    "file: not read ({})",
                    crate::one_line::text(&format!("{error:#}"))
                ));
                return (
                    section,
                    Some(anyhow!(
                        "project allowance store not read; see project allowances section"
                    )),
                );
            }
        }
        return (section, None);
    };
    let path = crate::one_line::path(&file);
    let failure = |section: String| {
        (
            section,
            Some(anyhow!(
                "project allowance store is not in use; see project allowances section"
            )),
        )
    };
    match read {
        store::Read::Absent => {
            section.push_str(&format!("file: {path} (absent; nothing recorded)"));
            (section, None)
        }
        store::Read::NotUsed(problem) => {
            let state = match &problem {
                store::Problem::Damaged(damage) => {
                    format!("could not be used ({})", damage.clause())
                }
                store::Problem::Untrusted(refusal) => refusal_clause(refusal),
                store::Problem::Unreadable(error) => format!("could not be read ({error})"),
                store::Problem::Unsettled => {
                    section.push_str(&format!(
                        "file: {path} (changed while being read; not used)"
                    ));
                    return failure(section);
                }
            };
            section.push_str(&format!("file: {path} (not used: {state})"));
            failure(section)
        }
        store::Read::Current { records, mode } => {
            section.push_str(&format!(
                "file: {path} (version 1, mode {mode:04o}{})",
                mode_clause(mode)
            ));
            describe_records(&mut section, &records, project.as_ref());
            (section, None)
        }
        store::Read::Newer { v, records } => {
            section.push_str(&format!(
                "file: {path} (written by a newer agent-vm, version {v}; not applied)"
            ));
            // Counted from the records this build could read: a newer file's
            // extra fields must not hide the sizes of the tables it holds.
            describe_records(&mut section, &records, project.as_ref());
            (section, None)
        }
    }
}

/// What the file's mode means for a reader, in the two cases worth saying. Only
/// the group/other bits are a warning; anything else is simply not what
/// agent-vm would write.
fn mode_clause(mode: u32) -> &'static str {
    if mode & 0o044 != 0 {
        "; group- or other-readable, agent-vm writes 0600"
    } else if mode != 0o600 {
        "; agent-vm writes 0600"
    } else {
        ""
    }
}

/// `this project`, `other projects`, `orphaned` and `unknown`, in one pass over
/// the records.
fn describe_records(
    section: &mut String,
    records: &[store::StoredRecord],
    project: Option<&ProjectId>,
) {
    let ours: Vec<&store::StoredRecord> = records
        .iter()
        .filter(|record| project.is_some_and(|project| record.project == project.as_str()))
        .collect();
    section.push_str(&format!("\nthis project: {}", ours.len()));
    for record in &ours {
        match Allowance::parse(&record.destination) {
            Ok(destination) => section.push_str(&format!(
                "\n  {}  recorded {}",
                crate::config::escape_str(&destination.to_string()),
                recorded_at(record.recorded_ms)
            )),
            Err(error) => section.push_str(&format!(
                "\n  {}  not applied: {error}",
                crate::config::escape_str(&record.destination)
            )),
        }
    }

    // Every project that is not this one, in file order, with its own count.
    let mut others: Vec<(&str, usize)> = Vec::new();
    for record in records {
        if project.is_some_and(|project| record.project == project.as_str()) {
            continue;
        }
        match others.iter_mut().find(|(path, _)| *path == record.path) {
            Some((_, count)) => *count += 1,
            None => others.push((record.path.as_str(), 1)),
        }
    }
    section.push_str(&format!("\nother projects: {}", others.len()));
    let mut orphaned = 0usize;
    let mut unknown = 0usize;
    for (path, count) in &others {
        let allowances = plural(*count);
        // Follow the link: a recorded path replaced by a symlink to a live
        // directory still names a project that exists, so calling it gone would
        // be a false statement about the host. A link whose target is missing is
        // an orphan; one that cannot be inspected at all (a loop, a permission
        // failure) is *unknown*, never asserted gone.
        match std::fs::metadata(path) {
            Ok(metadata) if metadata.is_dir() => {
                section.push_str(&format!(
                    "\n  {} ({allowances})",
                    crate::one_line::path(Path::new(path))
                ));
            }
            Ok(_) => {
                orphaned += 1;
                section.push_str(&format!(
                    "\n  orphaned: {} ({allowances})",
                    crate::one_line::path(Path::new(path))
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                // An intermediate component that became a file answers
                // `NotADirectory`, which is the same fact as a missing path.
                orphaned += 1;
                section.push_str(&format!(
                    "\n  orphaned: {} ({allowances})",
                    crate::one_line::path(Path::new(path))
                ));
            }
            Err(error) => {
                unknown += 1;
                section.push_str(&format!(
                    "\n  unknown: {} ({:?})",
                    crate::one_line::path(Path::new(path)),
                    error.kind()
                ));
            }
        }
    }
    if orphaned > 0 {
        section.push_str(&format!(
            "\norphaned: {orphaned} project path(s) no longer exist"
        ));
    }
    if unknown > 0 {
        section.push_str(&format!(
            "\nunknown: {unknown} project path(s) could not be checked"
        ));
    }
}

fn plural(count: usize) -> String {
    format!("{count} allowance(s)")
}

/// `YYYY-MM-DD HH:MMZ` in UTC: a record's timestamp does not need seconds, and
/// one rendering serves `doctor` and the `access` ACTION cell.
pub(crate) fn recorded_at(ms: i64) -> String {
    let seconds = ms.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}Z")
}

/// Howard Hinnant's `civil_from_days`, so the report needs no calendar crate.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}
