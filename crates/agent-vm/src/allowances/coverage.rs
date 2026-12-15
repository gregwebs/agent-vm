//! Refusal-to-allowance grammar and the recorded/applied coverage query.

use serde::{Deserialize, Serialize};

use microsandbox_network::policy::{
    Action, Destination as RuleDestination, Direction, DomainName, NetworkPolicy, Protocol, Rule,
};

use crate::egress_grammar::AllowanceError;
use crate::egress_hostname::{HostnameAllowance, InterceptedPorts, domain_rules};
use crate::egress_policy::Allowance;
use crate::refusal::{Destination, GuestName, Kind, RefusalEntry};

use super::apply::SessionAllowancesSnapshot;
use super::{ProjectAllowance, ProjectAllowances, ProjectView};

impl ProjectAllowances {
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
pub(super) fn wire_protocol(wire: &str) -> Option<Protocol> {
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
        live: Option<&SessionAllowancesSnapshot>,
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
                .filter_map(|item| match &item.destination {
                    Allowance::Hostname(hostname) => Some(hostname.clone()),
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
                let record = ProjectAllowance {
                    destination: item.destination.clone(),
                    recorded_ms: item.granted_ms,
                };
                if entry_admitted_by(&record, entry, ports.as_ref()) {
                    return Some(Coverage::Applied {
                        scope,
                        destination: item.destination.clone(),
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
