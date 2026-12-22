//! Launch egress authority: CLI grants never inherit the SDK's public default.
//! Numeric allowances are address-wide, not hostname isolation.

use crate::egress_grammar::{AllowanceError, SchemeSel, split_scheme, split_target};
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub enum GrantSource { Default, UserConfig, Cli }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedGrant { pub enabled: bool, pub source: GrantSource }

/// A `--allow-*` flag's explicit value, or `None` when the flag was absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CliGrant(pub Option<bool>);
/// The saved `[network]` value for one group, or `None` when it is unset.
/// No `Structural`: nothing compares these by value, and `ResolvedGrant`
/// beside them omits it too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedGrant(pub Option<bool>);

/// An explicit flag (true or false) beats the saved setting; nothing beats default-deny but an explicit true.
///
/// The two sources have distinct types so a call site that swaps them -- the
/// "saved beats CLI" defect -- cannot compile.
pub fn resolve_grant(cli: CliGrant, saved: SavedGrant) -> (r: ResolvedGrant)
    ensures
        r.enabled == match cli.0 { Some(c) => c, None => match saved.0 { Some(u) => u, None => false } },
        (r.source == GrantSource::Cli) == cli.0.is_some(),
        (r.source == GrantSource::UserConfig) == (cli.0.is_none() && saved.0.is_some()),
        (r.source == GrantSource::Default) == (cli.0.is_none() && saved.0.is_none()),
{
    match cli.0 {
        Some(c) => ResolvedGrant { enabled: c, source: GrantSource::Cli },
        None => match saved.0 {
            Some(u) => ResolvedGrant { enabled: u, source: GrantSource::UserConfig },
            None => ResolvedGrant { enabled: false, source: GrantSource::Default },
        },
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupGrants { pub internet: bool, pub lan: bool, pub host: bool }
#[derive(Debug, PartialEq, Eq)]
pub struct GroupRules { pub gateway_dns: bool, pub public: bool, pub private: bool, pub host: bool }

pub fn group_rules(grants: GroupGrants) -> (rules: GroupRules)
    ensures
        rules.public == grants.internet,
        rules.gateway_dns == grants.internet,
        rules.private == grants.lan,
        rules.host == grants.host,
{
    GroupRules { gateway_dns: grants.internet, public: grants.internet, private: grants.lan, host: grants.host }
}

} // verus!

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}
impl Transport {
    fn protocol(self) -> microsandbox_network::policy::Protocol {
        use microsandbox_network::policy::Protocol;
        match self {
            Self::Tcp => Protocol::Tcp,
            Self::Udp => Protocol::Udp,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct EgressAllowance {
    network: ipnetwork::IpNetwork,
    transport: Option<Transport>,
    port: Option<std::num::NonZeroU16>,
}

fn address_network(text: &str) -> Result<ipnetwork::IpNetwork, AllowanceError> {
    let parsed = if text.contains('/') {
        text.parse::<ipnetwork::IpNetwork>().map_err(|_| ())
    } else {
        text.parse::<std::net::IpAddr>()
            .map(ipnetwork::IpNetwork::from)
            .map_err(|_| ())
    };
    parsed.map_err(|()| AllowanceError::MalformedAddress)
}
use crate::egress_hostname::{
    CanonicalHostname, HostnameAllowance, InterceptedPorts, domain_rules,
};
use crate::egress_reference::{
    AllowanceEntry, EgressNamespace, EntryOrigin, ReferenceLabels, ReferenceRow,
    ResolvedAllowances, render_list,
};

mod hostname_notice;
mod view;
/// Borrowed verified user authority; resolution assembles it without filesystem reads.
pub(crate) struct UserEgress<'a> {
    /// Every contributing file, in adoption order (ADR-0076 R4.3): one entry
    /// renders exactly the pre-#748 notice bytes, and several list every file.
    pub(crate) files: &'a [std::path::PathBuf],
    pub(crate) internet: Option<bool>,
    pub(crate) lan: Option<bool>,
    pub(crate) host: Option<bool>,
    pub(crate) allowances: &'a ResolvedAllowances,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Allowance {
    Address(EgressAllowance),
    Hostname(HostnameAllowance),
}
impl Allowance {
    pub(crate) fn parse(text: &str) -> Result<Self, AllowanceError> {
        if text.is_empty() {
            return Err(AllowanceError::Empty);
        }
        let (scheme, start) = split_scheme(text.as_bytes())?;
        let target = &text[start..];
        let layout = split_target(target.as_bytes(), address_network(target).is_ok())?;
        let slice = &target[layout.addr_start..layout.addr_end];
        match address_network(slice) {
            Ok(_) => EgressAllowance::parse(text).map(Self::Address),
            Err(_) => {
                HostnameAllowance::from_target(scheme, layout.addr_start == 1, slice, layout.port)
                    .map(Self::Hostname)
            }
        }
    }
}
impl std::fmt::Display for Allowance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(a) => a.fmt(f),
            Self::Hostname(h) => h.fmt(f),
        }
    }
}
impl serde::Serialize for Allowance {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> serde::Deserialize<'de> for Allowance {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}
impl EgressAllowance {
    pub(crate) fn parse(text: &str) -> Result<Self, AllowanceError> {
        if text.is_empty() {
            return Err(AllowanceError::Empty);
        }
        let (scheme, start) = split_scheme(text.as_bytes())?;
        let target = &text[start..];
        let whole_address = address_network(target).is_ok();
        let layout = split_target(target.as_bytes(), whole_address)?;
        // Verified offsets are anchored by ASCII delimiters, hence UTF-8 boundaries.
        let mut network = address_network(&target[layout.addr_start..layout.addr_end])?;
        if let ipnetwork::IpNetwork::V6(v6) = network
            && v6.prefix() >= 96
            && let Some(v4) = v6.ip().to_ipv4_mapped()
        {
            network = ipnetwork::IpNetwork::new(v4.into(), v6.prefix() - 96)
                .map_err(|_| AllowanceError::MalformedAddress)?;
        }
        network = ipnetwork::IpNetwork::new(network.network(), network.prefix())
            .map_err(|_| AllowanceError::MalformedAddress)?;
        Ok(Self {
            network,
            transport: match scheme {
                SchemeSel::Any => None,
                SchemeSel::Tcp => Some(Transport::Tcp),
                SchemeSel::Udp => Some(Transport::Udp),
            },
            port: trusted_port(layout.port)?,
        })
    }
    pub(crate) fn rule(&self) -> microsandbox_network::policy::Rule {
        use microsandbox_network::policy::{Action, Destination, Direction, PortRange, Rule};
        Rule {
            direction: Direction::Egress,
            destination: Destination::Cidr(self.network),
            protocols: self
                .transport
                .map(Transport::protocol)
                .into_iter()
                .collect(),
            ports: self
                .port
                .map(|p| PortRange::single(p.get()))
                .into_iter()
                .collect(),
            action: Action::Allow,
        }
    }
}
// A broken kernel must not turn a scoped port into an all-ports grant.
fn trusted_port(port: Option<u16>) -> Result<Option<std::num::NonZeroU16>, AllowanceError> {
    port.map(|p| std::num::NonZeroU16::new(p).ok_or(AllowanceError::MalformedPort))
        .transpose()
}

impl std::fmt::Display for EgressAllowance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(t) = self.transport {
            f.write_str(match t {
                Transport::Tcp => "tcp://",
                Transport::Udp => "udp://",
            })?;
        }
        match self.port {
            Some(p) => write!(f, "[{}]:{p}", self.network),
            None => write!(f, "{}", self.network),
        }
    }
}
pub(crate) struct CliEgress<'a> {
    pub(crate) internet: Option<bool>,
    pub(crate) lan: Option<bool>,
    pub(crate) host: Option<bool>,
    pub(crate) allowances: &'a [String],
}
/// Which tiers granted one allowance, without any reference detail. Test-only:
/// production rendering goes through [`TierSources`], and this is the plain
/// membership oracle the notice tests compare against.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EntrySources {
    user: bool,
    cli: bool,
}

/// One allowance's or one hostname's origin, per tier, including which egress
/// references granted it (ADR-0059).
///
/// Both tiers are kept even when only one granted anything, because the tag text
/// is a two-clause sentence and the joiner depends on whether *either* clause
/// mentions a reference.
#[derive(Debug)]
struct TierSources<'a> {
    user: EntryOrigin<'a>,
    cli: EntryOrigin<'a>,
    /// The view's one label policy, so a tag names the same set the notice does.
    labels: ReferenceLabels,
    /// This project's own recorded allowance granted it (ADR-0065). Not an
    /// `EntryOrigin`: a record names no reference the user selected this launch,
    /// so there is nothing to attribute beyond the file the header already named.
    project: bool,
}

impl TierSources<'_> {
    /// The parenthesised tag, or `None` when no tier granted it (which no entry
    /// in a resolved set can be).
    fn tag(&self) -> Option<String> {
        let user = phrase("persisted grants", &self.user, &self.labels);
        let cli = phrase("--allow-egress", &self.cli, &self.labels);
        let project = self.project.then(|| "project allowance".to_owned());
        // Legacy " and " when no reference is involved; "; " otherwise, because
        // `persisted grants via tool:a and --allow-egress` reads as one list of
        // references rather than two sources. The set kind needs nothing here:
        // attribution is per tier and per reference, not per reference kind.
        let joiner = if self.user.via.is_empty() && self.cli.via.is_empty() {
            " and "
        } else {
            "; "
        };
        let mut phrases = [user, cli, project].into_iter().flatten();
        let first = phrases.next()?;
        Some(phrases.fold(first, |joined, next| joined + joiner + next.as_str()))
    }
}

/// One tier's clause: absent when this tier did not grant it, bare when it
/// granted it directly and by no reference, and otherwise naming its references.
fn phrase(base: &str, origin: &EntryOrigin<'_>, labels: &ReferenceLabels) -> Option<String> {
    match (origin.direct, origin.via.as_slice()) {
        (false, []) => None,
        (true, []) => Some(base.to_owned()),
        (false, via) => Some(format!("{base} via {}", render_list(labels, via))),
        (true, via) => Some(format!(
            "{base}, directly and via {}",
            render_list(labels, via)
        )),
    }
}

#[derive(Clone, Copy, Debug)]
struct GroupOrigin {
    resolved: ResolvedGrant,
    saved: Option<bool>,
}
#[derive(Clone, Debug)]
struct Provenance {
    /// Every file whose `[network]` contributed, in adoption order (ADR-0076
    /// R4.3); the first is the single-file case every notice renders unchanged.
    files: Vec<std::path::PathBuf>,
    internet: GroupOrigin,
    lan: GroupOrigin,
    host: GroupOrigin,
    // Membership by canonical value, never index-aligned with effective lists.
    user_entries: ResolvedAllowances,
}

/// Every contributing file, quoted and comma-separated for one notice line
/// (ADR-0076 R4.3): one file renders exactly the pre-#748 bytes.
pub(crate) fn quoted_files(files: &[std::path::PathBuf]) -> String {
    files
        .iter()
        .map(|file| format!("\"{}\"", crate::one_line::path(file)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Which sources carry the launch's hostname authority (ADR-0037 C8 refusal).
///
/// A named struct with three optional slots rather than an enum of combinations:
/// #735 added a third independent source (an authorized tool's own
/// `network_requests`) to a pair that was already enumerated three ways, and the
/// enumeration is what made `SavedAndCli` a variant of its own. `None` for every
/// slot is unreachable — [`EgressAuthority::hostname_authority`] returns `None`
/// instead — so a rendered sentence always has something to name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostnameAuthority<'a> {
    /// The launch's `--allow-egress` references, present iff the command line
    /// granted any hostname at all: a literal grant keeps its pre-#735 sentence,
    /// with an empty reference list (#735 review S4).
    pub(crate) cli: Option<Vec<&'a ReferenceRow>>,
    /// The saved `[network]` table's files (in adoption order) and its
    /// hostname-granting references.
    pub(crate) saved: Option<(&'a [std::path::PathBuf], Vec<&'a ReferenceRow>)>,
    /// The labels both lists print (B4.2).
    pub(crate) labels: ReferenceLabels,
    /// The authorized tool whose own `network_requests` are in force.
    pub(crate) tool: Option<&'a str>,
}

/// One authorized tool's own requests, borrowed for the egress plan (#735).
///
/// Named fields rather than two adjacent `&str`/`&NetworkRequests` arguments, so a
/// call site cannot pair one tool's name with another's requests in a notice.
pub(crate) struct AuthorizedToolEgress<'a> {
    pub(crate) tool_name: &'a str,
    pub(crate) requests: &'a crate::network_requests::NetworkRequests,
}

/// One grant set, in the two shapes the producers take: address allowances and
/// hostname allowances, each deduplicated in first-seen order.
///
/// A named type rather than two adjacent `Vec` fields, because `configured` and
/// `recorded` are both destinations and the whole merge is "copy one, append the
/// other"; two unnamed pairs would let a call site append the wrong halves.
#[derive(Clone, Debug, Default)]
struct Destinations {
    addresses: Vec<EgressAllowance>,
    hostnames: Vec<HostnameAllowance>,
}

impl Destinations {
    /// Append one entry, deduplicating by canonical value — the same rule
    /// `resolve` applies to a launch's own entries.
    fn push(&mut self, allowance: &Allowance) {
        match allowance {
            Allowance::Address(address) if !self.addresses.contains(address) => {
                self.addresses.push(*address);
            }
            Allowance::Hostname(hostname) if !self.hostnames.contains(hostname) => {
                self.hostnames.push(hostname.clone());
            }
            _ => {}
        }
    }

    /// [`Self::push`] over a set, in its own order.
    fn extend_with(&mut self, other: &[Allowance]) {
        for allowance in other {
            self.push(allowance);
        }
    }
}

/// The project's recorded allowances in force for this launch, and the file they
/// came from (ADR-0065). Absent until [`EgressAuthority::set_recorded`], and
/// absent again if that is called with an empty set.
///
/// `file` is `None` when no store path is available for this launch (for example
/// `$HOME` unset); that is distinct from an absent file, which can still carry a
/// `Some(path)` and emits no notice.
#[derive(Clone, Debug)]
struct Recorded {
    file: Option<std::path::PathBuf>,
    destinations: Vec<Allowance>,
}

/// An authorized tool's granted hostnames, with the name the notices attribute
/// them to (#735).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ToolGrants {
    name: String,
    hostnames: Vec<HostnameAllowance>,
}

impl ToolGrants {
    /// The tool's name, as `access egress` and the notices render it.
    fn name(&self) -> &str {
        &self.name
    }

    /// This tool's own ports for one name, ascending and deduplicated: the row and
    /// the notice report what *it* granted, never the merged rule's ports (#631).
    fn ports_for(
        &self,
        name: &microsandbox_network::policy::DomainName,
        intercepted: &crate::egress_hostname::InterceptedPorts,
    ) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .hostnames
            .iter()
            .filter(|hostname| hostname.domain() == name)
            .flat_map(|hostname| hostname.effective_ports(intercepted))
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EgressAuthority {
    groups: GroupGrants,
    /// D3's "configured": this launch's flags and the verified user `[network]`,
    /// fixed by [`Self::resolve`] and never recomputed.
    configured: Destinations,
    /// The project's recorded allowances, replaced whole by [`Self::set_recorded`].
    recorded: Option<Recorded>,
    /// `configured` ∪ `recorded`: configured first, then recorded in file order.
    /// Every derived view reads this one field.
    effective: Destinations,
    provenance: Option<Provenance>,
    /// Whether this launch's own command line supplied any egress flag or entry.
    /// The provenance notice claims a merge only when there is something to
    /// merge; nothing on the command line means the persisted grants alone are in
    /// force, so naming them and no flags is the whole truth (#551).
    cli_contributed: bool,
    /// This launch's CLI entries after resolution, kept so a notice can attribute
    /// a hostname to `--allow-egress via set:NAME` even with no user table.
    cli: ResolvedAllowances,
    /// The launched authorized tool's own `network_requests`, expanded into exact
    /// `tcp://HOST:PORT` allowances and already part of `configured` (#735).
    tool: Option<ToolGrants>,
}
impl EgressAuthority {
    #[cfg(test)]
    pub(crate) fn from_cli(input: CliEgress<'_>) -> anyhow::Result<Self> {
        Self::resolve(input, None, None, None)
    }
    pub(crate) fn resolve(
        cli: CliEgress<'_>,
        user: Option<UserEgress<'_>>,
        set_scope: Option<&crate::config_sets::scope::LaunchScope<EgressNamespace>>,
        tool: Option<AuthorizedToolEgress<'_>>,
    ) -> anyhow::Result<Self> {
        let internet = resolve_grant(
            CliGrant(cli.internet),
            SavedGrant(user.as_ref().and_then(|u| u.internet)),
        );
        let lan = resolve_grant(
            CliGrant(cli.lan),
            SavedGrant(user.as_ref().and_then(|u| u.lan)),
        );
        let host = resolve_grant(
            CliGrant(cli.host),
            SavedGrant(user.as_ref().and_then(|u| u.host)),
        );
        // Entry-syntax errors first, then resolution errors (R14, A19): every
        // text is classified before any name is looked up, so a malformed entry
        // at position 2 is reported even when position 1 is an unknown tool.
        //
        // Read here, before `cli` is shadowed by the resolved entries below: an
        // explicit `false` flag is a contribution too (it overrides a persisted
        // boolean), so presence, not truth, is what the notice reports.
        let cli_contributed = cli.internet.is_some()
            || cli.lan.is_some()
            || cli.host.is_some()
            || !cli.allowances.is_empty();
        let mut entries = Vec::with_capacity(cli.allowances.len());
        for (i, text) in cli.allowances.iter().enumerate() {
            entries.push(
                AllowanceEntry::parse(text)
                    .map_err(|error| anyhow::anyhow!("--allow-egress #{}: {error}", i + 1))?,
            );
        }
        // Raised before any launch state, pin or MSB home exists: `run::launch`
        // builds this plan before its first side effect (R16).
        // #738: the command line answers through the same scope a project
        // `[network]` entry does, so both flags and the config cannot disagree.
        // A CLI row's author is the command line itself, which no view prints:
        // `doctor` has no argv, so CLI provenance never reaches an attribution.
        // No load behind the call means no scope: a test plan that declares no
        // aliases.
        let cli = crate::egress_reference::resolve(
            entries,
            set_scope.map(|scope| crate::egress_reference::ReferenceScope::Project {
                scope,
                // The command line is this row's author. Never rendered: `doctor`
                // has no argv, so CLI provenance stays out of every attribution.
                file: std::path::Path::new("<command line>"),
            }),
        )
        .map_err(|failure| {
            anyhow::anyhow!("--allow-egress #{}: {}", failure.index + 1, failure.error)
        })?;
        let user_entries = user.as_ref().map(|u| u.allowances.clone());
        let mut configured = Destinations::default();
        for allowance in user_entries
            .iter()
            .flat_map(ResolvedAllowances::allowances)
            .chain(cli.allowances())
        {
            configured.push(allowance);
        }
        // #735: an authorized tool's own declarations are granted as exact
        // `tcp://HOST:PORT` allowances, through the one converter that re-enters
        // `Allowance::parse` (ADR-0018, A37). Never its `tools = [...]` closure:
        // a helper's requests are its own.
        let tool = match tool {
            Some(tool) if !tool.requests.is_empty() => {
                let expanded = crate::egress_reference::expand(tool.requests)?;
                for allowance in &expanded {
                    configured.push(allowance);
                }
                Some(ToolGrants {
                    name: tool.tool_name.to_owned(),
                    hostnames: expanded
                        .into_iter()
                        .filter_map(|allowance| match allowance {
                            Allowance::Hostname(hostname) => Some(hostname),
                            Allowance::Address(_) => None,
                        })
                        .collect(),
                })
            }
            _ => None,
        };
        let provenance = user.map(|u| Provenance {
            files: u.files.to_vec(),
            internet: GroupOrigin {
                resolved: internet,
                saved: u.internet,
            },
            lan: GroupOrigin {
                resolved: lan,
                saved: u.lan,
            },
            host: GroupOrigin {
                resolved: host,
                saved: u.host,
            },
            user_entries: u.allowances.clone(),
        });
        Ok(Self {
            groups: GroupGrants {
                internet: internet.enabled,
                lan: lan.enabled,
                host: host.enabled,
            },
            effective: configured.clone(),
            configured,
            recorded: None,
            provenance,
            cli_contributed,
            cli,
            tool,
        })
    }

    /// Replace this launch's recorded allowance set and recompute the effective
    /// one from `configured` (ADR-0065). Never accumulates: a second call is the
    /// same as calling once with the second set, and an empty set is the same as
    /// never calling at all.
    pub(crate) fn set_recorded(
        &mut self,
        file: Option<&std::path::Path>,
        recorded: Vec<Allowance>,
    ) {
        let mut effective = self.configured.clone();
        effective.extend_with(&recorded);
        self.effective = effective;
        self.recorded = Some(Recorded {
            file: file.map(std::path::Path::to_owned),
            destinations: recorded,
        });
    }

    /// The recorded entries in force, or `None` when there are none: the
    /// distinction the notices and the source tags key on, so "no records" and
    /// "never asked" print the same bytes.
    fn recorded_entries(&self) -> Option<&Recorded> {
        self.recorded
            .as_ref()
            .filter(|recorded| !recorded.destinations.is_empty())
    }

    /// Whether one effective entry is also a recorded one. Membership by value,
    /// never by position: the effective lists interleave two tiers.
    fn is_recorded(&self, allowance: &Allowance) -> bool {
        self.recorded_entries()
            .is_some_and(|recorded| recorded.destinations.contains(allowance))
    }
    /// Where the launch's hostname authority comes from, for the ambient-proxy
    /// refusal. `Some` iff some hostname allowance exists.
    ///
    /// Each arm names only the references whose own expansion contains a
    /// hostname: a set of addresses, or an empty set, grants no hostname and
    /// deleting it would not remove the refusal. The pre-#506 bytes come back
    /// when the filtered list is empty, exactly as when no reference exists.
    pub(crate) fn hostname_authority(&self) -> Option<HostnameAuthority<'_>> {
        // The configured tiers, not `effective`: the only caller is the
        // ambient-proxy refusal, which runs before `set_recorded` and is about
        // what the user asked for. A recorded hostname is skipped instead of
        // refusing (ADR-0065 P6), so it must not decide this.
        if self.configured.hostnames.is_empty() {
            return None;
        }
        let cli = self.cli.hostname_references().collect::<Vec<_>>();
        let saved = self.provenance.as_ref().and_then(|provenance| {
            provenance.user_entries.has_hostnames().then(|| {
                (
                    provenance.files.as_slice(),
                    provenance
                        .user_entries
                        .hostname_references()
                        .collect::<Vec<_>>(),
                )
            })
        });
        let labels = ReferenceLabels::new(
            self.reference_order().into_iter().chain(
                saved
                    .as_ref()
                    .map(|(_, references)| references.iter().copied())
                    .into_iter()
                    .flatten(),
            ),
        );
        Some(HostnameAuthority {
            cli: self.cli.has_hostnames().then_some(cli),
            saved,
            labels,
            tool: self.tool.as_ref().map(|tool| tool.name.as_str()),
        })
    }
    #[cfg(test)]
    fn sourced_entries(&self) -> Vec<(String, EntrySources)> {
        self.effective
            .addresses
            .iter()
            .cloned()
            .map(Allowance::Address)
            .chain(
                self.effective
                    .hostnames
                    .iter()
                    .cloned()
                    .map(Allowance::Hostname),
            )
            .map(|a| {
                let entry = EntrySources {
                    user: self
                        .provenance
                        .as_ref()
                        .is_some_and(|p| p.user_entries.contains(&a)),
                    cli: self.cli.contains(&a),
                };
                (a.to_string(), entry)
            })
            .collect()
    }
    /// Whether notice lines carry a source tag at all (R21).
    ///
    /// A user `[network]` table has always implied one; a CLI reference is the
    /// only other reason, so a launch whose authority is plain flags keeps its
    /// byte-identical lines.
    fn shows_sources(&self) -> bool {
        self.provenance.is_some()
            || self.cli.references().len() > 0
            || self.recorded_entries().is_some()
            || self.tool.is_some()
    }

    /// The authorized tool's granted hostnames, if this launch has any: the one
    /// input `view`'s row builder needs to explain a tool-granted name.
    fn tool_grants(&self) -> Option<&ToolGrants> {
        self.tool.as_ref()
    }
    fn tier_sources(&self, allowance: &Allowance) -> TierSources<'_> {
        TierSources {
            labels: self.reference_labels(),
            user: self
                .provenance
                .as_ref()
                .map_or_else(EntryOrigin::default, |p| {
                    p.user_entries.entry_origin(allowance)
                }),
            cli: self.cli.entry_origin(allowance),
            project: self.is_recorded(allowance),
        }
    }
    /// Whether this launch's **configured** authority names the allowance: a
    /// live revoke can remove the project record and the session entry, but never
    /// what the launch was started with.
    pub(crate) fn configured_contains(&self, allowance: &Allowance) -> bool {
        match allowance {
            Allowance::Address(address) => self.configured.addresses.contains(address),
            Allowance::Hostname(hostname) => self.configured.hostnames.contains(hostname),
        }
    }

    pub(crate) fn has_hostnames(&self) -> bool {
        !self.effective.hostnames.is_empty()
    }
    pub(crate) fn intercepted_ports(&self) -> Option<InterceptedPorts> {
        InterceptedPorts::for_hostnames(&self.effective.hostnames)
    }
    /// Lookup-free report query; reads authority without granting or resolving.
    pub(crate) fn covers_tls(&self, name: &CanonicalHostname, port: std::num::NonZeroU16) -> bool {
        let public = group_rules(self.groups).public;
        public
            || self.intercepted_ports().is_some_and(|ports| {
                self.effective
                    .hostnames
                    .iter()
                    .any(|h| h.grants_tls(name, port, &ports))
            })
    }
    /// Host patterns whose placeholder-bearing requests may reach the origin
    /// without secret substitution. A group or address allowance can reach any
    /// destination, so it needs the unrestricted wildcard; otherwise each
    /// configured hostname with intercepted or port-scoped requests is listed.
    pub(crate) fn placeholder_passthrough_hosts(&self) -> Vec<String> {
        let emitted = group_rules(self.groups);
        if !self.effective.addresses.is_empty() || emitted.public || emitted.private || emitted.host
        {
            return vec!["*".to_owned()];
        }
        let mut hosts: Vec<String> = self
            .effective
            .hostnames
            .iter()
            .map(|host| host.name().to_owned())
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }
    pub(crate) fn policy(&self) -> microsandbox::NetworkPolicy {
        use microsandbox_network::policy::{Action, Destination, DestinationGroup, Rule};
        let emitted = group_rules(self.groups);
        let mut rules: Vec<Rule> = self
            .effective
            .addresses
            .iter()
            .map(EgressAllowance::rule)
            .collect();
        if emitted.gateway_dns {
            rules.push(Rule::allow_dns());
        }
        for (enabled, group) in [
            (emitted.public, DestinationGroup::Public),
            (emitted.private, DestinationGroup::Private),
            (emitted.host, DestinationGroup::Host),
        ] {
            if enabled {
                rules.push(Rule::allow_egress(Destination::Group(group)));
            }
        }
        if let Some(ports) = self.intercepted_ports() {
            rules.extend(domain_rules(&self.effective.hostnames, &ports));
        }
        // from_profiles opens DNS for LAN alone; none() also denies ingress.
        microsandbox::NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules,
        }
    }
    pub(crate) fn write_notices(&self, output: &mut impl std::io::Write) -> std::io::Result<()> {
        if let Some(p) = &self.provenance {
            let file = quoted_files(&p.files);
            if self.cli_contributed {
                writeln!(
                    output,
                    "==> Egress authority: persisted grants from {file} [network] merged with this launch's flags (flags override persisted booleans and add allowances; nothing is saved)"
                )?;
            } else {
                writeln!(output, "==> Egress authority: persisted grants from {file}")?;
            }
        }
        if let Some(recorded) = self.recorded_entries()
            && let Some(file) = &recorded.file
        {
            // One line, before the entries it explains: the file, and how many
            // of its records are in force for this launch. No known store path
            // means no header; an absent file with a known path is silent too.
            writeln!(
                output,
                "==> Egress authority: {} project allowance(s) from \"{}\"",
                recorded.destinations.len(),
                crate::one_line::path(file)
            )?;
        }
        if self.effective.addresses.is_empty()
            && !self.has_hostnames()
            && !self.groups.internet
            && !self.groups.lan
            && !self.groups.host
        {
            writeln!(
                output,
                "==> Egress policy: all guest egress denied (opt in with --allow-internet-egress, --allow-egress, --allow-lan or --allow-host)"
            )?;
        }
        for allowance in &self.effective.addresses {
            match self
                .shows_sources()
                .then(|| self.tier_sources(&Allowance::Address(*allowance)).tag())
                .flatten()
            {
                Some(tag) => writeln!(output, "==> Egress policy: allowing {allowance} ({tag})")?,
                None => writeln!(output, "==> Egress policy: allowing {allowance}")?,
            }
        }
        for (enabled, origin, setting, flag, detail) in [
            (
                self.groups.internet,
                self.provenance.as_ref().map(|p| p.internet),
                "allow_internet_egress",
                "--allow-internet-egress",
                "public internet; does not itself grant LAN or host",
            ),
            (
                self.groups.lan,
                self.provenance.as_ref().map(|p| p.lan),
                "allow_lan",
                "--allow-lan",
                "Private RFC1918 + 100.64/10 + fc00::/7 reachable; does not itself enable DNS",
            ),
            (
                self.groups.host,
                self.provenance.as_ref().map(|p| p.host),
                "allow_host",
                "--allow-host",
                "host.microsandbox.internal → host 127.0.0.1 reachable; includes the host DNS resolver",
            ),
        ] {
            if enabled {
                if origin.is_some_and(|o| o.resolved.source == GrantSource::UserConfig) {
                    writeln!(
                        output,
                        "==> Egress policy: persisted grant {setting} = true ({detail})"
                    )?;
                } else {
                    writeln!(output, "==> Egress policy: {flag} enabled ({detail})")?;
                }
            } else if origin
                .is_some_and(|o| o.resolved.source == GrantSource::Cli && o.saved == Some(true))
            {
                writeln!(
                    output,
                    "==> Egress policy: {flag}=false overrides persisted grant {setting} = true"
                )?;
            }
        }
        self.write_hostname_notices(output)?;
        // `both` is this line's own word for "the two flags" and never reaches
        // `access egress`, whose DNS line names them (#631).
        let labels = self.dns_grant_labels();
        let source = match (self.provenance.is_some(), labels.len()) {
            (_, 0) => None,
            (false, 2) => Some("both".to_owned()),
            _ => Some(labels.join(" and ")),
        };
        // A hostname-only launch authorizes exactly the allowed names
        // (ADR-0037) and prints nothing here.
        if let Some(source) = source {
            writeln!(
                output,
                "==> Egress DNS: arbitrary-name DNS queries authorized via {source} (resolver/rebind/platform constraints still apply)"
            )
        } else if !self.has_hostnames() {
            writeln!(
                output,
                "==> Egress DNS: queries denied (NXDOMAIN when forwarder is available; use IP or hostname allowances)"
            )
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress_grammar::{LayoutError, TargetLayout, port_from_decimal_bytes};
    use proptest::prelude::*;

    fn resolve_saved(
        groups: crate::user_network::SavedGroups,
        entries: &[&str],
        cli: CliEgress<'_>,
    ) -> EgressAuthority {
        let user = crate::user_network::UserNetwork::for_test(
            "/home/a/.config/agent-vm/config.toml",
            groups,
            entries,
        );
        EgressAuthority::resolve(cli, Some(user.egress()), None, None).unwrap()
    }
    fn empty_cli() -> CliEgress<'static> {
        CliEgress {
            internet: None,
            lan: None,
            host: None,
            allowances: &[],
        }
    }
    // Independent: the expected source and permission are enumerated, not derived by resolve.
    #[test]
    fn allowance_serde_uses_the_canonical_display_string() {
        for text in [
            "203.0.113.10",
            "tcp://[203.0.113.10/32]:443",
            "udp://[2001:db8::/32]:53",
            "api.example.com",
            "tcp://api.example.com:8443",
        ] {
            let allowance = Allowance::parse(text).unwrap();
            let value = serde_json::to_value(&allowance).unwrap();
            assert_eq!(value, serde_json::json!(allowance.to_string()), "{text}");
            assert_eq!(
                serde_json::from_value::<Allowance>(value).unwrap(),
                allowance,
                "{text}"
            );
        }
    }

    #[test]
    fn allowance_deserialization_rejects_non_strings_and_invalid_destinations() {
        for invalid in [
            serde_json::json!("https://api.example.com"),
            serde_json::json!("10.0.0.0/33"),
            serde_json::json!(""),
            serde_json::json!(10),
            serde_json::json!({"destination": "api.example.com"}),
        ] {
            assert!(
                serde_json::from_value::<Allowance>(invalid.clone()).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn resolve_grant_matches_the_nine_row_table() {
        use GrantSource::*;
        for (cli, user, enabled, source) in [
            (None, None, false, Default),
            (None, Some(false), false, UserConfig),
            (None, Some(true), true, UserConfig),
            (Some(false), None, false, Cli),
            (Some(false), Some(false), false, Cli),
            (Some(false), Some(true), false, Cli),
            (Some(true), None, true, Cli),
            (Some(true), Some(false), true, Cli),
            (Some(true), Some(true), true, Cli),
        ] {
            assert_eq!(
                resolve_grant(CliGrant(cli), SavedGrant(user)),
                ResolvedGrant { enabled, source }
            );
        }
    }
    proptest! {
        #[test]
        fn resolve_grant_matches_option_precedence(cli in any::<Option<bool>>(), user in any::<Option<bool>>()) {
            prop_assert_eq!(resolve_grant(CliGrant(cli), SavedGrant(user)).enabled, cli.or(user).unwrap_or(false));
        }
    }

    // Independent rule/source oracle: literal SDK wire objects, no rule constructors.
    #[test]
    fn resolve_emits_enumerated_rules_and_sources() {
        use crate::user_network::SavedGroups;
        use serde_json::json;
        let private = json!([{"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"}]);
        let lan = SavedGroups {
            lan: Some(true),
            ..Default::default()
        };
        let cases = [
            (resolve_saved(lan, &[], empty_cli()), private, None, vec![]),
            (
                resolve_saved(
                    lan,
                    &[],
                    CliEgress {
                        lan: Some(false),
                        ..empty_cli()
                    },
                ),
                json!([]),
                None,
                vec![],
            ),
            (
                resolve_saved(
                    Default::default(),
                    &["10.0.0.5"],
                    CliEgress {
                        allowances: &["10.0.0.5/32".into(), "192.168.1.0/24".into()],
                        ..empty_cli()
                    },
                ),
                json!([
                    {"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},
                    {"direction":"egress","destination":{"cidr":"192.168.1.0/24"},"protocols":[],"ports":[],"action":"allow"}
                ]),
                None,
                vec![
                    (
                        "10.0.0.5/32",
                        EntrySources {
                            user: true,
                            cli: true,
                        },
                    ),
                    (
                        "192.168.1.0/24",
                        EntrySources {
                            user: false,
                            cli: true,
                        },
                    ),
                ],
            ),
            (
                resolve_saved(
                    SavedGroups {
                        internet: Some(true),
                        ..Default::default()
                    },
                    &[],
                    empty_cli(),
                ),
                json!([
                    {"direction":"egress","destination":{"group":"host"},"protocols":["udp","tcp"],"ports":[{"start":53,"end":53}],"action":"allow"},
                    {"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"}
                ]),
                None,
                vec![],
            ),
            (
                resolve_saved(
                    Default::default(),
                    &["api.example.com"],
                    CliEgress {
                        allowances: &["tcp://api.example.com:8443".into()],
                        ..empty_cli()
                    },
                ),
                json!([{"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443},{"start":8443,"end":8443}],"action":"allow"}]),
                Some(vec![443, 8443]),
                vec![
                    (
                        "api.example.com",
                        EntrySources {
                            user: true,
                            cli: false,
                        },
                    ),
                    (
                        "tcp://api.example.com:8443",
                        EntrySources {
                            user: false,
                            cli: true,
                        },
                    ),
                ],
            ),
            (
                resolve_saved(Default::default(), &[], empty_cli()),
                json!([]),
                None,
                vec![],
            ),
        ];
        for (authority, rules, ports, entries) in cases {
            assert_eq!(
                serde_json::to_value(authority.policy()).unwrap()["rules"],
                rules
            );
            assert_eq!(authority.intercepted_ports().map(|p| p.to_vec()), ports);
            assert_eq!(
                authority.sourced_entries(),
                entries
                    .into_iter()
                    .map(|(s, sources)| (s.to_owned(), sources))
                    .collect::<Vec<_>>()
            );
            assert!(authority.provenance.is_some());
        }
        let h = resolve_saved(
            Default::default(),
            &["api.example.com"],
            CliEgress {
                allowances: &["tcp://api.example.com:8443".into()],
                ..empty_cli()
            },
        );
        // Attribution is per *name*, not per allowance: the user granted the bare
        // name and the CLI pinned the same name to another port, so both tiers
        // count and the tag names both sources.
        let attributions = h.hostname_attributions();
        assert_eq!(attributions.len(), 1);
        let attribution = &attributions[0];
        assert!(
            attribution.user.direct && attribution.cli.direct,
            "{attribution:?}"
        );
        assert!(attribution.user.via.is_empty() && attribution.cli.via.is_empty());
        let internet = resolve_saved(
            SavedGroups {
                internet: Some(true),
                ..Default::default()
            },
            &[],
            empty_cli(),
        );
        assert_eq!(
            internet.provenance.unwrap().internet.resolved.source,
            GrantSource::UserConfig
        );
    }

    #[test]
    fn resolution_union_is_canonical_deduped_and_user_first() {
        let authority = resolve_saved(
            Default::default(),
            &["10.0.0.5", "api.example.com"],
            CliEgress {
                allowances: &["10.0.0.5/32".into(), "192.168.1.0/24".into()],
                ..empty_cli()
            },
        );
        assert_eq!(
            authority.sourced_entries(),
            vec![
                (
                    "10.0.0.5/32".into(),
                    EntrySources {
                        user: true,
                        cli: true
                    }
                ),
                (
                    "192.168.1.0/24".into(),
                    EntrySources {
                        user: false,
                        cli: true
                    }
                ),
                (
                    "api.example.com".into(),
                    EntrySources {
                        user: true,
                        cli: false
                    }
                ),
            ]
        );
    }
    proptest! {
        // Independent canonical classes, not Allowance::parse as the expectation.
        #[test]
        fn canonical_union_matches_vocabulary_membership(user_bits in any::<u8>(), cli_bits in any::<u8>()) {
            let vocabulary = [
                ("10.0.0.5", "10.0.0.5/32"), ("10.0.0.5/32", "10.0.0.5/32"),
                ("API.example.com.", "api.example.com"), ("api.example.com", "api.example.com"),
                ("192.168.1.7/24", "192.168.1.0/24"), ("192.168.1.0/24", "192.168.1.0/24"),
            ];
            let user: Vec<_> = vocabulary.iter().enumerate().filter(|(i, _)| user_bits & (1 << i) != 0).map(|(_, (text, _))| *text).collect();
            let cli: Vec<String> = vocabulary.iter().enumerate().filter(|(i, _)| cli_bits & (1 << i) != 0).map(|(_, (text, _))| (*text).into()).collect();
            let expected_membership = |bits: u8, canonical: &str| vocabulary.iter().enumerate().any(|(i, (_, c))| bits & (1 << i) != 0 && *c == canonical);
            let authority = resolve_saved(Default::default(), &user, CliEgress { allowances: &cli, ..empty_cli() });
            let actual = authority.sourced_entries();
            let expected: std::collections::BTreeSet<_> = vocabulary.iter().enumerate().filter(|(i, _)| (user_bits | cli_bits) & (1 << i) != 0).map(|(_, (_, c))| *c).collect();
            prop_assert_eq!(actual.len(), expected.len());
            prop_assert_eq!(actual.iter().map(|(c, _)| c.as_str()).collect::<std::collections::BTreeSet<_>>(), expected);
            for (canonical, sources) in actual {
                prop_assert_eq!(sources, EntrySources { user: expected_membership(user_bits, &canonical), cli: expected_membership(cli_bits, &canonical) });
            }
        }
        // Metamorphic: both sides resolve; independent rule oracles above establish correctness.
        #[test]
        fn user_tier_is_metamorphic_to_equivalent_flags(
            saved in any::<[Option<bool>; 3]>(), flags in any::<[Option<bool>; 3]>(), hostname in any::<bool>(),
        ) {
            let user_entries = if hostname { vec!["10.0.0.5", "api.example.com"] } else { vec!["10.0.0.5"] };
            let cli_entries = vec!["10.0.0.5/32".into(), "192.168.1.0/24".into()];
            let resolved = resolve_saved(crate::user_network::SavedGroups { internet: saved[0], lan: saved[1], host: saved[2] }, &user_entries,
                CliEgress { internet: flags[0], lan: flags[1], host: flags[2], allowances: &cli_entries });
            let mut union: Vec<String> = user_entries.iter().map(|s| (*s).into()).collect();
            union.extend(cli_entries);
            let equivalent = EgressAuthority::from_cli(CliEgress {
                internet: Some(flags[0].or(saved[0]).unwrap_or(false)), lan: Some(flags[1].or(saved[1]).unwrap_or(false)), host: Some(flags[2].or(saved[2]).unwrap_or(false)), allowances: &union,
            }).unwrap();
            prop_assert_eq!(serde_json::to_value(resolved.policy()).unwrap(), serde_json::to_value(equivalent.policy()).unwrap());
        }
    }
    #[test]
    fn notices_with_user_table_show_provenance() {
        use crate::user_network::SavedGroups;
        const MERGED: &str = "==> Egress authority: persisted grants from \"/home/a/.config/agent-vm/config.toml\" [network] merged with this launch's flags (flags override persisted booleans and add allowances; nothing is saved)\n";
        const PERSISTED_ONLY: &str = "==> Egress authority: persisted grants from \"/home/a/.config/agent-vm/config.toml\"\n";
        let saved = SavedGroups {
            lan: Some(true),
            ..Default::default()
        };
        for row in 1..=3 {
            let cli_entries = ["10.0.0.5/32".into(), "192.168.1.0/24".into()];
            let cli = match row {
                2 => CliEgress {
                    lan: Some(false),
                    ..empty_cli()
                },
                3 => CliEgress {
                    internet: Some(true),
                    allowances: &cli_entries,
                    ..empty_cli()
                },
                _ => empty_cli(),
            };
            let authority = resolve_saved(saved, &["10.0.0.5", "api.example.com"], cli);
            let mut out = Vec::new();
            authority.write_notices(&mut out).unwrap();
            // Row 1 names no flag, so the header claims no merge.
            let mut expected = if row == 1 { PERSISTED_ONLY } else { MERGED }.to_owned();
            if row == 3 {
                expected.push_str("==> Egress policy: allowing 10.0.0.5/32 (persisted grants and --allow-egress)\n==> Egress policy: allowing 192.168.1.0/24 (--allow-egress)\n==> Egress policy: --allow-internet-egress enabled (public internet; does not itself grant LAN or host)\n");
            } else {
                expected.push_str("==> Egress policy: allowing 10.0.0.5/32 (persisted grants)\n");
            }
            if row == 2 {
                expected.push_str("==> Egress policy: --allow-lan=false overrides persisted grant allow_lan = true\n");
            } else {
                expected.push_str("==> Egress policy: persisted grant allow_lan = true (Private RFC1918 + 100.64/10 + fc00::/7 reachable; does not itself enable DNS)\n");
            }
            expected.push_str("==> Egress policy: allowing TLS to api.example.com\n");
            if row == 3 {
                expected.push_str("==> Egress DNS: arbitrary-name DNS queries authorized via --allow-internet-egress (resolver/rebind/platform constraints still apply)\n");
            }
            assert_eq!(String::from_utf8(out).unwrap(), expected);
        }
        let mixed = resolve_saved(
            SavedGroups {
                host: Some(true),
                ..Default::default()
            },
            &[],
            CliEgress {
                internet: Some(true),
                ..empty_cli()
            },
        );
        let mut out = Vec::new();
        mixed.write_notices(&mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "{MERGED}==> Egress policy: --allow-internet-egress enabled (public internet; does not itself grant LAN or host)\n==> Egress policy: persisted grant allow_host = true (host.microsandbox.internal → host 127.0.0.1 reachable; includes the host DNS resolver)\n==> Egress DNS: arbitrary-name DNS queries authorized via --allow-internet-egress and persisted grant allow_host (resolver/rebind/platform constraints still apply)\n"
            )
        );
        let split = resolve_saved(
            Default::default(),
            &["api.example.com"],
            CliEgress {
                allowances: &["tcp://api.example.com:8443".into()],
                ..empty_cli()
            },
        );
        let mut out = Vec::new();
        split.write_notices(&mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "{MERGED}==> Egress policy: allowing TLS to api.example.com on ports 443, 8443 (persisted grants and --allow-egress)\n"
            )
        );
    }

    /// The header names the config file the grants came from — a measured path,
    /// so a non-ASCII `$HOME` reads as itself there, and a control byte is still
    /// escaped rather than ending the line (issue #422).
    #[test]
    fn the_provenance_header_prints_a_non_ascii_config_path_as_itself() {
        use crate::user_network::{SavedGroups, UserNetwork};
        for (file, expected) in [
            (
                "/home/дом/.config/agent-vm/config.toml",
                "/home/дом/.config/agent-vm/config.toml",
            ),
            ("/home/a/bad\nconfig.toml", "/home/a/bad\\x0aconfig.toml"),
        ] {
            let user = UserNetwork::for_test(
                file,
                SavedGroups {
                    lan: Some(true),
                    ..Default::default()
                },
                &["10.0.0.5"],
            );
            let authority =
                EgressAuthority::resolve(empty_cli(), Some(user.egress()), None, None).unwrap();
            let mut out = Vec::new();
            authority.write_notices(&mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            let header = text.lines().next().unwrap_or_default();
            assert_eq!(
                header,
                format!("==> Egress authority: persisted grants from \"{expected}\"")
            );
            assert!(!header.contains("\\xd0"), "byte-escaped: {header}");
        }
    }

    // Grouping is display-only: a name shares a line only with names whose
    // complete effective port vector and hostname sources are identical.
    #[test]
    fn hostname_notices_group_by_effective_ports_and_sources() {
        use crate::user_network::SavedGroups;
        const MERGED: &str = "==> Egress authority: persisted grants from \"/home/a/.config/agent-vm/config.toml\" [network] merged with this launch's flags (flags override persisted booleans and add allowances; nothing is saved)\n";
        const PERSISTED_ONLY: &str = "==> Egress authority: persisted grants from \"/home/a/.config/agent-vm/config.toml\"\n";
        for (saved, cli, hostnames) in [
            (
                &[
                    "b.example.com",
                    "tcp://p.example:8443",
                    "a.example.com",
                    "both.example.com",
                ][..],
                &["both.example.com", "c.example.com"][..],
                "==> Egress policy: allowing TLS to b.example.com, a.example.com on ports 443, 8443\n==> Egress policy: allowing TLS to p.example on ports 8443\n==> Egress policy: allowing TLS to both.example.com on ports 443, 8443 (persisted grants and --allow-egress)\n==> Egress policy: allowing TLS to c.example.com on ports 443, 8443 (--allow-egress)\n",
            ),
            (
                &["tcp://n.example:8443", "tcp://m.example:9443"][..],
                &[][..],
                "==> Egress policy: allowing TLS to n.example on ports 8443\n==> Egress policy: allowing TLS to m.example on ports 9443\n",
            ),
            (
                &["api.example.com"][..],
                &["tcp://api.example.com:443"][..],
                "==> Egress policy: allowing TLS to api.example.com (persisted grants and --allow-egress)\n",
            ),
            (
                &[][..],
                &["api.example.com"][..],
                "==> Egress policy: allowing TLS to api.example.com (--allow-egress)\n",
            ),
            (
                &[
                    "API.Example.COM.",
                    "api.example.com",
                    "tcp://API.example.com:8443",
                ][..],
                &[][..],
                "==> Egress policy: allowing TLS to api.example.com on ports 443, 8443\n",
            ),
        ] {
            let cli: Vec<String> = cli.iter().map(|entry| (*entry).to_owned()).collect();
            let authority = resolve_saved(
                SavedGroups::default(),
                saved,
                CliEgress {
                    allowances: &cli,
                    ..empty_cli()
                },
            );
            let mut out = Vec::new();
            authority.write_notices(&mut out).unwrap();
            // A row with no CLI entry names no flag, so its header claims no merge.
            let header = if cli.is_empty() {
                PERSISTED_ONLY
            } else {
                MERGED
            };
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!("{header}{hostnames}")
            );
        }
    }

    #[test]
    fn trusted_port_rejects_zero_instead_of_granting_all_ports() {
        assert_eq!(trusted_port(Some(0)), Err(AllowanceError::MalformedPort));
        assert_eq!(trusted_port(None), Ok(None));
        assert_eq!(trusted_port(Some(22)).unwrap().unwrap().get(), 22);
    }

    fn port_oracle(s: &str) -> Option<u16> {
        if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>()
            .ok()
            .filter(|p| (1..=65535).contains(p))
            .map(|p| p as u16)
    }

    #[test]
    fn port_kernel_matches_canonical_decimal_table() {
        for s in [
            "", "0", "00", "022", "+22", "-1", "1", "9", "10", "65535", "65536", "99999", "100000",
            "6553a",
        ] {
            assert_eq!(port_from_decimal_bytes(s.as_bytes()), port_oracle(s), "{s}");
        }
    }

    #[test]
    fn group_rules_match_independent_table() {
        let cases = [
            ((false, false, false), (false, false, false, false)),
            ((true, false, false), (true, true, false, false)),
            ((false, true, false), (false, false, true, false)),
            ((false, false, true), (false, false, false, true)),
            ((true, true, false), (true, true, true, false)),
            ((true, false, true), (true, true, false, true)),
            ((false, true, true), (false, false, true, true)),
            ((true, true, true), (true, true, true, true)),
        ];
        for ((internet, lan, host), (gateway_dns, public, private, expected_host)) in cases {
            assert_eq!(
                group_rules(GroupGrants {
                    internet,
                    lan,
                    host
                }),
                GroupRules {
                    gateway_dns,
                    public,
                    private,
                    host: expected_host
                }
            );
        }
    }

    mod hostname_tests;
    mod usage_tests;
    mod view_tests;
    proptest! {
        #[test]
        fn port_kernel_matches_decimal_oracle(s in "[0-9+\\- a]{0,7}") {
            prop_assert_eq!(port_from_decimal_bytes(s.as_bytes()), port_oracle(&s));
        }
    }
    use microsandbox_network::policy::{Action, Destination, Direction, Protocol};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    fn authority(groups: GroupGrants, allowances: &[&str]) -> EgressAuthority {
        let raw: Vec<_> = allowances.iter().map(|s| (*s).to_owned()).collect();
        EgressAuthority::from_cli(CliEgress {
            internet: Some(groups.internet),
            lan: Some(groups.lan),
            host: Some(groups.host),
            allowances: &raw,
        })
        .unwrap()
    }
    #[test]
    fn grammar_accept_table() {
        for (input, display, transport, port) in [
            ("10.0.0.5", "10.0.0.5/32", None, None),
            ("10.0.0.5/24", "10.0.0.0/24", None, None),
            (
                "TCP://1.1.1.1",
                "tcp://1.1.1.1/32",
                Some(Transport::Tcp),
                None,
            ),
            (
                "udp://1.1.1.1",
                "udp://1.1.1.1/32",
                Some(Transport::Udp),
                None,
            ),
            (
                "udp://[fd00::/64]:123",
                "udp://[fd00::/64]:123",
                Some(Transport::Udp),
                Some(123),
            ),
            ("10.0.0.5:22", "[10.0.0.5/32]:22", None, Some(22)),
            (
                "tcp://[192.168.10.0/24]:22",
                "tcp://[192.168.10.0/24]:22",
                Some(Transport::Tcp),
                Some(22),
            ),
            ("::ffff:10.0.0.5", "10.0.0.5/32", None, None),
            ("::ffff:10.0.0.5/120", "10.0.0.0/24", None, None),
            ("::ffff:0:0/96", "0.0.0.0/0", None, None),
            ("[1.2.3.4]", "1.2.3.4/32", None, None),
            ("[10.0.0.0/24]:22", "[10.0.0.0/24]:22", None, Some(22)),
            (
                "TCP://[fd00::1]:80",
                "tcp://[fd00::1/128]:80",
                Some(Transport::Tcp),
                Some(80),
            ),
            ("[fd00::1]:80", "[fd00::1/128]:80", None, Some(80)),
            ("0.0.0.0", "0.0.0.0/32", None, None),
            ("0.0.0.0/0", "0.0.0.0/0", None, None),
            ("::", "::/128", None, None),
            ("fd00::1:80", "fd00::1:80/128", None, None),
            ("1.2.3.4:1", "[1.2.3.4/32]:1", None, Some(1)),
            ("1.2.3.4:65535", "[1.2.3.4/32]:65535", None, Some(65535)),
            ("1.2.3.4/32", "1.2.3.4/32", None, None),
            ("fd00::/128", "fd00::/128", None, None),
        ] {
            let parsed = EgressAllowance::parse(input).unwrap();
            assert_eq!(parsed.to_string(), display, "{input}");
            assert_eq!(parsed.transport, transport);
            assert_eq!(parsed.port.map(|p| p.get()), port);
            let rule = parsed.rule();
            assert_eq!(
                rule.protocols,
                transport
                    .map(Transport::protocol)
                    .into_iter()
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                rule.ports,
                port.map(microsandbox_network::policy::PortRange::single)
                    .into_iter()
                    .collect::<Vec<_>>()
            );
        }
    }
    #[test]
    fn grammar_error_precedence_table() {
        use AllowanceError::*;
        let rows: &[(AllowanceError, &[&str])] = &[
            (Empty, &[""]),
            (
                UnsupportedScheme,
                &[
                    "https://1.1.1.1",
                    "https://example.com",
                    "icmp://1.1.1.1",
                    "://1.1.1.1",
                    "tcp://udp://1.1.1.1",
                ],
            ),
            (
                MalformedAddress,
                &[
                    "[::1",
                    "[]",
                    "[]:80",
                    "[[::1]]",
                    "[::1]]",
                    "[::1]:80]",
                    "[::1]x",
                    "[::1]/64",
                    "1.2.3.4]",
                    "a[b",
                    "x[::1]",
                    "tcp://",
                    "1.2.3",
                    "10.0.0.0/33",
                    "fd00::/129",
                    "a b",
                    "1.2.3.4/x",
                    "\x1b[2J",
                    "user@1.2.3.4",
                    "1.2.3.4/path?q",
                    "fe80::1%en0",
                    ":22",
                ],
            ),
            (PortNeedsBrackets, &["10.0.0.0/24:22", "10.0.0.0/24:0"]),
            (
                MalformedPort,
                &[
                    "1.2.3.4:0",
                    "1.2.3.4:65536",
                    "1.2.3.4:022",
                    "1.2.3.4:+22",
                    "1.2.3.4:",
                    "[::1]:",
                    "[::1]:x",
                    "[::1]:0",
                    "1.2.3:0",
                    "tcp:/1.1.1.1",
                    ":0",
                ],
            ),
            (UdpHostname, &["udp://h.example", "udp://h.example:53"]),
            (HostnameDnsPort, &["h.example:53", "tcp://h.example:853"]),
            (HostAlias, &["host.microsandbox.internal."]),
            (
                MalformedAddress,
                &[
                    "[h.example]:443",
                    "*.h.example",
                    ".h.example",
                    "user@h.example",
                    "h.example/p",
                    "h.example?q",
                    "bücher.example",
                    "h.example..",
                    "1234",
                    "127.1",
                    "0x7f.1",
                ],
            ),
            (
                MalformedPort,
                &[
                    "h.example:0",
                    "h.example:022",
                    "h.example:65536",
                    "tcp://h.example:65536",
                ],
            ),
        ];
        for (error, inputs) in rows {
            for input in *inputs {
                assert_eq!(Allowance::parse(input), Err(*error), "{input}");
            }
        }
    }
    #[test]
    fn layout_kernel_exact_offsets_table() {
        for (input, scheme, offset) in [
            ("", SchemeSel::Any, 0),
            ("1.1.1.1", SchemeSel::Any, 0),
            ("tcp://x", SchemeSel::Tcp, 6),
            ("TCP://x", SchemeSel::Tcp, 6),
            ("tCp://x", SchemeSel::Tcp, 6),
            ("udp://x", SchemeSel::Udp, 6),
            ("tcp:/x", SchemeSel::Any, 0),
        ] {
            assert_eq!(split_scheme(input.as_bytes()), Ok((scheme, offset)));
        }
        for input in ["https://x", "://x", "tcp://udp://x", "x://y", "x://1.2.3.4"] {
            assert_eq!(
                split_scheme(input.as_bytes()),
                Err(LayoutError::UnsupportedScheme)
            );
        }
        for (input, whole, start, end, port) in [
            ("[::1]:22", false, 1, 4, Some(22)),
            ("1.2.3.4:22", false, 0, 7, Some(22)),
            ("fd00::1:80", true, 0, 10, None),
            ("fd00::1:80", false, 0, 10, None),
            ("1.2.3.4", true, 0, 7, None),
            ("x1.2.3.4", false, 0, 8, None),
            ("[1.2.3.4]", false, 1, 8, None),
        ] {
            assert_eq!(
                split_target(input.as_bytes(), whole),
                Ok(TargetLayout {
                    addr_start: start,
                    addr_end: end,
                    port
                })
            );
        }
        for (input, error) in [
            ("[::1]x", LayoutError::MalformedAddress),
            ("[::1", LayoutError::MalformedAddress),
            ("[]", LayoutError::MalformedAddress),
            ("[]:80", LayoutError::MalformedAddress),
            ("[[::1]]", LayoutError::MalformedAddress),
            ("[::1]]", LayoutError::MalformedAddress),
            ("[::1]:80]", LayoutError::MalformedAddress),
            ("[::1]/64", LayoutError::MalformedAddress),
            ("1.2.3.4]", LayoutError::MalformedAddress),
            ("a[b", LayoutError::MalformedAddress),
            ("x[::1]", LayoutError::MalformedAddress),
            ("10.0.0.0/24:22", LayoutError::PortNeedsBrackets),
            ("[::1]:", LayoutError::MalformedPort),
            ("[::1]:x", LayoutError::MalformedPort),
            ("[::1]:0", LayoutError::MalformedPort),
            ("", LayoutError::MalformedAddress),
            (":22", LayoutError::MalformedAddress),
            (":0", LayoutError::MalformedPort),
            ("10.0.0.0/24:0", LayoutError::PortNeedsBrackets),
        ] {
            assert_eq!(split_target(input.as_bytes(), false), Err(error));
        }
    }
    #[test]
    fn dedupe_is_canonical_and_first_occurrence_ordered() {
        let auth = authority(
            GroupGrants::default(),
            &[
                "10.0.0.5",
                "10.0.0.5/32",
                "::ffff:10.0.0.5",
                "tcp://10.0.0.5",
                "10.0.0.5/24",
            ],
        );
        assert_eq!(
            auth.effective
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.0.0.5/32", "tcp://10.0.0.5/32", "10.0.0.0/24"]
        );
    }
    #[test]
    fn error_index_never_echoes_input() {
        let raw = ["1.1.1.1".to_owned(), "udp://example.com".to_owned()];
        let error = EgressAuthority::from_cli(CliEgress {
            internet: None,
            lan: None,
            host: None,
            allowances: &raw,
        })
        .unwrap_err()
        .to_string();
        assert_eq!(
            error,
            format!("--allow-egress #2: {}", AllowanceError::UdpHostname)
        );
        assert!(!error.contains("example"));
    }
    #[test]
    fn dns_table_and_rebind_rule_shape() {
        for bits in 0..8 {
            let groups = grants(bits);
            for allowances in [&[][..], &["1.1.1.1"][..], &["tcp://[10.0.0.0/8]:53"][..]] {
                let policy = authority(groups, allowances).policy();
                for name in ["example.com", "host.microsandbox.internal"] {
                    for proto in [Protocol::Tcp, Protocol::Udp] {
                        assert_eq!(
                            policy.evaluate_dns_query(&name.parse().unwrap(), proto, 53),
                            if groups.internet || groups.host {
                                Action::Allow
                            } else {
                                Action::Deny
                            }
                        );
                    }
                }
            }
        }
        for (input, transport, port) in [
            ("10.0.0.0/8", None, None),
            ("tcp://10.0.0.0/8", Some(Transport::Tcp), None),
            ("udp://10.0.0.0/8", Some(Transport::Udp), None),
            ("[10.0.0.0/8]:443", None, Some(443)),
            ("tcp://[10.0.0.0/8]:443", Some(Transport::Tcp), Some(443)),
            ("udp://[10.0.0.0/8]:443", Some(Transport::Udp), Some(443)),
        ] {
            let rule = EgressAllowance::parse(input).unwrap().rule();
            assert_eq!(
                serde_json::to_value(&rule.destination).unwrap(),
                serde_json::to_value(Destination::Cidr("10.0.0.0/8".parse().unwrap())).unwrap()
            );
            assert_eq!(
                rule.protocols,
                transport
                    .map(Transport::protocol)
                    .into_iter()
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                rule.ports,
                port.map(microsandbox_network::policy::PortRange::single)
                    .into_iter()
                    .collect::<Vec<_>>()
            );
        }
    }
    fn grants(bits: u8) -> GroupGrants {
        GroupGrants {
            internet: bits & 1 != 0,
            lan: bits & 2 != 0,
            host: bits & 4 != 0,
        }
    }
    // Independent arithmetic model: never calls the production canonicalizer.
    fn model_canon(ip: IpAddr, prefix: u8) -> ipnetwork::IpNetwork {
        let (ip, prefix) = match ip {
            IpAddr::V6(v6) if u128::from(v6) >> 32 == 0xffff && prefix >= 96 => (
                IpAddr::V4(Ipv4Addr::from(u128::from(v6) as u32)),
                prefix - 96,
            ),
            _ => (ip, prefix),
        };
        let network = match ip {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(
                u32::from(v4)
                    & if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    },
            )),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(
                u128::from(v6)
                    & if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    },
            )),
        };
        ipnetwork::IpNetwork::new(network, prefix).unwrap()
    }
    fn address_strategy() -> impl Strategy<Value = (IpAddr, u8)> {
        prop_oneof![
            3 => (any::<u32>(),prop::sample::select(vec![96u8,120,128])).prop_map(|(v,p)| (IpAddr::V6(Ipv6Addr::from((0xffffu128 << 32) | v as u128)),p)),
            2 => prop::sample::select(vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED),0),(IpAddr::V6(Ipv6Addr::UNSPECIFIED),0),(IpAddr::V4(Ipv4Addr::UNSPECIFIED),32),(IpAddr::V6(Ipv6Addr::UNSPECIFIED),128)]),
            3 => (any::<u32>(),0u8..=32).prop_map(|(v,p)| (IpAddr::V4(Ipv4Addr::from(v)),p)),
            2 => (any::<u128>(),0u8..=128).prop_map(|(v,p)| (IpAddr::V6(Ipv6Addr::from(v)),p)),
        ]
    }
    fn transport_strategy() -> impl Strategy<Value = Option<Transport>> {
        prop::sample::select(vec![None, Some(Transport::Tcp), Some(Transport::Udp)])
    }
    fn render_input(
        ip: IpAddr,
        prefix: u8,
        transport: Option<Transport>,
        port: Option<u16>,
    ) -> String {
        let scheme = match transport {
            None => "",
            Some(Transport::Tcp) => "tcp://",
            Some(Transport::Udp) => "udp://",
        };
        match port {
            None => format!("{scheme}{ip}/{prefix}"),
            Some(p) => format!("{scheme}[{ip}/{prefix}]:{p}"),
        }
    }
    // Labels are hand-specified, including specials and Host-over-Private gateways.
    fn corpus() -> Vec<(IpAddr, &'static str)> {
        [
            ("8.8.8.8", "public"),
            ("1.1.1.1", "public"),
            ("2001:4860:4860::8888", "public"),
            ("::ffff:8.8.4.4", "public"),
            ("10.1.2.3", "private"),
            ("172.16.5.4", "private"),
            ("192.168.1.10", "private"),
            ("100.64.0.9", "private"),
            ("fd00::5", "private"),
            ("::ffff:10.1.2.3", "private"),
            ("100.64.0.1", "host"),
            ("fd00::1", "host"),
            ("127.0.0.1", "other"),
            ("::1", "other"),
            ("::ffff:127.0.0.1", "other"),
            ("169.254.1.1", "other"),
            ("fe80::1", "other"),
            ("169.254.169.254", "other"),
            ("::ffff:169.254.169.254", "other"),
            ("224.0.0.251", "other"),
            ("ff02::1", "other"),
            ("0.0.0.0", "other"),
            ("::", "other"),
        ]
        .into_iter()
        .map(|(ip, label)| (ip.parse().unwrap(), label))
        .collect()
    }
    fn allowed_oracle(
        auth: &EgressAuthority,
        ip: IpAddr,
        label: &str,
        protocol: Protocol,
        port: Option<u16>,
    ) -> bool {
        let ip = match ip {
            IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };
        auth.effective.addresses.iter().any(|a| {
            a.network.contains(ip)
                && a.transport.is_none_or(|t| t.protocol() == protocol)
                && a.port.is_none_or(|p| port == Some(p.get()))
        }) || (auth.groups.internet && label == "public")
            || (auth.groups.internet
                && label == "host"
                && port == Some(53)
                && matches!(protocol, Protocol::Tcp | Protocol::Udp))
            || (auth.groups.lan && label == "private")
            || (auth.groups.host && label == "host")
    }
    fn differential(auth: &EgressAuthority) -> usize {
        let shared = microsandbox_network::shared::SharedState::new(4);
        shared.set_gateway_ips(
            Some("100.64.0.1".parse().unwrap()),
            Some("fd00::1".parse().unwrap()),
        );
        let policy = auth.policy();
        let mut positives = 0;
        for (ip, label) in corpus() {
            for protocol in [Protocol::Tcp, Protocol::Udp] {
                for port in [22, 53, 80, 443, 8080] {
                    let expected = allowed_oracle(auth, ip, label, protocol, Some(port));
                    positives += usize::from(expected);
                    assert_eq!(
                        policy.evaluate_egress(SocketAddr::new(ip, port), protocol, &shared),
                        if expected {
                            Action::Allow
                        } else {
                            Action::Deny
                        },
                        "{ip}:{port} {protocol:?}"
                    );
                }
            }
            for protocol in [Protocol::Icmpv4, Protocol::Icmpv6] {
                let expected = allowed_oracle(auth, ip, label, protocol, None);
                assert_eq!(
                    policy.evaluate_egress_ip(ip, protocol, &shared),
                    if expected {
                        Action::Allow
                    } else {
                        Action::Deny
                    },
                    "{ip} {protocol:?}"
                );
            }
        }
        positives
    }
    #[test]
    fn runtime_differential_positive_controls() {
        let mut positives = 0;
        for bits in 0..8 {
            positives += differential(&authority(
                grants(bits),
                &["10.0.0.5", "10.0.0.5:22", "tcp://10.0.0.5"],
            ));
        }
        assert!(positives >= 200);
    }
    #[test]
    fn notices_all_combinations() {
        for bits in 0..8 {
            let g = grants(bits);
            let mut output = Vec::new();
            authority(g, &["10.0.0.5"])
                .write_notices(&mut output)
                .unwrap();
            let mut expected = "==> Egress policy: allowing 10.0.0.5/32\n".to_owned();
            if g.internet {
                expected.push_str("==> Egress policy: --allow-internet-egress enabled (public internet; does not itself grant LAN or host)\n");
            }
            if g.lan {
                expected.push_str("==> Egress policy: --allow-lan enabled (Private RFC1918 + 100.64/10 + fc00::/7 reachable; does not itself enable DNS)\n");
            }
            if g.host {
                expected.push_str("==> Egress policy: --allow-host enabled (host.microsandbox.internal → host 127.0.0.1 reachable; includes the host DNS resolver)\n");
            }
            let source = match bits & 5 {
                1 => Some("--allow-internet-egress"),
                4 => Some("--allow-host"),
                5 => Some("both"),
                _ => None,
            };
            if let Some(source) = source {
                expected.push_str(&format!("==> Egress DNS: arbitrary-name DNS queries authorized via {source} (resolver/rebind/platform constraints still apply)\n"));
            } else {
                expected.push_str("==> Egress DNS: queries denied (NXDOMAIN when forwarder is available; use IP or hostname allowances)\n");
            }
            assert_eq!(String::from_utf8(output).unwrap(), expected);
        }
    }
    // -----------------------------------------------------------------------
    // D. The one computation (ADR-0065 P6, R3)
    // -----------------------------------------------------------------------

    /// The recorded file's path, as every D case spells it.
    const RECORD_FILE: &str = "/home/a/.config/agent-vm/allowances.json";

    fn allowances(spellings: &[&str]) -> Vec<Allowance> {
        spellings
            .iter()
            .map(|text| Allowance::parse(text).expect(text))
            .collect()
    }

    /// One authority's merged recorded set.
    fn with_recorded(mut authority: EgressAuthority, spellings: &[&str]) -> EgressAuthority {
        authority.set_recorded(
            Some(std::path::Path::new(RECORD_FILE)),
            allowances(spellings),
        );
        authority
    }

    #[test]
    fn placeholder_passthrough_projects_effective_destinations_only() {
        let deny = GroupGrants {
            internet: false,
            lan: false,
            host: false,
        };
        assert!(
            authority(deny, &[])
                .placeholder_passthrough_hosts()
                .is_empty()
        );
        assert_eq!(
            authority(deny, &["api.example.com"]).placeholder_passthrough_hosts(),
            vec!["api.example.com"]
        );
        assert_eq!(
            authority(deny, &["api.example.com:8443", "other.example.com:443"])
                .placeholder_passthrough_hosts(),
            vec!["api.example.com", "other.example.com"]
        );
        for spelling in ["203.0.113.7", "10.0.0.0/24"] {
            assert_eq!(
                authority(deny, &[spelling]).placeholder_passthrough_hosts(),
                vec!["*"],
                "{spelling}"
            );
        }
        for (internet, lan, host) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                authority(
                    GroupGrants {
                        internet,
                        lan,
                        host
                    },
                    &[]
                )
                .placeholder_passthrough_hosts(),
                vec!["*"]
            );
        }
        // Provisioned credential hosts are not egress authority.
        assert_eq!(
            authority(deny, &["allowed.example"]).placeholder_passthrough_hosts(),
            vec!["allowed.example"]
        );
        let recorded = with_recorded(authority(deny, &[]), &["approved.example"]);
        assert_eq!(
            recorded.placeholder_passthrough_hosts(),
            vec!["approved.example"]
        );
        let revoked = with_recorded(recorded, &[]);
        assert!(revoked.placeholder_passthrough_hosts().is_empty());
    }

    /// Every derived view, as comparable values. `covers_tls` is asked over a
    /// name/port grid rather than at one point, because a stale interception
    /// port is exactly what a one-point check would miss.
    fn every_view(
        authority: &EgressAuthority,
    ) -> (serde_json::Value, bool, Option<Vec<u16>>, Vec<bool>) {
        let requests = crate::network_requests::NetworkRequests::parse(
            &[
                "api.example.com",
                "api.example.com:8443",
                "api.example.com:9443",
                "api.example.com:443",
                "other.example",
                "other.example:8443",
                "git.example",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        (
            serde_json::to_value(authority.policy()).unwrap(),
            authority.has_hostnames(),
            authority.intercepted_ports().map(|ports| ports.to_vec()),
            requests
                .iter()
                .map(|request| authority.covers_tls(request.name(), request.port()))
                .collect(),
        )
    }

    /// The notices with provenance normalised away.
    ///
    /// R3 says the notices are equal **up to provenance tags**. Provenance
    /// reaches the text in three ways, and all three are normalised here:
    ///
    /// * the `==> Egress authority: …` headers name the file and the tier;
    /// * an `allowing …` line ends with the source tag;
    /// * hostname lines are *grouped* by source, so two names from two tiers
    ///   print on two lines where one tier prints them on one.
    ///
    /// The third is why the hostname lines become a ports→names map rather than
    /// a string: the claim is that the same names are allowed on the same
    /// ports, not that provenance-shaped formatting is identical.
    ///
    /// ` on ports …` is printed only when a non-443 port is intercepted (#631),
    /// so its absence means 443.
    fn normalised_notices(
        authority: &EgressAuthority,
    ) -> (
        Vec<String>,
        std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    ) {
        fn without_tag(line: &str) -> &str {
            let Some(body) = line.strip_suffix(')') else {
                return line;
            };
            match body.rsplit_once(" (") {
                Some((head, _)) => head,
                None => line,
            }
        }
        let mut output = Vec::new();
        authority.write_notices(&mut output).unwrap();
        let mut other = Vec::new();
        let mut hostnames: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            std::collections::BTreeMap::new();
        for line in String::from_utf8(output).unwrap().lines() {
            if line.starts_with("==> Egress authority: ") {
                continue;
            }
            let bare = without_tag(line);
            let Some(rest) = bare.strip_prefix("==> Egress policy: allowing TLS to ") else {
                other.push(bare.to_owned());
                continue;
            };
            let (names, ports) = match rest.rsplit_once(" on ports ") {
                Some((names, ports)) => (names, ports),
                None => (rest, "443"),
            };
            let group = hostnames.entry(ports.to_owned()).or_default();
            for name in names.split(", ") {
                group.insert(name.to_owned());
            }
        }
        (other, hostnames)
    }

    proptest! {
        /// R3: `set_recorded(R)` equals resolving `C` with `R` appended as
        /// `--allow-egress` entries — on the policy, on `has_hostnames`, on the
        /// intercepted ports, on TLS coverage over a name/port grid, and on the
        /// notices up to provenance tags.
        #[test]
        fn recorded_merge_equals_cli_append_on_every_view(
            saved in any::<[Option<bool>; 3]>(),
            flags in any::<[Option<bool>; 3]>(),
            configured_bits in any::<u8>(),
            recorded_bits in any::<u8>(),
        ) {
            const CONFIGURED: [&str; 4] = [
                "10.0.0.5/32", "git.example", "tcp://api.example.com:9443", "203.0.113.0/24",
            ];
            const RECORDED: [&str; 5] = [
                "10.0.0.5", "api.example.com", "tcp://api.example.com:8443",
                "192.168.1.0/24", "other.example",
            ];
            let configured: Vec<&str> = CONFIGURED.iter().enumerate()
                .filter(|(i, _)| configured_bits & (1 << i) != 0).map(|(_, s)| *s).collect();
            let recorded: Vec<&str> = RECORDED.iter().enumerate()
                .filter(|(i, _)| recorded_bits & (1 << i) != 0).map(|(_, s)| *s).collect();
            let merged = with_recorded(
                resolve_saved(
                    crate::user_network::SavedGroups { internet: saved[0], lan: saved[1], host: saved[2] },
                    &configured,
                    CliEgress { internet: flags[0], lan: flags[1], host: flags[2], allowances: &[] },
                ),
                &recorded,
            );
            let recorded_as_flags: Vec<String> = recorded.iter().map(|s| (*s).into()).collect();
            // R3's statement, literally: the *same* saved file and the same
            // flags, with `R` appended to `C` as `--allow-egress` entries — the
            // CLI tier, not the user-config tier. Passing them as user entries
            // would make the equivalent a launch whose `[network]` granted them,
            // which is a different provenance and a different notice.
            let equivalent = resolve_saved(
                crate::user_network::SavedGroups { internet: saved[0], lan: saved[1], host: saved[2] },
                &configured,
                CliEgress { internet: flags[0], lan: flags[1], host: flags[2], allowances: &recorded_as_flags },
            );
            prop_assert_eq!(every_view(&merged), every_view(&equivalent));
            prop_assert_eq!(normalised_notices(&merged), normalised_notices(&equivalent));
        }

        /// `set_recorded` replaces, and never accumulates: a second call is the
        /// same as one call with the second set, and an empty set is the same as
        /// never having called.
        #[test]
        fn set_recorded_replaces_and_removes(a_bits in any::<u8>(), b_bits in any::<u8>()) {
            const RECORDED: [&str; 4] = ["10.0.0.5", "api.example.com", "tcp://api.example.com:8443", "other.example"];
            let pick = |bits: u8| -> Vec<&str> {
                RECORDED.iter().enumerate().filter(|(i, _)| bits & (1 << i) != 0).map(|(_, s)| *s).collect()
            };
            let (a, b) = (pick(a_bits), pick(b_bits));
            let base = || resolve_saved(Default::default(), &["10.0.0.9"], empty_cli());
            let replaced = with_recorded(with_recorded(base(), &a), &b);
            prop_assert_eq!(every_view(&replaced), every_view(&with_recorded(base(), &b)));
            let cleared = with_recorded(with_recorded(base(), &a), &[]);
            prop_assert_eq!(every_view(&cleared), every_view(&base()));
            // And the notices too: an empty set is byte-identical to never set.
            let mut cleared_notices = Vec::new();
            cleared.write_notices(&mut cleared_notices).unwrap();
            let mut plain_notices = Vec::new();
            base().write_notices(&mut plain_notices).unwrap();
            prop_assert_eq!(cleared_notices, plain_notices);
        }
    }

    /// Removing the only recorded hostname removes its Domain rule, its port
    /// contribution and TLS interception.
    #[test]
    fn removing_the_last_recorded_hostname_removes_interception() {
        let authority = with_recorded(
            resolve_saved(Default::default(), &[], empty_cli()),
            &["api.example.com"],
        );
        assert_eq!(
            authority.intercepted_ports().map(|ports| ports.to_vec()),
            Some(vec![443])
        );
        assert!(
            serde_json::to_value(authority.policy()).unwrap()["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["destination"]["domain"] == "api.example.com")
        );
        let mut cleared = authority;
        cleared.set_recorded(Some(std::path::Path::new(RECORD_FILE)), Vec::new());
        assert!(cleared.intercepted_ports().is_none());
        assert!(!cleared.has_hostnames());
        assert!(
            serde_json::to_value(cleared.policy()).unwrap()["rules"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    /// An empty recorded set changes no byte of any notice: the pre-#557 output
    /// is the output, for every combination the existing goldens cover.
    #[test]
    fn notices_are_byte_identical_without_records() {
        for bits in 0..8 {
            for specs in [&["10.0.0.5"][..], &["10.0.0.5", "api.example.com"][..]] {
                let plain = authority(grants(bits), specs);
                let mut expected = Vec::new();
                plain.write_notices(&mut expected).unwrap();
                let mut actual = Vec::new();
                with_recorded(plain, &[])
                    .write_notices(&mut actual)
                    .unwrap();
                assert_eq!(actual, expected, "{bits} {specs:?}");
            }
        }
    }

    /// `None` provenance means no store path is available for this launch: the
    /// rules still apply (and carry the recorded tag), but no file header is
    /// printed.
    #[test]
    fn set_recorded_without_a_store_path_keeps_rules_and_omits_the_header() {
        let mut authority = EgressAuthority::from_cli(empty_cli()).unwrap();
        authority.set_recorded(None, allowances(&["10.0.0.5"]));
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            !text.contains("project allowance(s) from"),
            "no file header without a store path: {text}"
        );
        assert!(
            text.contains("==> Egress policy: allowing 10.0.0.5/32 (project allowance)"),
            "the record's rule still applies: {text}"
        );
        assert!(
            serde_json::to_value(authority.policy()).unwrap()["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["destination"]["cidr"] == "10.0.0.5/32"),
            "{:?}",
            authority.policy()
        );
    }

    /// The notice bytes with a recorded set in force: recorded only, recorded
    /// plus the same entries configured, and overlapping scopes (which must
    /// share one Domain rule and one tag).
    #[test]
    fn notice_goldens_with_records() {
        const HEADER: &str = "==> Egress authority: 2 project allowance(s) from \"/home/a/.config/agent-vm/allowances.json\"\n";
        let recorded = ["tcp://[203.0.113.10/32]:443", "api.example.com"];

        // Recorded only: no persisted header, no flags.
        let mut out = Vec::new();
        with_recorded(EgressAuthority::from_cli(empty_cli()).unwrap(), &recorded)
            .write_notices(&mut out)
            .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "{HEADER}==> Egress policy: allowing tcp://[203.0.113.10/32]:443 (project allowance)\n==> Egress policy: allowing TLS to api.example.com (project allowance)\n"
            )
        );

        // The same entries configured as well as recorded: one line each, and a
        // tag naming both tiers. The set is identical, so nothing is duplicated.
        let configured = vec![
            "tcp://[203.0.113.10/32]:443".to_owned(),
            "api.example.com".to_owned(),
        ];
        let mut out = Vec::new();
        with_recorded(
            EgressAuthority::from_cli(CliEgress {
                allowances: &configured,
                ..empty_cli()
            })
            .unwrap(),
            &recorded,
        )
        .write_notices(&mut out)
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "{HEADER}==> Egress policy: allowing tcp://[203.0.113.10/32]:443 (--allow-egress and project allowance)\n==> Egress policy: allowing TLS to api.example.com (--allow-egress and project allowance)\n"
            )
        );

        // Overlapping scopes: a configured bare name and a recorded port-scoped
        // one are one Domain rule carrying both ports, so one line and one tag.
        let mut out = Vec::new();
        let overlapping = with_recorded(
            EgressAuthority::from_cli(CliEgress {
                allowances: &["api.example.com".to_owned()],
                ..empty_cli()
            })
            .unwrap(),
            &["tcp://api.example.com:8443"],
        );
        overlapping.write_notices(&mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "==> Egress authority: 1 project allowance(s) from \"/home/a/.config/agent-vm/allowances.json\"\n==> Egress policy: allowing TLS to api.example.com on ports 443, 8443 (--allow-egress and project allowance)\n"
        );
    }

    proptest! {
        #[test]
        fn rejected_errors_are_fixed_text(s in any::<String>()) {
            if let Err(e) = Allowance::parse(&s) {
                prop_assert!(AllowanceError::ALL.map(|e| e.to_string()).contains(&e.to_string()));
            }
        }
        #[test]
        fn canonical_round_trip_matches_independent_masks((ip,prefix) in address_strategy(),transport in transport_strategy(),port in prop::option::of(1u16..=65535)) {
            let model = EgressAllowance { network:model_canon(ip,prefix),transport,port:port.and_then(std::num::NonZeroU16::new) };
            prop_assert_eq!(EgressAllowance::parse(&render_input(ip,prefix,transport,port)),Ok(model));
            prop_assert_eq!(EgressAllowance::parse(&model.to_string()),Ok(model));
        }
        #[test]
        fn grammar_shaped_display_is_a_fixed_point(s in "[a-zA-Z0-9:/\\[\\].+ -]{0,90}") {
            if let Ok(a) = Allowance::parse(&s) {
                let displayed = a.to_string();
                let reparsed = Allowance::parse(&displayed);
                prop_assert_eq!(&reparsed, &Ok(a));
                prop_assert_eq!(reparsed.unwrap().to_string(), displayed);
            }
        }
        #[test]
        fn rule_shape_and_runtime_differential(bits in 0u8..8, specs in prop::collection::vec((prop::sample::select(corpus()),0u8..=32,transport_strategy(),prop::option::of(prop::sample::select(vec![22u16,53,80,443,8080]))),0..5)) {
            let raw: Vec<_> = specs.into_iter().map(|((ip,_),prefix,t,p)| render_input(ip,prefix,t,p)).collect();
            let g = grants(bits);
            let auth = EgressAuthority::from_cli(CliEgress { internet:Some(g.internet),lan:Some(g.lan),host:Some(g.host),allowances:&raw }).unwrap();
            let policy = auth.policy();
            prop_assert_eq!(policy.default_egress,Action::Deny);
            prop_assert_eq!(policy.default_ingress,Action::Allow);
            prop_assert!(!policy.has_domain_rules());
            prop_assert_eq!(policy.rules.len(),auth.effective.addresses.len()+2*usize::from(g.internet)+usize::from(g.lan)+usize::from(g.host));
            prop_assert!(policy.rules.iter().all(|r| r.direction == Direction::Egress && r.action == Action::Allow));
            differential(&auth);
        }
        #[test]
        fn narrowing_input_never_loses_filters((ip,prefix) in address_strategy(),transport in transport_strategy(),port in prop::option::of(1u16..=65535), bare_host_port in any::<bool>()) {
            let input = if bare_host_port && ip.is_ipv4() && port.is_some() {
                let scheme = match transport { None => "", Some(Transport::Tcp) => "tcp://", Some(Transport::Udp) => "udp://" };
                format!("{scheme}{ip}:{}", port.unwrap())
            } else { render_input(ip,prefix,transport,port) };
            for mutated in [input.clone(),input.replace("tcp://","TCP://").replace("udp://","uDp://"),input.replace('[',"[["),input.replace("]:","]::")] {
                if let Ok(a) = EgressAllowance::parse(&mutated) {
                    if let Some(t) = transport { prop_assert_eq!(a.rule().protocols,vec![t.protocol()]); }
                    if let Some(p) = port { prop_assert_eq!(a.rule().ports,vec![microsandbox_network::policy::PortRange::single(p)]); }
                }
            }
        }
    }

    // -- ADR-0059 egress references (ADR-0075: `set:` only) ----------------

    const REFERENCE_USER_FILE: &str = "/home/a/.config/agent-vm/config.toml";

    /// A namespace over one file's `[egress_sets]`, through the real parse and
    /// compile. #735 removed `tool:NAME`, so every reference-shaped fixture here
    /// is a set: the reference machinery an assertion names — claiming, ordering,
    /// attribution, counting, collapsing — is the same machinery.
    fn reference_sets(sets: &[(&str, &[&str])]) -> crate::egress_reference::EgressNamespace {
        let body: String = sets
            .iter()
            .map(|(name, entries)| {
                let list = entries
                    .iter()
                    .map(|entry| format!("{entry:?}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{name} = [{list}]\n")
            })
            .collect();
        crate::egress_reference::test_support::user_namespace(
            std::path::Path::new(REFERENCE_USER_FILE),
            &[],
            Some(&body),
        )
    }

    fn resolve_saved_with_tools(
        groups: crate::user_network::SavedGroups,
        entries: &[&str],
        cli: CliEgress<'_>,
        sets: &crate::egress_reference::EgressNamespace,
    ) -> EgressAuthority {
        let user = crate::user_network::UserNetwork::for_test_with_tools(
            REFERENCE_USER_FILE,
            groups,
            entries,
            sets,
        );
        EgressAuthority::resolve(
            cli,
            Some(user.egress()),
            Some(&crate::config_sets::scope::LaunchScope::single_holder(
                crate::config_sources::SourceAlias::home(),
                std::path::Path::new(REFERENCE_USER_FILE),
                sets.clone(),
            )),
            None,
        )
        .unwrap()
    }

    fn cli_refusal_lines(cli: &[&str], sets: &crate::egress_reference::EgressNamespace) -> String {
        let allowances: Vec<String> = cli.iter().map(|text| (*text).to_owned()).collect();
        let authority = EgressAuthority::resolve(
            CliEgress {
                allowances: &allowances,
                ..empty_cli()
            },
            None,
            Some(&crate::config_sets::scope::LaunchScope::single_holder(
                crate::config_sources::SourceAlias::home(),
                std::path::Path::new(REFERENCE_USER_FILE),
                sets.clone(),
            )),
            None,
        )
        .unwrap();
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// A22: an address line's tag names the tier *and* the reference, in the
    /// shared list grammar. Since #631 a hostname line's tag names the tiers
    /// only — the references are on the line itself.
    #[test]
    fn reference_tags_name_the_tier_and_reference() {
        const HEADER: &str = "==> Egress authority: persisted grants from \"/home/a/.config/agent-vm/config.toml\" [network] merged with this launch's flags (flags override persisted booleans and add allowances; nothing is saved)\n";

        // (i) one persisted reference.
        let sets = reference_sets(&[("codex", &["api.openai.com"])]);
        let authority =
            resolve_saved_with_tools(Default::default(), &["set:codex"], empty_cli(), &sets);
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "==> Egress authority: persisted grants from \"/home/a/.config/agent-vm/config.toml\"\n==> Egress policy: allowing TLS to codex (1)\n==> list: agent-vm access egress\n"
        );

        // (ii) a CLI reference with no user table, beside a literal CLI hostname:
        // one line, because both names share the port set and the tier.
        let sets = reference_sets(&[("codex", &["auth.openai.com"])]);
        let text = cli_refusal_lines(&["set:codex", "api.example.com"], &sets);
        assert_eq!(
            text,
            "==> Egress policy: allowing TLS to codex (1), api.example.com (--allow-egress)\n\
==> list: agent-vm access egress\n"
        );
        assert!(!text.contains("persisted"), "{text}");

        // (iii) one reference in both tiers.
        let sets = reference_sets(&[("codex", &["api.openai.com"])]);
        let authority = resolve_saved_with_tools(
            Default::default(),
            &["set:codex"],
            CliEgress {
                allowances: &["set:codex".into()],
                ..empty_cli()
            },
            &sets,
        );
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(HEADER), "{text}");
        assert!(
            text.contains("==> Egress policy: allowing TLS to codex (1) (persisted grants and --allow-egress)\n"),
            "{text}"
        );
        assert!(
            text.contains("==> list: agent-vm access egress\n"),
            "{text}"
        );

        // (iv) literal plus reference in one tier.
        let sets = reference_sets(&[("codex", &["api.openai.com"])]);
        let authority = resolve_saved_with_tools(
            Default::default(),
            &["literal.example", "set:codex"],
            empty_cli(),
            &sets,
        );
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("==> Egress policy: allowing TLS to codex (1), literal.example\n"),
            "the reference keeps its count and the bare literal its own name: {text}"
        );

        // (v) the count is per reference, over names that only references grant.
        for (names, expected) in [
            (&["a", "b"][..], "a (1), b (1)"),
            (&["a", "b", "c"][..], "a (1), b (1), c (1)"),
        ] {
            let sets: Vec<(&str, &[&str])> = names
                .iter()
                .map(|name| (*name, &["shared.example"][..]))
                .collect();
            let sets = reference_sets(&sets);
            let entries: Vec<String> = names.iter().map(|name| format!("set:{name}")).collect();
            let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
            let authority =
                resolve_saved_with_tools(Default::default(), &entries, empty_cli(), &sets);
            let mut out = Vec::new();
            authority.write_notices(&mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains(&format!("==> Egress policy: allowing TLS to {expected}\n")),
                "{text}"
            );
        }
    }

    /// A33 and R25: a set reference attributes what it grants at entry level —
    /// including a numeric allowance — and a nested set is never named.
    #[test]
    fn set_reference_notices_attribute_entry_level_references() {
        let namespace = crate::egress_reference::test_support::user_namespace(
            std::path::Path::new(REFERENCE_USER_FILE),
            &[],
            Some(
                "agents = [\"api.openai.com\", \"set:corp\"]\n\
                 corp = [\"10.0.0.5\", \"git.corp.example\"]\n",
            ),
        );

        // (i) a persisted `set:agents`: every line names the reference the user
        // wrote, and none names `set:corp`, which they did not.
        let authority =
            resolve_saved_with_tools(Default::default(), &["set:agents"], empty_cli(), &namespace);
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(
                "==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:agents)\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "==> Egress policy: allowing TLS to agents (2)\n==> list: agent-vm access egress\n"
            ),
            "{text}"
        );
        assert!(!text.contains("set:corp"), "a nested set was named: {text}");

        // (ii) two sets granting the same name share one line, in written order:
        // the shared name counts toward each reference, so the line names both and
        // the name itself is printed once (as the two counts), never twice.
        let namespace = crate::egress_reference::test_support::user_namespace(
            std::path::Path::new(REFERENCE_USER_FILE),
            &[],
            Some(
                "agents = [\"api.openai.com\"]\n\
                 corp = [\"api.openai.com\", \"git.corp.example\", \"10.0.0.5\"]\n",
            ),
        );
        let authority = resolve_saved_with_tools(
            Default::default(),
            &["set:agents", "set:corp"],
            empty_cli(),
            &namespace,
        );
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("==> Egress policy: allowing TLS to agents (1), corp (2)\n"),
            "{text}"
        );
        // One line, so one occurrence of the collapse pointer, and the shared name
        // is not listed a second time.
        assert_eq!(text.matches("allowing TLS to").count(), 1, "{text}");
        assert_eq!(text.matches("api.openai.com").count(), 0, "{text}");
        // The table still attributes the shared name to both references, which is
        // what "counts toward each" means.
        let vias: Vec<String> = authority
            .effective_rows(&[], crate::effective_egress::RowStatus::Applied)
            .into_iter()
            .filter(|row| row.destination.cell() == "api.openai.com")
            .filter_map(|row| row.via)
            .collect();
        assert_eq!(vias, ["set:agents", "set:corp"]);
        assert!(
            text.contains(
                "==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:corp)\n"
            ),
            "{text}"
        );

        // (iii) a CLI set reference is tagged as the CLI's, with no persisted
        // word anywhere.
        let text = cli_refusal_lines(&["set:agents"], &namespace);
        assert!(
            text.contains("==> Egress policy: allowing TLS to agents (1) (--allow-egress)\n"),
            "{text}"
        );
        assert!(!text.contains("persisted"), "{text}");
    }

    /// A23: a launch whose only authority is CLI references prints no line
    /// containing `persisted` — including the provenance header, which needs a
    /// user `[network]` table.
    #[test]
    fn cli_only_references_never_say_persisted() {
        let sets = reference_sets(&[("codex", &["api.openai.com"])]);
        let text = cli_refusal_lines(&["set:codex"], &sets);
        assert!(!text.contains("persisted"), "{text}");
        assert_eq!(
            text,
            "==> Egress policy: allowing TLS to codex (1) (--allow-egress)\n\
==> list: agent-vm access egress\n"
        );
        // With no reference: no tag, and since nothing collapsed, no pointer.
        let sets = reference_sets(&[]);
        let text = cli_refusal_lines(&["api.example.com"], &sets);
        assert_eq!(text, "==> Egress policy: allowing TLS to api.example.com\n");
    }

    /// ADR-0075: `tool:NAME` is gone from every egress grammar, so the allowance
    /// grammar decides — `tool:8443` is the literal `tcp://tool:8443`, and
    /// `tool:codex` is a port error. The reference *rebinding* this test used to
    /// pin cannot happen any more; what can is that a numeric name is a set.
    #[test]
    fn numeric_name_is_a_set_not_a_port_hostname_on_the_flag() {
        let sets = reference_sets(&[("8443", &["other.example:9443"])]);
        let text = cli_refusal_lines(&["set:8443"], &sets);
        assert!(
            text.contains(
                "==> Egress policy: allowing TLS to 8443 (1) on ports 9443 (--allow-egress)\n"
            ),
            "{text}"
        );
        assert!(!text.contains("tcp://tool:8443"), "{text}");
    }

    /// A21, policy half: a duplicate reference grants once, and an allowance
    /// reached both ways is one entry marked direct and via.
    #[test]
    fn a_duplicate_reference_grants_once_and_keeps_both_attributions() {
        let sets = reference_sets(&[("codex", &["tcp://api.openai.com:443"])]);
        let authority = resolve_saved_with_tools(
            Default::default(),
            &["set:codex", "set:codex", "tcp://api.openai.com:443"],
            empty_cli(),
            &sets,
        );
        assert_eq!(
            authority
                .effective
                .hostnames
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["tcp://api.openai.com:443"]
        );
        let attributions = authority.hostname_attributions();
        assert_eq!(attributions.len(), 1);
        let attribution = &attributions[0];
        assert!(attribution.user.direct, "{attribution:?}");
        assert_eq!(
            attribution
                .user
                .via
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["set:codex"]
        );
    }

    // -- #631: the collapsed hostname lines --------------------------------

    /// The ticket's own example: every reference collapses to its own count and
    /// the bare names beyond three become one phrase.
    #[test]
    fn the_ticket_example_collapses_to_one_line_and_a_pointer() {
        let namespace = crate::egress_reference::test_support::user_namespace(
            std::path::Path::new(REFERENCE_USER_FILE),
            &[],
            Some(
                "anthropic = [\"api.anthropic.com\", \"platform.claude.com\"]\n\
                 openai = [\"api.openai.com\", \"auth.openai.com\", \"chatgpt.com\"]\n\
                 rust = [\"crates.io\", \"static.crates.io\", \"index.crates.io\"]\n",
            ),
        );
        let entries = [
            "set:anthropic",
            "set:openai",
            "set:rust",
            "b1.example",
            "b2.example",
            "b3.example",
            "b4.example",
            "b5.example",
            "b6.example",
            "b7.example",
        ];
        let authority =
            resolve_saved_with_tools(Default::default(), &entries, empty_cli(), &namespace);
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(
                "==> Egress policy: allowing TLS to anthropic (2), openai (3), rust (3), and 7 other hosts\n==> list: agent-vm access egress\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn three_bare_hosts_are_named_and_four_are_counted() {
        let three = ["a.example", "b.example", "c.example"];
        let mut out = Vec::new();
        resolve_saved(Default::default(), &three, empty_cli())
            .write_notices(&mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("==> Egress policy: allowing TLS to a.example, b.example, c.example\n"),
            "{text}"
        );
        assert!(!text.contains("list: agent-vm access egress"), "{text}");

        let four = ["a.example", "b.example", "c.example", "d.example"];
        let mut out = Vec::new();
        resolve_saved(Default::default(), &four, empty_cli())
            .write_notices(&mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(
                "==> Egress policy: allowing TLS to 4 hosts\n==> list: agent-vm access egress\n"
            ),
            "{text}"
        );

        // A line with a reference says `and N other hosts`, and only the bare
        // names count towards N.
        let sets = reference_sets(&[("x", &["x.example"])]);
        let entries = [
            "set:x",
            "b1.example",
            "b2.example",
            "b3.example",
            "b4.example",
        ];
        let authority = resolve_saved_with_tools(Default::default(), &entries, empty_cli(), &sets);
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("==> Egress policy: allowing TLS to x (1), and 4 other hosts\n"),
            "{text}"
        );
    }

    #[test]
    fn a_name_in_two_references_counts_toward_each() {
        let sets = reference_sets(&[("a", &["shared.example"]), ("b", &["shared.example"])]);
        let authority =
            resolve_saved_with_tools(Default::default(), &["set:a", "set:b"], empty_cli(), &sets);
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("==> Egress policy: allowing TLS to a (1), b (1)\n"),
            "{text}"
        );
    }

    #[test]
    fn ports_are_kept_on_every_line_once_a_non_443_port_is_intercepted() {
        let mut out = Vec::new();
        resolve_saved(
            Default::default(),
            &["api.example.com", "tcp://git.example.com:8443"],
            empty_cli(),
        )
        .write_notices(&mut out)
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches(" on ports ").count(), 2, "{text}");
        assert!(!text.contains("list: agent-vm access egress"), "{text}");
    }

    #[test]
    fn address_and_group_lines_keep_their_tags() {
        let namespace = crate::egress_reference::test_support::user_namespace(
            std::path::Path::new(REFERENCE_USER_FILE),
            &[],
            Some("agents = [\"10.0.0.5\"]\n"),
        );
        let authority = resolve_saved_with_tools(
            Default::default(),
            &["set:agents"],
            CliEgress {
                internet: Some(true),
                ..empty_cli()
            },
            &namespace,
        );
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(
                "==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:agents)\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "==> Egress policy: --allow-internet-egress enabled (public internet; does not itself grant LAN or host)\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn the_pointer_follows_the_hostname_lines_and_precedes_dns() {
        let sets = reference_sets(&[("codex", &["api.openai.com"]), ("corp", &["corp.example"])]);
        let authority = EgressAuthority::resolve(
            CliEgress {
                internet: Some(true),
                allowances: &["set:corp".to_owned()],
                ..empty_cli()
            },
            None,
            Some(&crate::config_sets::scope::LaunchScope::single_holder(
                crate::config_sources::SourceAlias::home(),
                std::path::Path::new(REFERENCE_USER_FILE),
                sets.clone(),
            )),
            None,
        )
        .unwrap();
        let mut out = Vec::new();
        authority.write_notices(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let pointer = text
            .find("==> list: agent-vm access egress\n")
            .expect("a reference collapsed, so the pointer is printed");
        let hostname = text
            .find("==> Egress policy: allowing TLS to ")
            .expect("one hostname line");
        let dns = text.find("==> Egress DNS: ").expect("one DNS line");
        assert!(hostname < pointer && pointer < dns, "{text}");
    }
}
