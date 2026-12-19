//! What a sandbox refused, coalesced per session and entry key.
//!
//! One [`SessionRefusals`] holds one live session's list. It is pure: it takes
//! decoded runtime records ([`NetworkLogRecord`]) and produces the entries, the
//! counters and a revision. Everything that touches a file, a socket or a
//! runtime lives in [`log`] and [`feed`], so the coalescing rules — the ones a
//! reader will argue about — are testable without any of those.
//!
//! The module stores **wire strings**, never the SDK's enums. `RefusalSite`,
//! `RefusalLayer` and `NameSource` are `#[non_exhaustive]`, so a record from a
//! newer runtime carries a value this build cannot name; keeping the string it
//! arrived as means such a record is displayed as what the runtime said instead
//! of being dropped or collapsed into a catch-all variant.
//!
//! Slice 1 never decides whether an allowance covers an entry. Entries keep
//! `last_revision` so coverage filtering can be added without a second pass over
//! the runtime's records.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use microsandbox::logs::{
    NameSource, NetworkLogEvent, NetworkLogRecord, NetworkRefusal, PlaceholderLocation,
    RefusalLayer, RefusalSite,
};

/// At most this many entries per session. A hostile or broken guest can open
/// destinations forever; past this the session counts what it did not keep
/// instead of growing without bound (AC12).
pub(crate) const MAX_ENTRIES_PER_SESSION: usize = 512;

/// DNS allows 253 bytes of name. A longer one is guest text, not a name.
pub(crate) const MAX_NAME_BYTES: usize = 253;

/// Every other stored string (protocol, site, layer) is a short wire token.
const MAX_FIELD_BYTES: usize = 32;

/// The largest encoded entry this build keeps in a session that declared ignores
/// (ADR-0088 B4).
///
/// Well under a 512th of the 1 MiB reply bound, and above every row this build
/// could write without a forged full name in the key: 254 bytes of key, 253 of
/// evidence, a 179-byte mark and the longest numbers come to 1,093.
pub(crate) const MAX_ENCODED_ENTRY_BYTES: usize = 2_046;

/// The aggregate encoded-entry budget path 3 enforces after a mutable session
/// mark has entered: 512 retained rows at the per-entry bound, derived rather
/// than widened.
pub(crate) const MAX_RETAINED_ENTRY_BYTES: usize =
    MAX_ENTRIES_PER_SESSION * MAX_ENCODED_ENTRY_BYTES;

/// Which admission guard path applies to one proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionPath {
    /// Declared ignores present: #895's per-entry guard unchanged.
    Declared,
    /// No declared ignores and no mutable mark has ever entered: no guard work.
    Fast,
    /// A mutable mark has entered: marked per-entry check plus aggregate budget.
    Mutable,
}

fn guarded_encoded_len(entry: &RefusalEntry) -> Result<u64, ()> {
    announcement::counters::ENCODER_GUARD_CALLS.bump();
    serde_json::to_vec(entry)
        .map(|bytes| bytes.len() as u64)
        .map_err(|_| ())
}

fn declared_over_bound(candidate: &RefusalEntry) -> bool {
    match guarded_encoded_len(candidate) {
        Ok(len) => len > MAX_ENCODED_ENTRY_BYTES as u64,
        Err(()) => true,
    }
}

/// The prefix of the ID hash input. Versioned so a later rule can change the
/// derivation without ever colliding with an ID from this one.
const ID_DOMAIN: &str = "agent-vm/refusal-id/v1";

/// One launch's identity, as the log and the control socket name it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct SessionId(String);

/// Deserialized through [`SessionId::parse`], so the one accepted spelling holds
/// for a value read from the log and not only for one read from the command line.
/// `access` prints a session ID, and a forged log must not be able to put terminal
/// escapes in that column (AC5).
impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        SessionId::parse(&text)
            .ok_or_else(|| serde::de::Error::custom("a session ID is exactly 8 lowercase hex"))
    }
}

impl SessionId {
    /// A fresh reservation drawn from the kernel's CSPRNG: 8 lowercase hex.
    pub(crate) fn generate() -> Self {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).expect("the kernel CSPRNG is available");
        Self(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Parse the one accepted spelling: exactly 8 lowercase hex digits.
    ///
    /// The strict spelling is what makes a session ID safe as a file name and a
    /// socket name: it is also what `discover` filters a directory listing by.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        is_hex8(text).then(|| Self(text.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// One accepted spelling for an ID, whether it names a session (as
/// [`SessionId::parse`] accepts) or a refusal entry inside one ([`RefusalId`]).
///
/// A refusal ID is the only value in a row that becomes a shell word in the
/// ACTION cell, and the log it comes from may not be host-only (AC5), so the
/// renderer asks the same question the session-ID parser does.
pub(crate) fn is_hex8(text: &str) -> bool {
    text.len() == 8
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One refusal's ID: the 8-lowercase-hex spelling [`assign_id`] assigns.
///
/// The log this value comes from may not be host-only, and `access` prints it as
/// one word of a command a human pastes, so it is *parsed* rather than checked:
/// [`RefusalEntry::id`] stays a `String`, because a damaged log must still be
/// listed, but a command is built only from a value of this type.
///
/// It renders as the plain word, with no [`crate::shell::PastedWord`] encoder:
/// every byte of the spelling is ASCII alphanumeric, which is inside ADR-0049's
/// bare set, so the encoder would take its plain branch and print exactly these
/// bytes. The invariant this type carries *is* "no quoting needed" — a value the
/// plain branch could not carry is not a `RefusalId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefusalId(String);

impl RefusalId {
    /// Parse the one accepted spelling: exactly 8 lowercase hex digits.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        is_hex8(text).then(|| Self(text.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RefusalId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Why nothing can be done about a refusal in this version (AC1's reason
/// column).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    /// A tenant network denial an allowance would cover once grants exist.
    NetworkDenial,
    /// A rule of the engine or the deployment profile, which no allowance can
    /// lift.
    PolicyLock,
    /// The credential boundary, which is not an egress decision at all.
    CredentialRefusal,
}

impl Kind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::NetworkDenial => "network denial",
            Self::PolicyLock => "policy lock",
            Self::CredentialRefusal => "credential refusal",
        }
    }

    /// The `Kind` as the coordinate of a key: stable wire text, never an enum
    /// discriminant, so the ID derivation survives a variant being added.
    fn key_name(self) -> &'static str {
        match self {
            Self::NetworkDenial => "network-denial",
            Self::PolicyLock => "policy-lock",
            Self::CredentialRefusal => "credential-refusal",
        }
    }
}

/// What an allowance would name, and therefore what coalesces.
///
/// The choice is §5's: the destination is the thing a grant would have to
/// mention. A DNS answer the guest's own resolver produced is not a destination
/// — the resolver address is — and a name the guest supplied over SNI or HTTP is
/// the destination, with the address kept as evidence.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "variant", rename_all = "kebab-case")]
pub(crate) enum Destination {
    /// No usable name evidence: the address the guest used.
    Address {
        protocol: String,
        ip: Option<IpAddr>,
        port: Option<u16>,
    },
    /// A guest-supplied name from SNI or an HTTP `Host`/`:authority`.
    Host {
        protocol: String,
        name: String,
        port: Option<u16>,
    },
    /// A name the guest asked the resolver for.
    DnsName { name: String },
}

impl Destination {
    fn variant_name(&self) -> &'static str {
        match self {
            Self::Address { .. } => "address",
            Self::Host { .. } => "host",
            Self::DnsName { .. } => "dns-name",
        }
    }

    fn protocol(&self) -> &str {
        match self {
            Self::Address { protocol, .. } | Self::Host { protocol, .. } => protocol,
            Self::DnsName { .. } => "",
        }
    }

    fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Address { ip, .. } => *ip,
            Self::Host { .. } | Self::DnsName { .. } => None,
        }
    }

    fn port(&self) -> Option<u16> {
        match self {
            Self::Address { port, .. } | Self::Host { port, .. } => *port,
            Self::DnsName { .. } => None,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Address { .. } => "",
            Self::Host { name, .. } | Self::DnsName { name } => name,
        }
    }

    /// The destination as ADR-0064's once-per-session hint names it.
    ///
    /// A name is named only when it *is* a DNS name — [`crate::dns_name`]'s LDH
    /// byte shape, bounded, lowercase, `[a-z0-9.-]` — and the address stands in
    /// only where the record carried one and no usable name. So this is the one
    /// rendering a launcher line takes: it cannot carry guest punctuation, which
    /// means neither a newline that would forge a launcher line nor a `;` that
    /// would append a sentence of the guest's choosing. `None` is a refusal with
    /// nothing printable to name, and the line is then printed alone.
    pub(crate) fn hint_target(&self) -> Option<String> {
        match self {
            Self::DnsName { name } | Self::Host { name, .. }
                if crate::dns_name::ldh_host_bytes(name.as_bytes()) =>
            {
                Some(name.clone())
            }
            Self::Address {
                ip: Some(ip),
                port: Some(port),
                ..
            } => Some(format!("{ip}:{port}")),
            Self::Address {
                ip: Some(ip),
                port: None,
                ..
            } => Some(ip.to_string()),
            _ => None,
        }
    }
}

/// The coalescing key: one entry per kind, destination and — for a credential
/// refusal — credential. ADR-0064 records why the credential is a coordinate and
/// what it costs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct EntryKey {
    pub(crate) kind: Kind,
    pub(crate) destination: Destination,
    /// Set for [`Kind::CredentialRefusal`] and no other kind. Absent in a log
    /// written before this coordinate existed; decodes as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) credential: Option<String>,
}

/// The bytes an ID is derived from: one field per line, an absent field empty.
///
/// Canonical in exactly the way the entry is: the same refusal on the same
/// session always produces the same bytes, whatever spelling the runtime
/// reported the name in.
///
/// The six lines are fixed, and a credential refusal appends the credential as a
/// seventh. Conditional on purpose: every ID a log already holds was derived from
/// the six-line form, and no credential-free ID may move.
pub(crate) fn key_bytes(key: &EntryKey) -> Vec<u8> {
    let mut lines = vec![
        key.kind.key_name().to_owned(),
        key.destination.variant_name().to_owned(),
        key.destination.protocol().to_lowercase(),
        key.destination
            .ip()
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        key.destination
            .port()
            .map(|port| port.to_string())
            .unwrap_or_default(),
        key.destination.name().to_ascii_lowercase(),
    ];
    if key.kind == Kind::CredentialRefusal {
        lines.push(key.credential.clone().unwrap_or_default());
    }
    lines.join("\n").into_bytes()
}

/// A name the guest supplied, which is therefore text and never a fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GuestName {
    pub(crate) name: String,
    /// The runtime's own `name_source` wire value, e.g. `sni` or `dns-cache`.
    pub(crate) source: String,
    /// Whether the runtime's name was longer than [`MAX_NAME_BYTES`] and had to
    /// be cut. Displayed, because a truncated name is not a name.
    pub(crate) truncated: bool,
}

impl GuestName {
    fn new(name: &str, source: String) -> Self {
        let truncated = name.len() > MAX_NAME_BYTES;
        let mut name = if truncated {
            name[..floor_char_boundary(name, MAX_NAME_BYTES)].to_owned()
        } else {
            name.to_owned()
        };
        name.retain(|c| c != '\0');
        Self {
            name,
            source,
            truncated,
        }
    }
}

/// Cut `text` at or below `limit` without splitting a character.
pub(crate) fn floor_char_boundary(text: &str, limit: usize) -> usize {
    let mut end = limit.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// One coalesced refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RefusalEntry {
    pub(crate) id: String,
    pub(crate) key: EntryKey,
    /// The runtime's `layer` wire value for the latest refusal.
    pub(crate) layer: String,
    /// The runtime's `site` wire value for the latest refusal.
    pub(crate) last_site: String,
    /// The address of the latest refusal, when the key does not carry one.
    pub(crate) last_ip: Option<IpAddr>,
    pub(crate) name: Option<GuestName>,
    /// The runtime's `location` wire value for the latest refusal that stated
    /// one, so a later record that stayed silent cannot erase it. Absent in an
    /// older log, on the same terms as [`EntryKey::credential`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_location: Option<String>,
    /// The runtime's `reason` wire value, on the same terms as
    /// [`RefusalEntry::last_location`].
    ///
    /// Evidence rather than identity, unlike the credential: a reason is a
    /// diagnosis of the latest attempt, so a row keyed on it would leave two rows
    /// differing by a cause that has since been fixed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reason: Option<String>,
    /// The tenant policy revision in force for the latest refusal. Unused in
    /// slice 1 (it decides nothing); kept so coverage filtering can be added
    /// later without re-reading the runtime's log.
    pub(crate) last_revision: u64,
    pub(crate) count: u64,
    /// How many of [`Self::count`] were **ignored** attempts, and which tool
    /// declared the ignore. Absent for a row nothing ignored, and in every row an
    /// older build wrote.
    ///
    /// On the row rather than on the session: an ignore set never changes after
    /// launch, so this is everything `access`, the prompt and the notifier need,
    /// and `count - ignored.count` is the announced count of a mixed row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ignored: Option<crate::ignores::Ignored>,
    pub(crate) first_ms: i64,
    pub(crate) last_ms: i64,
}

/// One entry's fields, decoded with a chosen mark decoder.
///
/// The mark is the only field whose decoder differs by boundary: the socket wire's
/// tagged envelope buffers its payload, so it walks the value
/// ([`crate::ignores::LenientMark`]), while the project log is a direct parser and
/// captures it raw ([`crate::ignores::RawMark`], a textual skip). One field list, so
/// a field added here is a compile error in both conversions below rather than a
/// silent gap in one of the two boundaries.
#[derive(Deserialize)]
#[serde(bound(deserialize = "M: Deserialize<'de> + Default"))]
pub(crate) struct EntryFields<M> {
    id: String,
    key: EntryKey,
    layer: String,
    last_site: String,
    last_ip: Option<IpAddr>,
    name: Option<GuestName>,
    #[serde(default)]
    last_location: Option<String>,
    #[serde(default)]
    last_reason: Option<String>,
    last_revision: u64,
    count: u64,
    #[serde(default)]
    ignored: M,
    first_ms: i64,
    last_ms: i64,
}

impl<M: Into<Option<crate::ignores::Ignored>>> From<EntryFields<M>> for RefusalEntry {
    fn from(fields: EntryFields<M>) -> Self {
        Self {
            id: fields.id,
            key: fields.key,
            layer: fields.layer,
            last_site: fields.last_site,
            last_ip: fields.last_ip,
            name: fields.name,
            last_location: fields.last_location,
            last_reason: fields.last_reason,
            last_revision: fields.last_revision,
            count: fields.count,
            ignored: fields.ignored.into(),
            first_ms: fields.first_ms,
            last_ms: fields.last_ms,
        }
    }
}

impl<'de> Deserialize<'de> for RefusalEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        EntryFields::<crate::ignores::LenientMark>::deserialize(deserializer).map(Into::into)
    }
}

/// One session's fields, decoded with the same chosen mark decoder.
#[derive(Deserialize)]
#[serde(bound(deserialize = "M: Deserialize<'de> + Default"))]
pub(crate) struct SnapshotFields<M> {
    info: SessionInfo,
    rev: u64,
    ended_ms: Option<i64>,
    heartbeat_ms: Option<i64>,
    suppressed: u64,
    lost: u64,
    gap: bool,
    entries: Vec<EntryFields<M>>,
}

impl<M: Into<Option<crate::ignores::Ignored>>> From<SnapshotFields<M>> for SessionSnapshot {
    fn from(fields: SnapshotFields<M>) -> Self {
        Self {
            info: fields.info,
            rev: fields.rev,
            ended_ms: fields.ended_ms,
            heartbeat_ms: fields.heartbeat_ms,
            suppressed: fields.suppressed,
            lost: fields.lost,
            gap: fields.gap,
            entries: fields.entries.into_iter().map(Into::into).collect(),
        }
    }
}

impl<'de> Deserialize<'de> for SessionSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        SnapshotFields::<crate::ignores::LenientMark>::deserialize(deserializer).map(Into::into)
    }
}

impl RefusalEntry {
    /// How many of [`Self::count`] attempts were **announced**: every one that was
    /// not ignored.
    ///
    /// The one number the three announcement seams read (ADR-0088): a row that
    /// mixed an ignored attempt with an announced one must be asked about, counted
    /// and posted only for the latter.
    pub(crate) fn announced_count(&self) -> u64 {
        match &self.ignored {
            Some(mark) => self.count.saturating_sub(mark.count),
            None => self.count,
        }
    }

    /// The entry as the announcement seams see it: unchanged when nothing about it
    /// was ignored, otherwise a copy whose `count` is
    /// [`Self::announced_count`].
    ///
    /// Borrowed in the common case, because every seam folds whole snapshots: a
    /// session with no ignores must not pay a clone per row per tick. The
    /// aggregate facts stay the row's own (its site, its address); only the count
    /// is the announced one, so a question or a banner still describes the
    /// destination the table shows.
    pub(crate) fn as_announced(&self) -> std::borrow::Cow<'_, Self> {
        if self.ignored.is_none() {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut announced = self.clone();
        announced.count = self.announced_count();
        std::borrow::Cow::Owned(announced)
    }

    /// The table's destination cell (#501 slice 3 §7.4).
    ///
    /// The destination is what an allowance would have to name, so it comes first
    /// and the guest's name is evidence after it — never the other way round. A
    /// name that is already in the destination is not repeated: for a hostname
    /// destination the evidence contributes only its source.
    ///
    /// One renderer for both surfaces: `agent-vm access` prints this cell and the
    /// in-terminal access prompt names the destination with it, so the prompt
    /// cannot describe a destination the command would not.
    pub(crate) fn destination_cell(&self) -> String {
        let evidence = |name: &GuestName| {
            format!(
                "({}, guest-supplied){}",
                crate::config::escape_str(source_label(&name.source)),
                if name.truncated {
                    " [name truncated]"
                } else {
                    ""
                }
            )
        };
        match &self.key.destination {
            Destination::DnsName { name } => {
                let mut text = format!("dns {}", crate::config::escape_str(name));
                if let Some(name) = &self.name {
                    text.push_str(&format!(" {}", evidence(name)));
                }
                text
            }
            Destination::Host {
                protocol,
                name,
                port,
            } => {
                // The name is guest text and the protocol is the runtime's, so
                // they are escaped separately: the `:port` between them is this
                // table's.
                let mut text = match port {
                    Some(port) => format!(
                        "{} {}:{port}",
                        crate::config::escape_str(protocol),
                        crate::config::escape_str(name)
                    ),
                    None => format!(
                        "{} {}",
                        crate::config::escape_str(protocol),
                        crate::config::escape_str(name)
                    ),
                };
                if let Some(evidence_name) = &self.name {
                    // The destination already names it; only a *different*
                    // spelling the guest used is worth printing.
                    if !evidence_name.name.eq_ignore_ascii_case(name) {
                        text.push_str(&format!(
                            " {}",
                            crate::config::escape_str(&evidence_name.name)
                        ));
                    }
                    text.push_str(&format!(" {}", evidence(evidence_name)));
                }
                if let Some(ip) = self.last_ip {
                    text.push_str(&format!(" · last IP {ip}"));
                }
                text
            }
            Destination::Address { protocol, ip, port } => {
                let target = match (ip, port) {
                    (Some(ip), Some(port)) => format!("{ip}:{port}"),
                    (Some(ip), None) => ip.to_string(),
                    (None, Some(port)) => format!("?{port}"),
                    (None, None) => "?".to_owned(),
                };
                let mut text = format!("{} {target}", crate::config::escape_str(protocol));
                if let Some(evidence_name) = &self.name {
                    text.push_str(&format!(
                        " · {} {}",
                        crate::config::escape_str(&evidence_name.name),
                        evidence(evidence_name)
                    ));
                }
                text
            }
        }
    }

    /// The row's reason: what, if anything, could change this decision.
    ///
    /// The engine's own rules and the platform floor are not egress decisions an
    /// allowance reaches, so they say which rule locked them rather than
    /// offering an action that would not work.
    pub(crate) fn reason(&self) -> String {
        if self.layer == "platform" {
            return "can't be allowed: platform policy".to_owned();
        }
        match self.key.kind {
            // Nothing in production renders this arm: `access`'s ACTION cell and
            // `allowances::grantable_destination` both decide a network denial
            // before they reach `reason()`, and the cell builds its own
            // `--session`-qualified command from the row it is printing. The arm
            // exists because `Kind` is exhaustive, and it states a reason rather
            // than a command, so it can never offer an ID that `access allow`
            // would refuse.
            Kind::NetworkDenial => {
                "can't be allowed yet: no allowance names this destination".to_owned()
            }
            Kind::CredentialRefusal => self.credential_policy_reason(),
            // `last_site` is the runtime's wire value as a forged record may
            // carry it, so it is escaped here, where it becomes text a reader
            // prints.
            Kind::PolicyLock => format!(
                "can't be allowed: built-in rule {}",
                crate::config::escape_str(&self.last_site)
            ),
        }
    }

    /// The credential boundary, then the facts the runtime stated.
    ///
    /// A record that states none of them keeps the bare sentence: a missing field
    /// means the record did not say, never that nothing was refused, so the cell
    /// never prints "none" and never names a cause it was not given.
    fn credential_policy_reason(&self) -> String {
        let mut text = "can't be allowed here: credential policy".to_owned();
        let credential = self.key.credential.as_deref();
        let location = self.last_location.as_deref().and_then(location_phrase);
        if credential.is_none() && location.is_none() && self.last_reason.is_none() {
            return text;
        }
        let subject = match credential {
            // The name the configuration supplied is still text a record may have
            // forged, so it is escaped where it becomes something a reader prints.
            Some(credential) => crate::config::escape_str(credential),
            // The engine's own 403 says this when the name would itself carry a
            // placeholder.
            None => "a credential".to_owned(),
        };
        text.push_str(&format!("; {subject} was sent"));
        if let Some(phrase) = location {
            text.push_str(&format!(" in {phrase}"));
        }
        if let Some(reason) = self.last_reason.as_deref() {
            text.push_str(&format!(", and {}", reason_clause(reason)));
        }
        text
    }
}

/// The runtime's `name_source` wire value, in the table's own words. An unknown
/// value is the runtime's own text, so the caller escapes it.
fn source_label(source: &str) -> &str {
    match source {
        "dns-cache" => "DNS cache",
        "sni" => "SNI",
        "http-host" => "HTTP host",
        "dns-query" => "DNS query",
        other => other,
    }
}

/// Where the placeholder was found, as the engine's own phrase for its wire value
/// (`PlaceholderLocation::phrase()`).
///
/// The log holds a string, so it is decoded back through the engine's type rather
/// than copied into a second table here. `None` for a value this build cannot
/// name — a forged record, or one a later runtime adds — so the cell says nothing
/// about where instead of pushing text into a phrase it does not fit.
fn location_phrase(location: &str) -> Option<&'static str> {
    serde_json::from_value::<PlaceholderLocation>(serde_json::Value::String(location.into()))
        .ok()
        .map(PlaceholderLocation::phrase)
}

/// Why the secret could not serve the request, in words.
///
/// "Host" is never the noun: the destination is the API side and this computer is
/// "outside the sandbox". A value this build cannot name is displayed as what the
/// runtime said, escaped, because the cell must not invent a cause.
fn reason_clause(reason: &str) -> String {
    match reason {
        "host-not-covered" => "its secret does not cover the destination".to_owned(),
        "credential-unavailable" => {
            "the real value could not be read outside the sandbox".to_owned()
        }
        "destination-unverified" => "the destination could not be verified".to_owned(),
        other => format!("the runtime reported {}", crate::config::escape_str(other)),
    }
}

/// The session an entry belongs to. `socket` is whether a control socket was
/// bound; a session without one is still listable from the log, and says so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionInfo {
    pub(crate) id: SessionId,
    pub(crate) pid: u32,
    pub(crate) started_ms: i64,
    pub(crate) socket: bool,
}

/// One session, whole. The same shape is the in-memory value, the log's record
/// and the `list` reply, so nothing has to be translated at a boundary and a
/// field cannot exist on one side only.
///
/// `Deserialize` is written by hand (see [`SnapshotFields`]) only to choose the
/// mark's decoder: the wire buffers and walks, the log captures raw.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct SessionSnapshot {
    pub(crate) info: SessionInfo,
    /// Bumped by every change. Absolute updates carry it, so a subscriber can
    /// discard anything it already has without tracking which fields moved.
    pub(crate) rev: u64,
    pub(crate) ended_ms: Option<i64>,
    /// When the follower last read the runtime's log successfully. Only used for
    /// a session with no control socket, where it is the only liveness evidence.
    pub(crate) heartbeat_ms: Option<i64>,
    /// Refusals the runtime decided but did not write.
    pub(crate) suppressed: u64,
    /// Refusals this session could not keep: past [`MAX_ENTRIES_PER_SESSION`].
    pub(crate) lost: u64,
    /// Whether a gap in the runtime's log was observed. The number missed is
    /// unknown by construction, so it is a flag rather than a count.
    pub(crate) gap: bool,
    pub(crate) entries: Vec<RefusalEntry>,
}

impl SessionSnapshot {
    pub(crate) fn new(info: SessionInfo) -> Self {
        Self {
            info,
            rev: 0,
            ended_ms: None,
            heartbeat_ms: None,
            suppressed: 0,
            lost: 0,
            gap: false,
            entries: Vec::new(),
        }
    }

    /// The entry IDs of this session, for the "same ID in two sessions" footer.
    pub(crate) fn ids(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.id.as_str())
    }
}

/// One absolute change: the entry that moved (if any) and every counter.
///
/// Absolute rather than a delta, so a subscriber that misses nothing still needs
/// no state machine, and one that misses something can be corrected by the next
/// update instead of staying wrong.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Update {
    pub(crate) rev: u64,
    /// The entry that moved. Boxed so `session_control::Reply::Update` stays the
    /// size of its other variants (`clippy::large_enum_variant`); serde's `Box` is
    /// transparent, so the wire form is the entry itself.
    pub(crate) entry: Option<Box<RefusalEntry>>,
    pub(crate) suppressed: u64,
    pub(crate) lost: u64,
    pub(crate) gap: bool,
}

/// Whether one ingest may be announced, and the exact facts the once-per-session
/// hint would name.
///
/// Not `bool`: the hint names a destination and carries the exact target
/// identity/eligibility/covered position, and a caller that must decide
/// "announce or not" from a loss also needs the record's own destination — an
/// attempt that could not be kept still happened, and counting `lost` is not a
/// reason to burn the hint's once-ness.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // one decode result per record; boxing would allocate per record
pub(crate) enum Ingested {
    /// Not ignored: the hint may fire, carrying the exact attempt facts.
    Announced(announcement::HintAttempt),
    /// Recorded but not announced — an ignored attempt, or a suppressed count.
    Quiet,
}

/// One live session's entries, counters and revision.
#[derive(Debug)]
pub(crate) struct SessionRefusals {
    snapshot: SessionSnapshot,
    index: HashMap<EntryKey, usize>,
    /// This launch's declared ignores, fixed before the first record. Empty
    /// for a session with no declarations and for every test fixture that has
    /// none.
    ignores: crate::ignores::DeclaredIgnores,
    /// Session-only mutable ignores and their bounded observed history.
    session_ignores: crate::ignores::SessionIgnoreTable,
    /// Seeded once from every retained raw row when the first mutable mark
    /// enters; path 3 bounds updates and inserts against it.
    retained_encoded_bytes: Option<u64>,
    /// Non-serialized bounded attempt history, keyed only by admitted Host/
    /// DnsName rows (#915). Rebuilt empty by `resume`.
    attempts: announcement::AttemptHistoryStore,
    /// Non-serialized O(1) raw point lookup by refusal ID.
    by_id: HashMap<String, usize>,
    /// Non-serialized sparse per-surface presentation overlays.
    surfaces: [announcement::SurfaceSnapshot; announcement::Surface::COUNT],
    /// Lazy mutable obligation book; `None` until the first mutable mark/cut.
    history: Option<Box<announcement::Book>>,
    /// Non-serialized owner-visible exact cold ledgers, one per surface, that
    /// consumers record receipts/dispositions into.
    ledgers: [announcement::ColdLedger; announcement::Surface::COUNT],
    /// Non-serialized cut/activation/gap serial.
    epoch: u64,
    /// Non-serialized gap observation serial, incremented on every observation.
    gap_seq: u64,
    /// Non-serialized monotone publish sequence: one per published ring item.
    pub_seq: u64,
    /// Non-serialized capture token, set once at `ended`.
    capture: Option<announcement::CaptureToken>,
    /// Non-serialized bounded final journal, initialized empty at `ended`.
    final_journal: Option<announcement::FinalJournal>,
    /// Non-serialized frozen carrier captured once at `ended`.
    frozen_carrier: Option<announcement::FinalCarrier>,
    /// Non-serialized once-per-session typed incomplete-notice sink.
    notice: announcement::NoticeSink,
    /// Non-serialized affected row changes produced by the last ingest, for the
    /// matching `Update` event's `affected` list (never serialized).
    pending_affected: Vec<announcement::RowChange>,
    /// Test-only: how many IDs this session has drawn, so a test can prove the
    /// capacity refusal happens before that work rather than merely giving the
    /// same answer.
    #[cfg(test)]
    id_assignments: std::cell::Cell<u64>,
}

impl SessionRefusals {
    pub(crate) fn new(info: SessionInfo) -> Self {
        Self {
            snapshot: SessionSnapshot::new(info),
            index: HashMap::new(),
            ignores: crate::ignores::DeclaredIgnores::default(),
            session_ignores: crate::ignores::SessionIgnoreTable::new(),
            retained_encoded_bytes: None,
            attempts: announcement::AttemptHistoryStore::new(),
            by_id: HashMap::new(),
            surfaces: announcement::Surface::ALL.map(announcement::SurfaceSnapshot::new),
            history: None,
            ledgers: announcement::Surface::ALL.map(announcement::ColdLedger::new),
            epoch: 0,
            gap_seq: 0,
            pub_seq: 0,
            capture: None,
            final_journal: None,
            frozen_carrier: None,
            notice: announcement::NoticeSink::new(),
            pending_affected: Vec::new(),
            #[cfg(test)]
            id_assignments: std::cell::Cell::new(0),
        }
    }

    /// Resume from a snapshot read back from the log, rebuilding the index.
    ///
    /// A session ID is reserved once and never reused, so a snapshot is only ever
    /// handed back to the one process that reserved it.
    pub(crate) fn resume(snapshot: SessionSnapshot) -> Self {
        let index = snapshot
            .entries
            .iter()
            .enumerate()
            .map(|(position, entry)| (entry.key.clone(), position))
            .collect();
        let by_id = snapshot
            .entries
            .iter()
            .enumerate()
            .map(|(position, entry)| (entry.id.clone(), position))
            .collect();
        Self {
            snapshot,
            index,
            ignores: crate::ignores::DeclaredIgnores::default(),
            session_ignores: crate::ignores::SessionIgnoreTable::new(),
            retained_encoded_bytes: None,
            attempts: announcement::AttemptHistoryStore::new(),
            by_id,
            surfaces: announcement::Surface::ALL.map(announcement::SurfaceSnapshot::new),
            history: None,
            ledgers: announcement::Surface::ALL.map(announcement::ColdLedger::new),
            epoch: 0,
            gap_seq: 0,
            pub_seq: 0,
            capture: None,
            final_journal: None,
            frozen_carrier: None,
            notice: announcement::NoticeSink::new(),
            pending_affected: Vec::new(),
            #[cfg(test)]
            id_assignments: std::cell::Cell::new(0),
        }
    }

    /// Fix this launch's ignore set. Called once, before the feed follows the
    /// runtime: nothing may change it afterwards, which is what lets the row carry
    /// its own mark.
    pub(crate) fn with_ignores(mut self, ignores: crate::ignores::DeclaredIgnores) -> Self {
        self.ignores = ignores;
        self
    }

    pub(crate) fn snapshot(&self) -> SessionSnapshot {
        self.snapshot.clone()
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.snapshot.ended_ms.is_some()
    }

    /// Whether `ended` has frozen this session (the capture token is set before
    /// the raw snapshot ended flag could be observed).
    #[allow(dead_code)]
    pub(crate) fn capture_started(&self) -> bool {
        self.capture.is_some()
    }

    /// O(1) raw point lookup by refusal ID, under the caller's lock.
    pub(crate) fn raw_entry_by_id(&self, id: &str) -> Option<&RefusalEntry> {
        self.by_id
            .get(id)
            .and_then(|position| self.snapshot.entries.get(*position))
    }

    /// The retained attempt-history length for a row, if it has history.
    pub(crate) fn attempt_history_len(&self, id: &str) -> Option<usize> {
        self.attempts
            .get(&id.to_owned())
            .map(|row| row.records.len())
    }

    /// The Hint-surface cut floor for a row after a cut, if any.
    #[allow(dead_code)]
    pub(crate) fn cut_floor_for(
        &self,
        surface: announcement::Surface,
        id: &str,
    ) -> Option<announcement::Ordinal> {
        self.history.as_ref().and_then(|book| {
            book.cut_floors
                .get(&(surface, id.to_owned()))
                .and_then(|floors| floors.name)
        })
    }

    /// The sparse overlay presentation for one surface/row, if it is not
    /// `Legacy` (O(1) lookup).
    pub(crate) fn surface_presentation(
        &self,
        surface: announcement::Surface,
        id: &str,
    ) -> Option<&announcement::PresentedEntry> {
        self.surfaces[surface.index()].rows.get(id)
    }

    /// Draw the next publish sequence, one per published ring item.
    pub(crate) fn next_pub_seq(&mut self) -> announcement::PubSeq {
        self.pub_seq = self.pub_seq.saturating_add(1);
        announcement::PubSeq(self.pub_seq)
    }

    /// The current publish sequence (no bump).
    pub(crate) fn pub_seq(&self) -> announcement::PubSeq {
        announcement::PubSeq(self.pub_seq)
    }

    /// The current epoch.
    pub(crate) fn epoch(&self) -> announcement::Epoch {
        announcement::Epoch(self.epoch)
    }

    /// The current revision.
    pub(crate) fn revision(&self) -> announcement::Revision {
        announcement::Revision(self.snapshot.rev)
    }

    /// Build a typed snapshot for one consumer surface: one raw carrier plus
    /// only that surface's sparse overlay rows map (never a raw-entry pass).
    pub(crate) fn typed_snapshot_for(
        &self,
        surface: announcement::Surface,
    ) -> announcement::TypedSnapshot {
        announcement::counters::SNAPSHOT_CARRIER_ENTER.bump();
        let source = &self.surfaces[surface.index()];
        announcement::counters::PRESENTATION_ALLOCATIONS.add(source.rows.len() as u64);
        let mut surfaces = announcement::Surface::ALL.map(announcement::SurfaceSnapshot::new);
        surfaces[surface.index()] = source.clone();
        announcement::TypedSnapshot {
            raw: self.snapshot.clone(),
            rev: self.revision(),
            epoch: self.epoch(),
            pub_seq: self.pub_seq(),
            complete: announcement::Completeness::Complete,
            surfaces,
        }
    }

    /// Test-only positive control: a deliberate raw-entry row pass bumps the
    /// snapshot row-pass counter once per raw row, proving zero assertions can
    /// detect a pass if one is reintroduced.
    #[cfg(test)]
    pub(crate) fn typed_snapshot_row_pass_for_test(
        &self,
        surface: announcement::Surface,
    ) -> announcement::TypedSnapshot {
        let snapshot = self.typed_snapshot_for(surface);
        for _ in &self.snapshot.entries {
            announcement::counters::SNAPSHOT_ROW_PASS.bump();
        }
        snapshot
    }

    /// Test-only full carrier across all surfaces for diagnostics/assertions.
    #[cfg(test)]
    pub(crate) fn typed_snapshot(&self) -> announcement::TypedSnapshot {
        announcement::counters::SNAPSHOT_CARRIER_ENTER.bump();
        let sparse_rows: u64 = self
            .surfaces
            .iter()
            .map(|surface| surface.rows.len() as u64)
            .sum();
        announcement::counters::PRESENTATION_ALLOCATIONS.add(sparse_rows);
        let surfaces = self.surfaces.clone();
        announcement::TypedSnapshot {
            raw: self.snapshot.clone(),
            rev: self.revision(),
            epoch: self.epoch(),
            pub_seq: self.pub_seq(),
            complete: announcement::Completeness::Complete,
            surfaces,
        }
    }

    /// The once-per-session typed notice sink. Delivered to a supplied
    /// sink exactly once; no production terminal route is wired in #915.
    pub(crate) fn notice_sink(&self) -> announcement::NoticeSink {
        self.notice.clone()
    }

    /// Queue one typed incomplete notice once per session; later reasons do
    /// not replace or repeat the first.
    pub(crate) fn note_incomplete(&mut self, reason: announcement::IncompleteReason) -> bool {
        self.notice.queue(&self.snapshot.info.id, reason)
    }

    /// Latch any typed incomplete state already present in this session into
    /// the once-per-session notice sink (overflow/cold-ledger/history/final).
    pub(crate) fn sync_incomplete_notice(&mut self) {
        if self.notice.is_latched() {
            return;
        }
        let reason = self
            .final_journal
            .as_ref()
            .filter(|journal| journal.overflow)
            .map(|_| announcement::IncompleteReason::FinalJournalOverflow)
            .or_else(|| {
                self.frozen_carrier
                    .as_ref()
                    .and_then(|carrier| match carrier.complete {
                        announcement::Completeness::Incomplete(reason) => Some(reason),
                        announcement::Completeness::Complete => None,
                    })
            })
            .or_else(|| self.ledgers.iter().find_map(|ledger| ledger.overflow))
            .or_else(|| {
                self.surfaces.iter().find_map(|surface| {
                    surface
                        .rows
                        .values()
                        .find_map(|entry| match &entry.presentation {
                            announcement::RowPresentation::Incomplete { reason, .. } => {
                                Some(*reason)
                            }
                            _ => None,
                        })
                })
            });
        if let Some(reason) = reason {
            self.note_incomplete(reason);
        }
    }

    /// Freeze the session's affected rows at `ended`: capture token + frozen
    /// carrier with explicit cut floors, and an empty bounded final journal.
    pub(crate) fn freeze(&mut self) -> announcement::FinalCarrier {
        if self.capture.is_none() {
            let capture = announcement::CaptureToken {
                session: self.snapshot.info.id.clone(),
                revision: self.revision(),
                epoch: self.epoch(),
                pub_seq: self.pub_seq(),
            };
            self.final_journal = Some(announcement::FinalJournal::new(capture.clone()));
            self.capture = Some(capture);
        }
        let capture = match self.capture.clone() {
            Some(capture) => capture,
            None => {
                // Unreachable: set above when absent; keep typed fallback without panic.
                let capture = announcement::CaptureToken {
                    session: self.snapshot.info.id.clone(),
                    revision: self.revision(),
                    epoch: self.epoch(),
                    pub_seq: self.pub_seq(),
                };
                self.final_journal = Some(announcement::FinalJournal::new(capture.clone()));
                self.capture = Some(capture.clone());
                capture
            }
        };
        let rows = self.freeze_rows();
        let overflow_reason = self
            .ledgers
            .iter()
            .find_map(|ledger| ledger.overflow)
            .or_else(|| {
                rows.iter()
                    .find(|row| row.overflow)
                    .map(|_| announcement::IncompleteReason::AttemptHistoryOverflow)
            });
        let complete = match overflow_reason {
            Some(reason) => {
                self.note_incomplete(reason);
                announcement::Completeness::Incomplete(reason)
            }
            None => announcement::Completeness::Complete,
        };
        let pending_op = self.ledgers[announcement::Surface::Desktop.index()]
            .desktop
            .as_ref()
            .and_then(|desktop| desktop.pending_op.as_ref())
            .map(|post| announcement::FrozenOp {
                op: post.op,
                seq: post.seq,
                kind: post.kind,
                banner_id: post.banner_id.clone(),
                coverage: post.coverage.clone(),
                included_ids: post.coverage.iter().map(|row| row.id.clone()).collect(),
            });
        let carrier = announcement::FinalCarrier {
            capture,
            rows,
            pending_op,
            complete,
        };
        self.frozen_carrier = Some(carrier.clone());
        carrier
    }

    /// Record one affected transition after capture in the bounded ordered final
    /// journal. Before capture this is a no-op: live state already reflects it.
    pub(crate) fn record_final_transition(
        &mut self,
        op: Option<announcement::OpGen>,
        transition: announcement::FinalTransition,
    ) {
        let Some(journal) = self.final_journal.as_mut() else {
            return;
        };
        let seq = journal.entries.len() as u64 + 1;
        let entry = announcement::FinalJournalEntry {
            seq,
            op,
            transition,
        };
        let _ = journal.push(entry);
        if journal.overflow
            && let Some(carrier) = self.frozen_carrier.as_mut()
            && carrier.complete == announcement::Completeness::Complete
        {
            carrier.complete = announcement::Completeness::Incomplete(
                announcement::IncompleteReason::FinalJournalOverflow,
            );
        }
        if journal.overflow {
            self.note_incomplete(announcement::IncompleteReason::FinalJournalOverflow);
        }
    }

    /// The frozen carrier and journal captured at `ended`, if any.
    pub(crate) fn final_carrier_and_journal(
        &self,
    ) -> (
        Option<announcement::FinalCarrier>,
        Option<announcement::FinalJournal>,
    ) {
        (self.frozen_carrier.clone(), self.final_journal.clone())
    }

    /// Build the sparse frozen rows from the active book (empty for a cold
    /// session with no mutable mark/cut).
    fn freeze_rows(&self) -> Vec<announcement::FinalRow> {
        let Some(book) = self.history.as_ref() else {
            return self.freeze_cold_fixed_rows();
        };
        let mut rows: Vec<announcement::FinalRow> = Vec::new();
        for surface in announcement::Surface::ALL {
            let mut row_ids: std::collections::BTreeSet<announcement::RowId> =
                std::collections::BTreeSet::new();
            for (s, row, _) in book.states.keys() {
                if *s == surface {
                    row_ids.insert(row.clone());
                }
            }
            for (s, row) in book.cut_floors.keys() {
                if *s == surface {
                    row_ids.insert(row.clone());
                }
            }
            for (s, row) in book.ignore_floors.keys() {
                if *s == surface {
                    row_ids.insert(row.clone());
                }
            }
            for id in row_ids {
                let history = self.attempts.get(&id);
                let ordinals: std::collections::BTreeSet<announcement::Ordinal> = book
                    .states
                    .keys()
                    .filter(|(s, row, _)| *s == surface && row == &id)
                    .map(|(_, _, ordinal)| *ordinal)
                    .collect();
                let mut attempts: Vec<announcement::FrozenAttempt> = Vec::new();
                for ordinal in ordinals {
                    let state = book.states.get(&(surface, id.clone(), ordinal));
                    let lane = book
                        .lanes
                        .get(&(surface, id.clone(), ordinal))
                        .cloned()
                        .unwrap_or(announcement::LaneKey::Other);
                    let facts = history
                        .and_then(|h| h.records.iter().find(|r| r.ordinal == ordinal))
                        .map(|r| r.evidence.clone())
                        .unwrap_or_else(|| announcement::AttemptEvidence {
                            name: None,
                            site: String::new(),
                            ip: None,
                            observed_ms: 0,
                            policy_revision: 0,
                        });
                    let frozen_state = match state {
                        Some(announcement::AttemptState::Owed { .. }) => {
                            announcement::FrozenState::Owed
                        }
                        Some(announcement::AttemptState::Staged { op, frame }) => {
                            announcement::FrozenState::Staged {
                                op: *op,
                                frame: *frame,
                            }
                        }
                        Some(announcement::AttemptState::InFlight { op, .. }) => {
                            announcement::FrozenState::InFlight(*op)
                        }
                        Some(announcement::AttemptState::Delivered { op, .. }) => {
                            announcement::FrozenState::Delivered(*op)
                        }
                        Some(announcement::AttemptState::Answered { op, scope, kind }) => {
                            announcement::FrozenState::Answered {
                                op: *op,
                                scope: *scope,
                                kind: *kind,
                            }
                        }
                        Some(announcement::AttemptState::Declined { reason }) => {
                            announcement::FrozenState::Declined(*reason)
                        }
                        Some(announcement::AttemptState::Excluded { .. }) => {
                            announcement::FrozenState::Excluded
                        }
                        Some(announcement::AttemptState::Withdrawn { op }) => {
                            announcement::FrozenState::Withdrawn(*op)
                        }
                        None => announcement::FrozenState::Owed,
                    };
                    let wait = book
                        .waits
                        .get(&(surface, id.clone(), ordinal))
                        .copied()
                        .unwrap_or(announcement::WaitDisposition::Immediate);
                    attempts.push(announcement::FrozenAttempt {
                        ordinal,
                        lane,
                        facts,
                        state: frozen_state,
                        wait,
                    });
                }
                let cut_floors = book
                    .cut_floors
                    .get(&(surface, id.clone()))
                    .copied()
                    .unwrap_or_default();
                let ignore_floors = book
                    .ignore_floors
                    .get(&(surface, id.clone()))
                    .copied()
                    .unwrap_or_default();
                let overflow = history.map(|h| h.overflow).unwrap_or(false);
                rows.push(announcement::FinalRow {
                    id,
                    surface,
                    attempts,
                    overflow,
                    cut_floors,
                    ignore_floors,
                });
            }
        }
        rows
    }

    /// Cold fixed-declaration affected rows for the final carrier: sparse only
    /// (rows that actually carry an ignored mark), built from `AttemptHistory`
    /// plus exact cold ledger receipts/dispositions with `Book = None`.
    fn freeze_cold_fixed_rows(&self) -> Vec<announcement::FinalRow> {
        let mut rows = Vec::new();
        for surface in [
            announcement::Surface::Prompt,
            announcement::Surface::Desktop,
        ] {
            let ledger = &self.ledgers[surface.index()];
            for (id, history) in &self.attempts.rows {
                let Some(raw) = self.raw_entry_by_id(id) else {
                    continue;
                };
                if raw.ignored.is_none() {
                    continue;
                }
                let baseline = ledger.baselines.get(id).copied();
                let receipts = ledger.receipts(id);
                let mut attempts = Vec::new();
                for record in &history.records {
                    let lane = record.lane_key();
                    let facts = record.evidence.clone();
                    let mut wait = announcement::WaitDisposition::Immediate;
                    if let Some(desktop) = &ledger.desktop
                        && let Some(pending) = desktop.pending.get(id)
                        && let Some(attempt) = pending.attempts.get(&record.ordinal)
                    {
                        wait = attempt.disposition;
                    }
                    let mut state =
                        if record.ignored || baseline.is_some_and(|b| record.ordinal <= b) {
                            announcement::FrozenState::Excluded
                        } else {
                            announcement::FrozenState::Owed
                        };
                    if let Some(receipts) = receipts {
                        let answered = receipts.answered.iter().find(|receipt| {
                            receipt
                                .ranges
                                .iter()
                                .any(|range| range.contains(record.ordinal))
                        });
                        let post_acked = receipts.post_acked.iter().find(|receipt| {
                            receipt
                                .ranges
                                .iter()
                                .any(|range| range.contains(record.ordinal))
                        });
                        if let Some(receipt) = answered {
                            if let announcement::ColdReceiptKind::Answer { scope, answer, .. } =
                                &receipt.kind
                            {
                                state = announcement::FrozenState::Answered {
                                    op: receipt.op,
                                    scope: *scope,
                                    kind: *answer,
                                };
                            }
                        } else if let Some(receipt) = post_acked {
                            state = announcement::FrozenState::Delivered(
                                receipt.op.unwrap_or(announcement::OpGen(0)),
                            );
                        } else if receipts
                            .withdrawn
                            .iter()
                            .any(|range| range.contains(record.ordinal))
                        {
                            state = announcement::FrozenState::Withdrawn(announcement::OpGen(0));
                        } else if let Some(receipt) = receipts.declined.iter().find(|receipt| {
                            receipt
                                .ranges
                                .iter()
                                .any(|range| range.contains(record.ordinal))
                        }) && let announcement::ColdReceiptKind::Declined { reason } =
                            &receipt.kind
                        {
                            state = announcement::FrozenState::Declined(*reason);
                        }
                    }
                    if let Some(prompt) = &ledger.prompt
                        && surface == announcement::Surface::Prompt
                    {
                        for question in &prompt.questions {
                            if question.row == *id && question.coverage.contains(record.ordinal) {
                                let frame = match question.state {
                                    announcement::ColdQuestionState::Queued => {
                                        announcement::FrameTag::Queued
                                    }
                                    announcement::ColdQuestionState::Reserved(fg) => {
                                        announcement::FrameTag::Reserved(fg)
                                    }
                                    announcement::ColdQuestionState::Visible => {
                                        announcement::FrameTag::Visible
                                    }
                                };
                                state = announcement::FrozenState::Staged {
                                    op: question.op,
                                    frame,
                                };
                            }
                        }
                    }
                    if let Some(desktop) = &ledger.desktop
                        && surface == announcement::Surface::Desktop
                    {
                        let receipt_delivered = receipts.is_some_and(|receipts| {
                            receipts.post_acked.iter().any(|receipt| {
                                receipt
                                    .ranges
                                    .iter()
                                    .any(|range| range.contains(record.ordinal))
                            })
                        });
                        for (nid, notified) in &desktop.notified {
                            if nid == id
                                && notified.delivered.contains(record.ordinal)
                                && !receipt_delivered
                            {
                                state = announcement::FrozenState::Delivered(
                                    notified.op.unwrap_or(announcement::OpGen(0)),
                                );
                            }
                        }
                        if let Some(post) = &desktop.pending_op {
                            for coverage in &post.coverage {
                                if coverage.id == *id && coverage.lanes.contains(record.ordinal) {
                                    state = announcement::FrozenState::InFlight(post.op);
                                }
                            }
                        }
                    }
                    attempts.push(announcement::FrozenAttempt {
                        ordinal: record.ordinal,
                        lane,
                        facts,
                        state,
                        wait,
                    });
                }
                rows.push(announcement::FinalRow {
                    id: id.clone(),
                    surface,
                    attempts,
                    overflow: history.overflow,
                    cut_floors: announcement::RowLaneFloors::default(),
                    ignore_floors: announcement::RowLaneFloors::default(),
                });
            }
        }
        rows
    }
    /// Activate the lazy obligation book on the first mutable mark/cut.
    ///
    /// Seeds every admitted row's attempt states and lanes from the bounded
    /// attempt history under the caller's (live) lock, then imports each
    /// surface's exact cold ledger (baseline/observed/receipts + Prompt/Desktop
    /// dispositions) before any affected handoff. Idempotent once active.
    #[allow(dead_code)]
    pub(crate) fn activate_projection(&mut self) {
        if self.history.is_some() {
            return;
        }
        let mut book = announcement::Book::new();
        for surface in announcement::Surface::ALL {
            let rows: Vec<(announcement::RowId, &announcement::AttemptHistoryRow)> = self
                .attempts
                .rows
                .iter()
                .map(|(id, row)| (id.clone(), row))
                .collect();
            book.seed(surface, &rows);
        }
        for surface in announcement::Surface::ALL {
            let ledger = &self.ledgers[surface.index()];
            book.import_cold_ledger(surface, ledger);
        }
        self.history = Some(Box::new(book));
        self.sync_incomplete_notice();
    }

    /// The owner-visible cold ledger for one surface. Consumers record
    /// receipts/dispositions here under the live lock.
    pub(crate) fn cold_ledger(&self, surface: announcement::Surface) -> &announcement::ColdLedger {
        &self.ledgers[surface.index()]
    }

    /// Mutable access to one surface's cold ledger, under the caller's live lock.
    pub(crate) fn cold_ledger_mut(
        &mut self,
        surface: announcement::Surface,
    ) -> &mut announcement::ColdLedger {
        &mut self.ledgers[surface.index()]
    }

    /// Immutable access to the active obligation book, when projection is on.
    pub(crate) fn book(&self) -> Option<&announcement::Book> {
        self.history.as_deref()
    }

    /// Mutable access to the active obligation book, when projection is on.
    pub(crate) fn book_mut(&mut self) -> Option<&mut announcement::Book> {
        self.history.as_deref_mut()
    }

    /// Whether the mutable projection has been activated (: the hint fence
    /// uses the bounded active candidate queue only after first activation).
    pub(crate) fn projection_active(&self) -> bool {
        self.history.is_some()
    }

    /// Whether the raw row still resolves to the same actionable destination the
    /// witness promises ( first-frame raw/offer agreement recheck, O(1)
    /// `by_id` lookup). `witness` is the stored witness grantable destination;
    /// `None` means the witness was not grantable, so only a non-grantable raw
    /// row can agree.
    pub(crate) fn raw_offer_agrees(
        &self,
        id: &str,
        witness: Option<&crate::egress_policy::Allowance>,
    ) -> bool {
        announcement::counters::AUTHORITY_DERIVATION.bump();
        let Some(raw) = self.raw_entry_by_id(id) else {
            return false;
        };
        let raw_destination = crate::allowances::grantable_destination(raw).ok();
        match (witness, raw_destination) {
            (Some(witness), Some(raw)) => witness == &raw,
            (None, None) => true,
            _ => false,
        }
    }

    /// Derive and store the sparse overlay presentation for one affected row on
    /// the fixed-declaration cold path, never constructing/entering
    /// `Book`. Counts `FIXED_DERIVATION`, never `projection_enter`/
    /// `selection_enter`. Returns the stored presentation.
    pub(crate) fn derive_fixed_presentation(
        &mut self,
        surface: announcement::Surface,
        id: &str,
        now: std::time::Instant,
        backstop: std::time::Duration,
    ) -> Option<announcement::RowPresentation> {
        let id = id.to_owned();
        let raw = self.raw_entry_by_id(&id)?.clone();
        let history = self.attempts.get(&id).cloned()?;
        let receipts = self.ledgers[surface.index()].receipts(&id).cloned();
        // Exact per-attempt owed wait dispositions from this surface's ColdLedger
        // (fixed-declaration path, Book absent): a queued/visible Prompt question
        // or a committed/staged Desktop op is not owed; a pending Desktop attempt
        // carries its exact retained disposition/deadline; otherwise the attempt
        // is immediately postable. Never a hardcoded Immediate/backstop closure.
        let ledger = &self.ledgers[surface.index()];
        let mut pending_attempts: std::collections::HashMap<
            announcement::Ordinal,
            announcement::WaitDisposition,
        > = std::collections::HashMap::new();
        let mut pending_coverage = announcement::LaneSet::default();
        let mut pending_op_coverage = announcement::LaneSet::default();
        let mut prompt_question_coverage: Vec<announcement::LaneSet> = Vec::new();
        match surface {
            announcement::Surface::Desktop => {
                if let Some(desktop) = &ledger.desktop {
                    if let Some(pending) = desktop.pending.get(&id) {
                        pending_coverage = pending.coverage.clone();
                        for (ordinal, attempt) in &pending.attempts {
                            pending_attempts.insert(*ordinal, attempt.disposition);
                        }
                    }
                    if let Some(post) = &desktop.pending_op {
                        for coverage in &post.coverage {
                            if coverage.id == id {
                                pending_op_coverage
                                    .name
                                    .ranges
                                    .extend(coverage.lanes.name.ranges.iter().copied());
                                pending_op_coverage
                                    .other
                                    .ranges
                                    .extend(coverage.lanes.other.ranges.iter().copied());
                            }
                        }
                    }
                }
            }
            announcement::Surface::Prompt => {
                if let Some(prompt) = &ledger.prompt {
                    for question in &prompt.questions {
                        if question.row == id {
                            prompt_question_coverage.push(question.coverage.clone());
                        }
                    }
                }
            }
            announcement::Surface::Hint => {}
        }
        // The live fixed-declaration presentation selects from the exact owed
        // claims; subscription `baselines` are activation-import exclusions only,
        // never live discharge.
        let baseline = None;
        let row_has_ignore_floor = history.records.iter().any(|record| record.ignored);
        let selection = announcement::fixed_selection(
            &history,
            receipts.as_ref(),
            baseline,
            row_has_ignore_floor,
            |record| {
                let ordinal = record.ordinal;
                match surface {
                    announcement::Surface::Desktop => {
                        // Staged/in-flight Desktop attempts are not owed until a
                        // release returns them to pending.
                        if pending_op_coverage.contains(ordinal) {
                            return None;
                        }
                        if let Some(wait) = pending_attempts.get(&ordinal) {
                            return Some(*wait);
                        }
                        if pending_coverage.contains(ordinal) {
                            // Exact cold state missing a per-attempt record: stay
                            // conservative until its backstop rather than promote.
                            return Some(announcement::WaitDisposition::AwaitingSignal {
                                since: now,
                            });
                        }
                        Some(announcement::WaitDisposition::Immediate)
                    }
                    announcement::Surface::Prompt => {
                        if prompt_question_coverage
                            .iter()
                            .any(|coverage| coverage.contains(ordinal))
                        {
                            // In a queued/reserved/visible question: Staged, not
                            // Owed (settlement comes from the exact receipt).
                            return None;
                        }
                        Some(announcement::WaitDisposition::Immediate)
                    }
                    announcement::Surface::Hint => None,
                }
            },
            now,
            backstop,
        );
        let revision = self.revision();
        let presentation = if let Some(reason) = selection.incomplete {
            self.note_incomplete(reason);
            announcement::RowPresentation::Incomplete {
                id: id.to_owned(),
                revision,
                reason,
            }
        } else if selection.selected.is_empty() {
            announcement::RowPresentation::Quiet {
                id: id.to_owned(),
                revision,
                reason: selection.quiet,
            }
        } else {
            let witness = history
                .records
                .iter()
                .find(|record| Some(record.ordinal) == selection.witness)?;
            let first = history
                .records
                .iter()
                .find(|record| record.ordinal == selection.selected[0])?;
            let mut lanes = announcement::LaneSet::default();
            for ordinal in &selection.selected {
                let Some(record) = history.records.iter().find(|r| r.ordinal == *ordinal) else {
                    continue;
                };
                match record.lane_key() {
                    announcement::LaneKey::Name(_) => {
                        lanes.name.union_interval(*ordinal, *ordinal);
                    }
                    announcement::LaneKey::Other => {
                        lanes.other.union_interval(*ordinal, *ordinal);
                    }
                }
            }
            announcement::counters::AUTHORITY_DERIVATION.bump();
            announcement::counters::PRESENTATION_ALLOCATIONS.bump();
            let witness_allowance = witness.witness_allowance();
            let raw_allowance = crate::allowances::grantable_destination(&raw).ok();
            let actionable = match (&witness_allowance, &raw_allowance) {
                (Some(witness), Some(raw)) if witness == raw => Some(witness.clone()),
                _ => None,
            };
            let authority = announcement::OfferAuthority {
                witness: witness_allowance,
                raw: raw_allowance,
                actionable,
            };
            let mut presented = raw.clone();
            presented.count = selection.selected.len() as u64;
            presented.ignored = None;
            presented.first_ms = first.at_ms;
            presented.last_ms = witness.at_ms;
            presented.layer = witness.layer.clone();
            presented.last_site = witness.evidence.site.clone();
            presented.last_ip = witness.evidence.ip;
            presented.name = witness.evidence.name.clone();
            presented.last_revision = witness.evidence.policy_revision;
            announcement::RowPresentation::Presented(Box::new(announcement::PresentedRow {
                row: presented,
                witness: witness.evidence.clone(),
                witness_ordinal: witness.ordinal,
                first_ordinal: first.ordinal,
                raw_ordinal: announcement::Ordinal(raw.count),
                lanes: lanes.clone(),
                authority,
                complete: announcement::Completeness::Complete,
            }))
        };
        let snapshot = &mut self.surfaces[surface.index()];
        snapshot.view_gen = announcement::ViewGen(snapshot.view_gen.get() + 1);
        let view_gen = snapshot.view_gen;
        let coverage = match &presentation {
            announcement::RowPresentation::Presented(presented) => presented.lanes.clone(),
            _ => announcement::LaneSet::default(),
        };
        let provenance = match &presentation {
            announcement::RowPresentation::Presented(presented) => (
                Some(presented.witness_ordinal),
                announcement::Completeness::Complete,
            ),
            announcement::RowPresentation::Incomplete { reason, .. } => {
                (None, announcement::Completeness::Incomplete(*reason))
            }
            _ => (None, announcement::Completeness::Complete),
        };
        announcement::counters::PRESENTATION_ALLOCATIONS.bump();
        snapshot.rows.insert(
            id.to_owned(),
            announcement::PresentedEntry {
                presentation: presentation.clone(),
                view_gen,
                cuts_epoch: announcement::Epoch(self.epoch),
                coverage,
                provenance,
            },
        );
        Some(presentation)
    }

    /// Build and store the sparse presentation for one affected row from the
    /// active Book's selected postable owed attempts, returning the `RowChange`
    /// for event consumers. Unrelated rows never reach here, so they stay raw
    /// `Legacy`.
    pub(crate) fn materialize_active_surface(
        &mut self,
        surface: announcement::Surface,
        id: &str,
    ) -> Option<announcement::RowChange> {
        self.materialize_active_surface_with_min(surface, id, None)
    }

    fn materialize_active_surface_with_min(
        &mut self,
        surface: announcement::Surface,
        id: &str,
        min_view_gen: Option<announcement::ViewGen>,
    ) -> Option<announcement::RowChange> {
        let id = id.to_owned();
        let raw = self.raw_entry_by_id(&id)?.clone();
        if !self.active_row_affected(surface, &id) {
            return None;
        }
        let history = self.attempts.get(&id).cloned();
        let revision = self.revision();
        let epoch = self.epoch();
        let now = tokio::time::Instant::now().into_std();
        let backstop = crate::notify::coalesce::CUT_BACKSTOP;
        let (selected, cut_excluded_row, ignored_row, settled) = {
            let book = self.history.as_ref()?;
            let selected = book.selected_owed(surface, &id, now, backstop);
            let cut_excluded_row = book.cut_floors.contains_key(&(surface, id.clone()));
            let ignored_row = book.has_ignore_floor(surface, &id)
                || history
                    .as_ref()
                    .is_some_and(|history| history.records.iter().any(|r| r.ignored))
                || book.states.iter().any(|((s, r, _), state)| {
                    *s == surface
                        && r == &id
                        && matches!(
                            state,
                            announcement::AttemptState::Excluded {
                                reason: announcement::ExcludeReason::Ignore
                            }
                        )
                })
                || book
                    .ignore_pending
                    .iter()
                    .any(|(s, r, _)| *s == surface && r == &id);
            let settled = book.states.iter().any(|((s, r, _), state)| {
                *s == surface
                    && r == &id
                    && matches!(
                        state,
                        announcement::AttemptState::Answered { .. }
                            | announcement::AttemptState::Withdrawn { .. }
                            | announcement::AttemptState::Delivered { .. }
                    )
            });
            (selected, cut_excluded_row, ignored_row, settled)
        };
        let overflow = history.as_ref().is_some_and(|row| row.overflow);
        let presentation = if overflow {
            announcement::RowPresentation::Incomplete {
                id: id.clone(),
                revision,
                reason: announcement::IncompleteReason::AttemptHistoryOverflow,
            }
        } else if selected.is_empty() {
            let reason = announcement::quiet_reason(cut_excluded_row, ignored_row, settled);
            announcement::RowPresentation::Quiet {
                id: id.clone(),
                revision,
                reason,
            }
        } else {
            let history = history?;
            let witness_ordinal = selected.last().map(|(o, _)| *o)?;
            let witness = history
                .records
                .iter()
                .find(|r| r.ordinal == witness_ordinal)?;
            let first = history
                .records
                .iter()
                .find(|r| r.ordinal == selected[0].0)?;
            let mut lanes = announcement::LaneSet::default();
            for (ordinal, lane) in &selected {
                match lane {
                    announcement::LaneKey::Name(_) => {
                        lanes.name.union_interval(*ordinal, *ordinal);
                    }
                    announcement::LaneKey::Other => {
                        lanes.other.union_interval(*ordinal, *ordinal);
                    }
                }
            }
            announcement::counters::AUTHORITY_DERIVATION.bump();
            announcement::counters::PRESENTATION_ALLOCATIONS.bump();
            let witness_allowance = witness.witness_allowance();
            let raw_allowance = crate::allowances::grantable_destination(&raw).ok();
            let actionable = match (&witness_allowance, &raw_allowance) {
                (Some(w), Some(r)) if w == r => Some(w.clone()),
                _ => None,
            };
            let authority = announcement::OfferAuthority {
                witness: witness_allowance,
                raw: raw_allowance,
                actionable,
            };
            let mut presented = raw;
            presented.count = selected.len() as u64;
            presented.ignored = None;
            presented.first_ms = first.at_ms;
            presented.last_ms = witness.at_ms;
            presented.layer = witness.layer.clone();
            presented.last_site = witness.evidence.site.clone();
            presented.last_ip = witness.evidence.ip;
            presented.name = witness.evidence.name.clone();
            presented.last_revision = witness.evidence.policy_revision;
            announcement::RowPresentation::Presented(Box::new(announcement::PresentedRow {
                row: presented,
                witness: witness.evidence.clone(),
                witness_ordinal: witness.ordinal,
                first_ordinal: first.ordinal,
                raw_ordinal: announcement::Ordinal(
                    self.raw_entry_by_id(&id).map_or(0, |e| e.count),
                ),
                lanes,
                authority,
                complete: announcement::Completeness::Complete,
            }))
        };
        let snapshot = &mut self.surfaces[surface.index()];
        let next = announcement::ViewGen(snapshot.view_gen.get().saturating_add(1));
        let view_gen = min_view_gen.map_or(next, |min| min.max(next));
        snapshot.view_gen = view_gen;
        let coverage = match &presentation {
            announcement::RowPresentation::Presented(p) => p.lanes.clone(),
            _ => announcement::LaneSet::default(),
        };
        let provenance = match &presentation {
            announcement::RowPresentation::Presented(p) => (
                Some(p.witness_ordinal),
                announcement::Completeness::Complete,
            ),
            announcement::RowPresentation::Incomplete { reason, .. } => {
                (None, announcement::Completeness::Incomplete(*reason))
            }
            _ => (None, announcement::Completeness::Complete),
        };
        announcement::counters::PRESENTATION_ALLOCATIONS.bump();
        snapshot.rows.insert(
            id.clone(),
            announcement::PresentedEntry {
                presentation: presentation.clone(),
                view_gen,
                cuts_epoch: epoch,
                coverage: coverage.clone(),
                provenance,
            },
        );
        Some(announcement::RowChange {
            surface,
            id,
            view_gen,
            revision,
            epoch,
            presentation,
            coverage,
            provenance,
        })
    }

    /// Refresh an affected presentation on the fixed-declaration cold path from
    /// exact owner state. For an active projection the stored overlay is
    /// returned without fixed derivation; for an unaffected legacy row `None`.
    pub(crate) fn refresh_affected_presentation(
        &mut self,
        surface: announcement::Surface,
        id: &str,
        now: std::time::Instant,
        backstop: std::time::Duration,
    ) -> Option<announcement::RowPresentation> {
        if self.history.is_some() {
            if self.active_row_affected(surface, id)
                && let Some(change) = self.materialize_active_surface(surface, id)
            {
                return Some(change.presentation);
            }
            return self
                .surface_presentation(surface, id)
                .map(|entry| entry.presentation.clone());
        }
        let affected = self
            .raw_entry_by_id(id)
            .is_some_and(|entry| entry.ignored.is_some());
        if !affected {
            return None;
        }
        self.derive_fixed_presentation(surface, id, now, backstop)
    }

    /// After an affected admission on a fixed-declaration launch, derive its
    /// sparse overlay presentation eagerly (admission is an allowed derivation
    /// seam; read/fold/lag/flush are not).
    fn refresh_fixed_after_admission(&mut self, id: &str) {
        if self.history.is_some() {
            self.refresh_active_after_admission(id);
            return;
        }
        let affected = self
            .raw_entry_by_id(id)
            .is_some_and(|entry| entry.ignored.is_some());
        if !affected {
            return;
        }
        for surface in [
            announcement::Surface::Prompt,
            announcement::Surface::Desktop,
        ] {
            let now = std::time::Instant::now();
            let _ = self.derive_fixed_presentation(
                surface,
                id,
                now,
                crate::notify::coalesce::CUT_BACKSTOP,
            );
            if let Some(entry) = self.surface_presentation(surface, id).cloned() {
                let revision = self.revision();
                let epoch = self.epoch();
                self.pending_affected.push(announcement::RowChange {
                    surface,
                    id: id.to_owned(),
                    view_gen: entry.view_gen,
                    revision,
                    epoch,
                    presentation: entry.presentation,
                    coverage: entry.coverage,
                    provenance: entry.provenance,
                });
            }
        }
    }

    /// Whether a row on one surface is affected (has an excluded/ignored mark or
    /// a per-surface cut floor), so an active projection materializes its sparse
    /// presentation while unrelated rows stay raw `Legacy`.
    fn active_row_affected(&self, surface: announcement::Surface, id: &str) -> bool {
        if self
            .raw_entry_by_id(id)
            .is_some_and(|entry| entry.ignored.is_some())
        {
            return true;
        }
        if self.surface_presentation(surface, id).is_some() {
            return true;
        }
        self.history.as_ref().is_some_and(|book| {
            book.cut_floors.contains_key(&(surface, id.to_owned()))
                || book.has_ignore_floor(surface, &id.to_owned())
                || book.states.iter().any(|((s, r, _), state)| {
                    *s == surface
                        && r == id
                        && !matches!(state, announcement::AttemptState::Owed { .. })
                })
        })
    }

    /// Materialize one affected row's sparse presentation from the active Book
    /// under the live lock at admission/receipt (`fixed_derivation` never runs
    /// on this path; it is the projected selection/materialization).
    fn refresh_active_after_admission(&mut self, id: &str) {
        if self.history.is_none() {
            return;
        }
        for surface in [
            announcement::Surface::Prompt,
            announcement::Surface::Desktop,
        ] {
            if !self.active_row_affected(surface, id) {
                continue;
            }
            if let Some(change) = self.materialize_active_surface(surface, id) {
                self.pending_affected.push(change);
            }
        }
    }

    /// Apply a name cut for one canonical domain on one surface.
    ///
    /// Samples each matching row's current max admitted ordinal as its floor,
    /// then performs the inclusive `<=` cut under the caller's (live) lock. The
    /// returned changes carry the new per-row view generation and floor. This is
    /// the production branch; the live adapter that publishes the raw-less
    /// `CutBatch` is the `#[cfg(test)]` seam on `feed::LiveRefusals`.
    #[allow(dead_code)]
    pub(crate) fn cut(
        &mut self,
        surface: announcement::Surface,
        canonical: &crate::egress_hostname::CanonicalHostname,
    ) -> announcement::EventPayload {
        if self.snapshot.ended_ms.is_some() || self.capture.is_some() {
            // Cuts/ingest freeze at ended: a post-end cut is rejected as a no-op
            // with no epoch/view/floors move.
            return announcement::EventPayload::CutBatch {
                rev: self.revision(),
                epoch: self.epoch(),
                cut: announcement::CutId(self.epoch),
                changes: Vec::new(),
                notice: None,
            };
        }
        self.activate_projection();
        // Increment the session-wide cut/activation serial.
        self.epoch = self.epoch.saturating_add(1);
        let epoch = self.epoch();
        let rev = self.revision();
        // Sample per-row floors from matching admitted rows. A row has one
        // canonical domain, so the floor is the max ordinal of its `Name`-lane
        // attempts whose canonical matches the cut.
        let mut floors: std::collections::HashMap<announcement::RowId, announcement::Ordinal> =
            std::collections::HashMap::new();
        for (id, row) in self.attempts.rows.iter() {
            let mut matched: Option<announcement::Ordinal> = None;
            for record in &row.records {
                if let announcement::LaneKey::Name(canonical_of_row) = record.lane_key()
                    && &canonical_of_row == canonical
                {
                    matched = Some(matched.map_or(record.ordinal, |m| m.max(record.ordinal)));
                }
            }
            if let Some(floor) = matched {
                floors.insert(id.clone(), floor);
            }
        }
        let cut_id = announcement::CutId(self.epoch);
        let mut row_changes = Vec::new();
        if let Some(mut book) = self.history.take() {
            let changes = book.cut(surface, &floors);
            let now = std::time::Instant::now();
            let backstop = crate::notify::coalesce::CUT_BACKSTOP;
            for change in changes {
                let selected = book.selected_owed(surface, &change.id, now, backstop);
                let overflow = self
                    .attempts
                    .get(&change.id)
                    .is_some_and(|history| history.overflow);
                let presentation = if overflow {
                    announcement::RowPresentation::Incomplete {
                        id: change.id.clone(),
                        revision: rev,
                        reason: announcement::IncompleteReason::AttemptHistoryOverflow,
                    }
                } else if selected.is_empty() {
                    announcement::RowPresentation::Quiet {
                        id: change.id.clone(),
                        revision: rev,
                        reason: announcement::QuietReason::Cut,
                    }
                } else {
                    // Materialize the surviving owed attempts from the book
                    // (the same exact witness rule as affected derivation).
                    let history = self.attempts.get(&change.id);
                    let raw = self.raw_entry_by_id(&change.id).cloned();
                    let witness_ordinal = selected.last().map(|(o, _)| *o);
                    let witness = witness_ordinal.and_then(|o| {
                        history.and_then(|h| h.records.iter().find(|r| r.ordinal == o))
                    });
                    match (raw, witness) {
                        (Some(mut raw), Some(witness)) => {
                            let first = selected
                                .first()
                                .and_then(|(o, _)| {
                                    history.and_then(|h| h.records.iter().find(|r| r.ordinal == *o))
                                })
                                .unwrap_or(witness);
                            let mut lanes = announcement::LaneSet::default();
                            for (ordinal, lane) in &selected {
                                match lane {
                                    announcement::LaneKey::Name(_) => {
                                        lanes.name.union_interval(*ordinal, *ordinal)
                                    }
                                    announcement::LaneKey::Other => {
                                        lanes.other.union_interval(*ordinal, *ordinal)
                                    }
                                }
                            }
                            announcement::counters::AUTHORITY_DERIVATION.bump();
                            announcement::counters::PRESENTATION_ALLOCATIONS.bump();
                            let witness_allowance = witness.witness_allowance();
                            let raw_allowance = crate::allowances::grantable_destination(&raw).ok();
                            let actionable = match (&witness_allowance, &raw_allowance) {
                                (Some(w), Some(r)) if w == r => Some(w.clone()),
                                _ => None,
                            };
                            let authority = announcement::OfferAuthority {
                                witness: witness_allowance,
                                raw: raw_allowance,
                                actionable,
                            };
                            raw.count = selected.len() as u64;
                            raw.ignored = None;
                            raw.first_ms = first.at_ms;
                            raw.last_ms = witness.at_ms;
                            raw.layer = witness.layer.clone();
                            raw.last_site = witness.evidence.site.clone();
                            raw.last_ip = witness.evidence.ip;
                            raw.name = witness.evidence.name.clone();
                            raw.last_revision = witness.evidence.policy_revision;
                            announcement::RowPresentation::Presented(Box::new(
                                announcement::PresentedRow {
                                    row: raw,
                                    witness: witness.evidence.clone(),
                                    witness_ordinal: witness.ordinal,
                                    first_ordinal: first.ordinal,
                                    raw_ordinal: announcement::Ordinal(
                                        self.raw_entry_by_id(&change.id).map_or(0, |e| e.count),
                                    ),
                                    lanes,
                                    authority,
                                    complete: announcement::Completeness::Complete,
                                },
                            ))
                        }
                        _ => announcement::RowPresentation::Quiet {
                            id: change.id.clone(),
                            revision: rev,
                            reason: announcement::QuietReason::Cut,
                        },
                    }
                };
                let coverage = match &presentation {
                    announcement::RowPresentation::Presented(p) => p.lanes.clone(),
                    _ => announcement::LaneSet::default(),
                };
                let provenance = match &presentation {
                    announcement::RowPresentation::Presented(p) => (
                        Some(p.witness_ordinal),
                        announcement::Completeness::Complete,
                    ),
                    announcement::RowPresentation::Incomplete { reason, .. } => {
                        (None, announcement::Completeness::Incomplete(*reason))
                    }
                    _ => (Some(change.floor), announcement::Completeness::Complete),
                };
                let snapshot = &mut self.surfaces[surface.index()];
                let view_gen = if change.view_gen > snapshot.view_gen {
                    change.view_gen
                } else {
                    announcement::ViewGen(snapshot.view_gen.get().saturating_add(1))
                };
                snapshot.view_gen = view_gen;
                announcement::counters::PRESENTATION_ALLOCATIONS.bump();
                snapshot.rows.insert(
                    change.id.clone(),
                    announcement::PresentedEntry {
                        presentation: presentation.clone(),
                        view_gen,
                        cuts_epoch: epoch,
                        coverage: coverage.clone(),
                        provenance,
                    },
                );
                row_changes.push(announcement::RowChange {
                    surface,
                    id: change.id.clone(),
                    view_gen,
                    revision: rev,
                    epoch,
                    presentation,
                    coverage,
                    provenance,
                });
            }
            self.history = Some(book);
        }
        self.sync_incomplete_notice();
        announcement::EventPayload::CutBatch {
            rev,
            epoch,
            cut: cut_id,
            changes: row_changes,
            notice: None,
        }
    }

    /// Test-only access to the bounded attempt history.
    #[cfg(test)]
    pub(crate) fn attempts(&self) -> &announcement::AttemptHistoryStore {
        &self.attempts
    }

    /// Access to the gap observation serial.
    pub(crate) fn gap_seq(&self) -> u64 {
        self.gap_seq
    }

    /// Test-only access to the raw point-lookup index.
    #[cfg(test)]
    pub(crate) fn by_id_len(&self) -> usize {
        self.by_id.len()
    }

    /// One bounded page of this launch's adopted ignores (#904 PR 1).
    ///
    /// A read: the set was fixed before the first refusal and nothing here can
    /// change it. Copied under the caller's lock and encoded after it is released,
    /// so a page never holds the ingest lock across I/O.
    pub(crate) fn ignore_page(
        &self,
        after: Option<&crate::ignores::IgnoredName>,
    ) -> crate::ignores::IgnorePage {
        self.ignores.page(&self.snapshot.info.id, after)
    }

    /// One v5 page: tool sources plus active session marks.
    pub(crate) fn ignore_page_v5(
        &self,
        after: Option<&crate::ignores::IgnoredName>,
    ) -> crate::ignores::IgnorePage {
        self.session_ignores
            .page(&self.snapshot.info.id, &self.ignores, after)
    }

    pub(crate) fn declared_ignore(
        &self,
        name: &crate::ignores::IgnoredName,
    ) -> Option<crate::ignores::DeclaredIgnore> {
        self.ignores.get(name).cloned()
    }

    #[cfg(test)]
    pub(crate) fn session_ignores(&self) -> &crate::ignores::SessionIgnoreTable {
        &self.session_ignores
    }

    /// Server-authoritative row eligibility: accepts any retained Name-lane
    /// attempt (avoiding a plain-HTTP-only row), applies the overflow policy
    /// when the 65th attempt was dropped, and falls back to row facts only for a
    /// row with no retained attempt history.
    pub(crate) fn ignorable_name_for_row(
        &self,
        row_id: &str,
        requested: &crate::ignores::IgnoredName,
    ) -> Result<crate::ignores::IgnoredName, crate::ignores::CannotIgnore> {
        let Some(row) = self.raw_entry_by_id(row_id) else {
            return Err(crate::ignores::CannotIgnore::new(
                "no refusal row with that ID exists in this session",
            ));
        };
        if let Some(history) = self.attempts.get(&row_id.to_owned()) {
            let matches_attempt = history.records.iter().any(|record| {
                matches!(
                    record.lane_key(),
                    announcement::LaneKey::Name(canonical)
                        if canonical.as_str() == requested.as_str()
                )
            });
            if matches_attempt {
                return Ok(requested.clone());
            }
            if history.overflow {
                let destination_name = match &row.key.destination {
                    Destination::Host { name, .. } | Destination::DnsName { name } => {
                        Some(name.as_str())
                    }
                    Destination::Address { .. } => None,
                };
                if destination_name
                    .and_then(|name| crate::ignores::IgnoredName::parse(name).ok())
                    .is_some_and(|name| name.as_str() == requested.as_str())
                {
                    return Ok(requested.clone());
                }
            }
            return Err(crate::ignores::CannotIgnore::new(
                "this refusal has no eligible hostname attempt that a session ignore can cover",
            ));
        }
        match crate::allowances::grantable_destination(row) {
            Ok(crate::egress_policy::Allowance::Hostname(host)) => {
                let canonical = host.into_request_parts().0;
                if canonical.as_str() == requested.as_str() {
                    Ok(requested.clone())
                } else {
                    Err(crate::ignores::CannotIgnore::new(
                        "the refusal's destination does not match that hostname",
                    ))
                }
            }
            _ => Err(crate::ignores::CannotIgnore::new(
                "this refusal has no eligible hostname attempt that a session ignore can cover",
            )),
        }
    }

    /// Apply one session ignore mark under the caller's live lock. Returns the
    /// typed table result and, only for an actual `Applied`, the one raw-less
    /// `IgnoreBatch` event spanning every surface.
    pub(crate) fn apply_session_ignore(
        &mut self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
        row_id: Option<&str>,
    ) -> (
        crate::ignores::SessionIgnoreResult,
        Option<announcement::EventPayload>,
    ) {
        if let Some(declared) = self.ignores.get(name) {
            return (
                crate::ignores::SessionIgnoreResult::Declared {
                    destination: name.as_str().to_owned(),
                    tool: declared.tool.clone(),
                    source: declared.source.label(),
                },
                None,
            );
        }
        if let Some(project) = self.ignores.project_record(name) {
            return (
                crate::ignores::SessionIgnoreResult::Project {
                    destination: name.as_str().to_owned(),
                    record_id: project.record_id.as_str().to_owned(),
                },
                None,
            );
        }
        if let Some(row_id) = row_id
            && let Err(reason) = self.ignorable_name_for_row(row_id, name)
        {
            return (
                crate::ignores::SessionIgnoreResult::NotIgnorable {
                    destination: name.as_str().to_owned(),
                    reason: reason.reason().to_owned(),
                },
                None,
            );
        }
        let result = self.session_ignores.apply(name, record_id, &self.ignores);
        if !matches!(result, crate::ignores::SessionIgnoreResult::Applied { .. }) {
            return (result, None);
        }
        self.activate_projection();
        self.seed_retained_encoded_bytes();
        self.epoch = self.epoch.saturating_add(1);
        let epoch = self.epoch();
        let rev = self.revision();
        let mut floors: std::collections::HashMap<announcement::RowId, announcement::Ordinal> =
            std::collections::HashMap::new();
        for (id, row) in self.attempts.rows.iter() {
            let mut matched: Option<announcement::Ordinal> = None;
            for record in &row.records {
                if matches!(
                    record.lane_key(),
                    announcement::LaneKey::Name(canonical)
                        if canonical.as_str() == name.as_str()
                ) {
                    matched = Some(matched.map_or(record.ordinal, |m| m.max(record.ordinal)));
                }
            }
            if let Some(floor) = matched {
                floors.insert(id.clone(), floor);
            }
        }
        let mut changes_by_surface = Vec::new();
        if let Some(mut book) = self.history.take() {
            for surface in announcement::Surface::ALL {
                let changes = book.apply_ignore_floors(surface, &floors, name.canonical());
                for change in changes {
                    changes_by_surface.push((surface, change));
                }
            }
            self.history = Some(book);
        }
        let mut changes = Vec::new();
        for (surface, change) in changes_by_surface {
            if let Some(row_change) =
                self.materialize_active_surface_with_min(surface, &change.id, Some(change.view_gen))
            {
                changes.push(row_change);
            }
        }
        self.sync_incomplete_notice();
        let event = announcement::EventPayload::IgnoreBatch {
            rev,
            epoch,
            record_id: record_id.as_str().to_owned(),
            changes,
            notice: None,
        };
        (result, Some(event))
    }

    /// Remove one session ignore mark. Floors and excluded Book state stay
    /// permanent for this session; no event is published.
    pub(crate) fn remove_session_ignore(
        &mut self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
    ) -> crate::ignores::SessionUnignoreResult {
        self.session_ignores.remove(name, record_id, &self.ignores)
    }

    /// Fold one runtime record in: the update to publish, plus whether this
    /// attempt is *announced*, which is what the once-per-session hint needs.
    ///
    /// `None` when it changes nothing (a record from before this session
    /// started), so the caller neither notifies nor persists.
    pub(crate) fn ingest_attempt(
        &mut self,
        record: &NetworkLogRecord,
    ) -> Option<(Update, Ingested)> {
        self.pending_affected.clear();
        let at_ms = record.t.timestamp_millis();
        if at_ms < self.snapshot.info.started_ms {
            // The sandbox name carries the launcher PID, and a PID is reused. A
            // record older than this session belongs to the earlier launch that
            // owned the name; it is not this session's refusal.
            return None;
        }
        match &record.event {
            NetworkLogEvent::Refusal(refusal) => Some(self.ingest_refusal(refusal, at_ms)),
            NetworkLogEvent::Suppressed(suppressed) => {
                self.snapshot.suppressed =
                    self.snapshot.suppressed.saturating_add(suppressed.count);
                // A suppressed count names no destination and is not an
                // announcement: the runtime already decided not to write it.
                Some((self.bump(None), Ingested::Quiet))
            }
            // Required by `NetworkLogEvent`'s `#[non_exhaustive]`, and
            // unreachable for a record that decoded at all: an unknown `event`
            // tag fails the whole `NetworkLogRecord` decode before this point
            // (which [`super::feed::accept`] records as a gap). Nothing changes
            // here, not even the revision.
            _ => None,
        }
    }

    /// Take the affected row changes produced by the last ingest, for the
    /// matching `Update` event's `affected` list.
    pub(crate) fn take_pending_affected(&mut self) -> Vec<announcement::RowChange> {
        std::mem::take(&mut self.pending_affected)
    }

    /// [`Self::ingest_attempt`] without the announcement, for the tests that only
    /// ask whether anything moved.
    #[cfg(test)]
    pub(crate) fn ingest(&mut self, record: &NetworkLogRecord) -> Option<Update> {
        self.ingest_attempt(record).map(|(update, _)| update)
    }

    fn ingest_refusal(&mut self, refusal: &NetworkRefusal, at_ms: i64) -> (Update, Ingested) {
        let layer = wire(refusal.layer);
        let kind = classify(refusal.site, refusal.layer);
        // The three refusal facts are set on a `secret-violation` record only, and
        // they are stored for that kind alone: a forged record must not widen a
        // row of another kind with fields its kind has no meaning for.
        let (credential, last_location, last_reason) = match kind {
            Kind::CredentialRefusal => (
                refusal
                    .credential
                    .as_deref()
                    .filter(|name| !name.is_empty())
                    .map(secret_name),
                refusal.location.map(|location| clip(&wire(location))),
                refusal.reason.map(|reason| clip(&wire(reason))),
            ),
            _ => (None, None, None),
        };
        let key = EntryKey {
            kind,
            destination: destination(refusal),
            credential,
        };
        let name = refusal
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .map(|name| GuestName::new(name, wire(refusal.name_source)));
        let site = wire(refusal.site);
        let declared = !self.ignores.is_empty();
        let mutable = self.session_ignores.ever_entered();
        let path = if declared {
            AdmissionPath::Declared
        } else if mutable {
            AdmissionPath::Mutable
        } else {
            AdmissionPath::Fast
        };
        // Asked of this one record, never of the aggregate row: a row keeps its
        // first `name`, and an SNI attempt and an HTTP `Host` attempt can share one
        // `Host` row, so a row-level answer would mark attempts it never saw.
        let ignored_by = if declared {
            crate::ignores::ignored_by(&self.ignores, &key, &layer, &site, name.as_ref())
                .map(str::to_owned)
        } else {
            None
        };
        let session_ignored = if mutable {
            self.session_ignores
                .ignores_attempt(&key, &layer, &site, name.as_ref())
        } else {
            false
        };
        // The hint's exact target, taken from the record either way: a lost
        // attempt still happened, and 512 ignored rows must not swallow the first
        // announcement that is not ignored. Built from the closed facts only
        //; `row_id`/`row_ordinal` are filled at the commit sites and
        // left `None` for a lost attempt with no admitted row.
        let announced = ignored_by.is_none() && !session_ignored;
        let evidence = announcement::AttemptEvidence {
            name: name.clone(),
            site: site.clone(),
            ip: refusal.dst_ip,
            observed_ms: at_ms,
            policy_revision: refusal.revision,
        };
        let canonical = announcement::HintTarget::canonical_hostname(
            &key.destination,
            &layer,
            &site,
            name.as_ref(),
        );
        let destination_text = key.destination.hint_target();
        let ingested = |row_id: Option<String>,
                        row_ordinal: Option<announcement::Ordinal>,
                        covered: announcement::Ordinal|
         -> Ingested {
            if !announced {
                Ingested::Quiet
            } else {
                let source = if row_id.is_some() {
                    announcement::HintSource::Admitted
                } else {
                    announcement::HintSource::Lost
                };
                Ingested::Announced(announcement::HintAttempt {
                    target: announcement::HintTarget {
                        row_id,
                        row_ordinal,
                        destination_text: destination_text.clone(),
                        canonical: canonical.clone(),
                        evidence: Some(evidence.clone()),
                        eligibility: true,
                        source,
                    },
                    covered_through: covered,
                })
            }
        };

        if let Some(position) = self.index.get(&key).copied() {
            // The candidate is built whole and the guard runs before anything is
            // committed, so a refused update leaves the row exactly as a reader
            // already sees it.
            let old = &self.snapshot.entries[position];
            let old_encoded_len = match path {
                AdmissionPath::Mutable => Some(guarded_encoded_len(old)),
                AdmissionPath::Declared | AdmissionPath::Fast => None,
            };
            let mut candidate = old.clone();
            candidate.count = candidate.count.saturating_add(1);
            candidate.last_ms = at_ms;
            candidate.last_ip = refusal.dst_ip;
            candidate.last_site = site;
            candidate.layer = layer;
            candidate.last_revision = refusal.revision;
            // Only a record that stated a field overwrites it: evidence a later
            // record stayed silent about is still what the runtime last said.
            if last_location.is_some() {
                candidate.last_location = last_location;
            }
            if last_reason.is_some() {
                candidate.last_reason = last_reason;
            }
            // A non-matching attempt leaves the mark alone, so a mixed row's mark
            // counts exactly the ignored attempts and `count - ignored.count`
            // counts exactly the announced ones.
            if let Some(tool) = ignored_by.as_deref() {
                candidate.ignored = Some(match candidate.ignored.take() {
                    Some(mut mark) => {
                        mark.count = mark.count.saturating_add(1);
                        mark
                    }
                    None => crate::ignores::Ignored::first(tool),
                });
            }
            let refused = match path {
                AdmissionPath::Fast => false,
                AdmissionPath::Declared => declared_over_bound(&candidate),
                AdmissionPath::Mutable => {
                    let marked = self.session_ignore_marked(
                        session_ignored,
                        canonical.as_ref(),
                        Some(candidate.id.as_str()),
                    );
                    let candidate_len = guarded_encoded_len(&candidate);
                    self.mutable_admission_over_bound(old_encoded_len, candidate_len, marked)
                }
            };
            if refused {
                self.snapshot.lost = self.snapshot.lost.saturating_add(1);
                return (
                    self.bump(None),
                    ingested(None, None, announcement::Ordinal(0)),
                );
            }
            self.snapshot.entries[position] = candidate.clone();
            self.append_attempt_history(
                &key,
                &candidate,
                name.as_ref(),
                refusal,
                at_ms,
                ignored_by.is_some() || session_ignored,
            );
            let candidate_id = candidate.id.clone();
            let candidate_count = candidate.count;
            // The revision is bumped before the presentation is materialized so
            // the sparse overlay / RowChange carry the same post-bump revision as
            // the raw update (T11 exact per-revision presentation).
            let update = self.bump(Some(candidate));
            self.refresh_fixed_after_admission(&candidate_id);
            return (
                update,
                ingested(
                    Some(candidate_id),
                    Some(announcement::Ordinal(candidate_count)),
                    announcement::Ordinal(candidate_count),
                ),
            );
        }
        // A new row has two bounds, and the capacity one is decided **first, before
        // any ID is drawn**: on a full table every new key is refused the same way
        // whatever its size, so hashing the key and scanning for an unused ID would
        // be work with no outcome — and a launch that declared no ignores did none
        // on this path before #895. Both refusals count one `lost` and both leave
        // the announcement to the attempt, so no reader can tell the order.
        if self.snapshot.entries.len() >= MAX_ENTRIES_PER_SESSION {
            self.snapshot.lost = self.snapshot.lost.saturating_add(1);
            return (
                self.bump(None),
                ingested(None, None, announcement::Ordinal(0)),
            );
        }
        // Probe the guarded size with an 8-hex placeholder ID (every assigned ID
        // has exactly this byte length) before drawing an ID: a rejected key
        // allocates no ID, history or ordinal.
        let mut entry = RefusalEntry {
            id: "00000000".to_owned(),
            key: key.clone(),
            layer,
            last_site: site,
            last_ip: refusal.dst_ip,
            name,
            last_location,
            last_reason,
            last_revision: refusal.revision,
            count: 1,
            ignored: ignored_by.as_deref().map(crate::ignores::Ignored::first),
            first_ms: at_ms,
            last_ms: at_ms,
        };
        let refused = match path {
            AdmissionPath::Fast => false,
            AdmissionPath::Declared => declared_over_bound(&entry),
            AdmissionPath::Mutable => {
                let marked = self.session_ignore_marked(session_ignored, canonical.as_ref(), None);
                let candidate_len = guarded_encoded_len(&entry);
                self.mutable_admission_over_bound(None, candidate_len, marked)
            }
        };
        if refused {
            // A forged full name can make one row cost more than the reply it must
            // fit in. Count what was not kept, rather than evicting a row a reader
            // is already looking at.
            self.snapshot.lost = self.snapshot.lost.saturating_add(1);
            return (
                self.bump(None),
                ingested(None, None, announcement::Ordinal(0)),
            );
        }
        entry.id = self.assign_id(&key);
        let position = self.snapshot.entries.len();
        self.index.insert(key.clone(), position);
        self.by_id.insert(entry.id.clone(), position);
        announcement::counters::BY_ID_WRITES.bump();
        self.snapshot.entries.push(entry.clone());
        self.append_attempt_history(
            &key,
            &entry,
            entry.name.as_ref(),
            refusal,
            at_ms,
            ignored_by.is_some() || session_ignored,
        );
        let entry_id = entry.id.clone();
        let entry_count = entry.count;
        let update = self.bump(Some(entry));
        self.refresh_fixed_after_admission(&entry_id);
        (
            update,
            ingested(
                Some(entry_id),
                Some(announcement::Ordinal(entry_count)),
                announcement::Ordinal(entry_count),
            ),
        )
    }

    /// Append one admitted attempt's row-local record, only for tenant network
    /// denials whose key destination is `Host` or `DnsName`. Called only
    /// **after** the raw row is committed; rejected keys and guard failures
    /// allocate nothing and advance no ordinal.
    fn append_attempt_history(
        &mut self,
        key: &EntryKey,
        entry: &RefusalEntry,
        name: Option<&GuestName>,
        refusal: &NetworkRefusal,
        at_ms: i64,
        ignored: bool,
    ) {
        if key.kind != Kind::NetworkDenial {
            return;
        }
        let (destination_kind, protocol, port) = match &key.destination {
            Destination::Host { protocol, port, .. } => (
                announcement::AttemptDestinationKind::Host,
                protocol.clone(),
                *port,
            ),
            Destination::DnsName { .. } => (
                announcement::AttemptDestinationKind::DnsName,
                String::new(),
                None,
            ),
            _ => return,
        };
        let record = announcement::AttemptRecord {
            ordinal: announcement::Ordinal(entry.count),
            at_ms,
            layer: entry.layer.clone(),
            site: entry.last_site.clone(),
            destination_kind,
            protocol,
            port,
            evidence: announcement::AttemptEvidence {
                name: name.cloned(),
                site: entry.last_site.clone(),
                ip: refusal.dst_ip,
                observed_ms: at_ms,
                policy_revision: refusal.revision,
            },
            ignored,
        };
        // The Book obligation states are bounded by the 64 retained attempts;
        // an overflowed row never grows past the retained prefix.
        let book_record = (self.history.is_some()
            && record.ordinal.get() as usize <= announcement::MAX_RETAINED_ATTEMPTS_PER_ROW)
            .then(|| record.clone());
        self.attempts.append(&entry.id, record);
        if let Some(record) = book_record {
            for surface in announcement::Surface::ALL {
                if let Some(book) = self.history.as_mut() {
                    book.on_attempt(surface, &entry.id, &record);
                }
            }
        }
    }

    fn session_ignore_marked(
        &self,
        session_ignored: bool,
        canonical: Option<&crate::egress_hostname::CanonicalHostname>,
        row_id: Option<&str>,
    ) -> bool {
        announcement::counters::ADMISSION_MUTABLE_PROBES.bump();
        session_ignored
            || canonical
                .and_then(|canonical| crate::ignores::IgnoredName::parse(canonical.as_str()).ok())
                .is_some_and(|name| self.session_ignores.has_entry_for(&name))
            || row_id.is_some_and(|id| self.row_has_ignore_floor(id))
    }

    /// Path-3 aggregate budget accounting: seed once from every retained row,
    /// check marked proposals against the per-entry bound, and account updates
    /// as `retained - encoded(old) + encoded(candidate)` with saturating math.
    fn mutable_admission_over_bound(
        &mut self,
        old_len: Option<Result<u64, ()>>,
        candidate_len: Result<u64, ()>,
        marked: bool,
    ) -> bool {
        self.seed_retained_encoded_bytes();
        let Ok(candidate_len) = candidate_len else {
            return true;
        };
        let old_len = match old_len {
            Some(Ok(len)) => Some(len),
            Some(Err(())) => return true,
            None => None,
        };
        if marked && candidate_len > MAX_ENCODED_ENTRY_BYTES as u64 {
            return true;
        }
        let retained = self.retained_encoded_bytes.unwrap_or(0);
        let proposed = match old_len {
            Some(old_len) => retained
                .saturating_sub(old_len)
                .saturating_add(candidate_len),
            None => retained.saturating_add(candidate_len),
        };
        if proposed > MAX_RETAINED_ENTRY_BYTES as u64 {
            return true;
        }
        self.retained_encoded_bytes = Some(proposed);
        false
    }

    fn seed_retained_encoded_bytes(&mut self) {
        if self.retained_encoded_bytes.is_some() {
            return;
        }
        let mut total = 0u64;
        for entry in &self.snapshot.entries {
            match serde_json::to_vec(entry) {
                Ok(encoded) => total = total.saturating_add(encoded.len() as u64),
                Err(_) => {
                    // An unencodable retained row leaves the budget exhausted so
                    // only shrinking updates can pass; the row stays readable.
                    total = MAX_RETAINED_ENTRY_BYTES as u64;
                    break;
                }
            }
        }
        self.retained_encoded_bytes = Some(total);
    }

    fn row_has_ignore_floor(&self, id: &str) -> bool {
        self.history.as_ref().is_some_and(|book| {
            announcement::Surface::ALL
                .iter()
                .any(|surface| book.has_ignore_floor(*surface, &id.to_owned()))
        })
    }

    /// The smallest `u8` that gives an ID this session has not used.
    ///
    /// Collisions are a property of the *session*, not of the hash: 8 hex is 32
    /// bits, and a session is bounded at [`MAX_ENTRIES_PER_SESSION`], so the
    /// birthday probability is small but not zero. Bumping `n` is deterministic,
    /// which is what makes an ID stable across a restart from the log.
    fn assign_id(&self, key: &EntryKey) -> String {
        #[cfg(test)]
        self.id_assignments.set(self.id_assignments.get() + 1);
        let mut n: u8 = 0;
        loop {
            let id = refusal_id(self.snapshot.info.id.as_str(), key, n);
            if !self.snapshot.ids().any(|used| used == id) {
                return id;
            }
            n = n.saturating_add(1);
        }
    }

    /// Record a gap in the runtime's log. The number of records missed is not
    /// recoverable, so the flag is all the feed can honestly say.
    ///
    /// `gap_seq` is incremented on **every** observation even when the flag is
    /// already set (#915): only the first gap produces the legacy
    /// `Some(bump(None))` update and ring item.
    pub(crate) fn mark_gap(&mut self) -> Option<Update> {
        self.gap_seq = self.gap_seq.saturating_add(1);
        if self.snapshot.gap {
            return None;
        }
        self.snapshot.gap = true;
        Some(self.bump(None))
    }

    /// Record that the follower read the runtime's log at `now_ms`.
    ///
    /// Not a revision bump: a heartbeat is not a change to the list, and making
    /// it one would wake every subscriber every poll.
    pub(crate) fn beat(&mut self, now_ms: i64) {
        self.snapshot.heartbeat_ms = Some(now_ms);
    }

    /// Mark the session ended. Bumps the revision, because a subscriber's
    /// session label changes from `running` to `ended`.
    pub(crate) fn ended(&mut self, now_ms: i64) -> Update {
        self.snapshot.ended_ms.get_or_insert(now_ms);
        self.bump(None)
    }

    fn bump(&mut self, entry: Option<RefusalEntry>) -> Update {
        self.snapshot.rev = self.snapshot.rev.saturating_add(1);
        Update {
            rev: self.snapshot.rev,
            entry: entry.map(Box::new),
            suppressed: self.snapshot.suppressed,
            lost: self.snapshot.lost,
            gap: self.snapshot.gap,
        }
    }
}

/// `hex(sha256("agent-vm/refusal-id/v1" ‖ sid ‖ key ‖ n))[..8]`.
fn refusal_id(sid: &str, key: &EntryKey, n: u8) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ID_DOMAIN.as_bytes());
    hasher.update(b"\n");
    hasher.update(sid.as_bytes());
    hasher.update(b"\n");
    hasher.update(key_bytes(key));
    hasher.update(b"\n");
    hasher.update(n.to_string().as_bytes());
    let digest = hasher.finalize();
    digest[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// One SDK enum's wire value, as the record carried it.
fn wire<T: Serialize>(value: T) -> String {
    match serde_json::to_value(&value) {
        Ok(serde_json::Value::String(text)) => text,
        // An enum whose serialization is not a string is not a wire value this
        // module can name; a stable placeholder beats a panic in a follower.
        _ => "unknown".to_owned(),
    }
}

fn clip(text: &str) -> String {
    text.chars().take(MAX_FIELD_BYTES).collect()
}

/// The refused secret's name, bounded and cut on a character boundary.
///
/// It is a [`String`] field of an entry in a log that is bounded in bytes, so it
/// needs a bound; [`MAX_NAME_BYTES`] is the one this module already uses for a
/// name. A longer value is not an environment-variable name, and the reader still
/// needs no more of it than that to identify the credential. Unlike [`GuestName`]
/// a cut here is not marked: a built-in name is short, so only a forged log
/// reaches the cut.
fn secret_name(name: &str) -> String {
    name[..floor_char_boundary(name, MAX_NAME_BYTES)].to_owned()
}

/// The destination an allowance would have to name.
fn destination(refusal: &NetworkRefusal) -> Destination {
    let protocol = clip(&wire(refusal.protocol));
    let name = refusal.name.as_deref().filter(|name| !name.is_empty());
    match (refusal.name_source, name) {
        (NameSource::DnsQuery, Some(name)) => Destination::DnsName {
            name: name.to_ascii_lowercase(),
        },
        (NameSource::Sni | NameSource::HttpHost, Some(name)) => Destination::Host {
            protocol,
            name: name.to_ascii_lowercase(),
            port: refusal.dst_port,
        },
        // `dns-cache`, `none`, and a newer source this build cannot name: the
        // address the guest actually used is the destination, and the name
        // stays evidence.
        _ => Destination::Address {
            protocol,
            ip: refusal.dst_ip,
            port: refusal.dst_port,
        },
    }
}

/// Which of the three kinds a `(site, layer)` pair is.
///
/// Total with a wildcard arm, and the wildcard is the *common* path, not a
/// forward-compatibility formality: 15 of the runtime's 24 sites are not egress
/// decisions an allowance reaches, so they land there. Both enums are
/// `#[non_exhaustive]`, so the arm also gives a site or layer a later runtime
/// adds an answer instead of failing to compile. The fail-safe answer is
/// [`Kind::PolicyLock`], which offers no action — the wrong choice for a network
/// denial is an action that would not work, and the wrong choice for a policy
/// lock would be a promise this slice cannot keep.
pub(crate) fn classify(site: RefusalSite, layer: RefusalLayer) -> Kind {
    if matches!(layer, RefusalLayer::Platform) {
        return Kind::PolicyLock;
    }
    match site {
        RefusalSite::TcpSyn
        | RefusalSite::TcpHostname
        | RefusalSite::TlsSni
        | RefusalSite::Udp
        | RefusalSite::Icmp
        | RefusalSite::DnsQuery
        | RefusalSite::DnsResolver
        | RefusalSite::HttpAuthority => Kind::NetworkDenial,
        RefusalSite::SecretViolation => Kind::CredentialRefusal,
        _ => Kind::PolicyLock,
    }
}

pub(crate) mod announcement;
pub(crate) mod feed;
pub(crate) mod log;

// `session_control::tests` and `refusal::log::tests` measure their two encoders
// against the same snapshots (ADR-0088 B4), so the fixtures are shared.
#[cfg(test)]
pub(crate) mod tests;
