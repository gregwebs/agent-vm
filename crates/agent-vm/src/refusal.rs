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

use std::collections::{BTreeMap, HashMap};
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

/// The shared upper bound on one control-socket reply or snapshot envelope.
pub(crate) const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// Reserve for the session's cutoff map: at most 64 canonical names (253 bytes
/// each plus JSON punctuation and digits) fit in this many encoded bytes.
pub(crate) const MAX_ENCODED_CUTOFFS_BYTES: usize = 20_480;

/// Reserve for the snapshot envelope and framing around the entry list.
pub(crate) const MAX_SNAPSHOT_FRAMING_BYTES: usize = 4_096;

/// The largest encoded entry this build keeps, budgeted from the whole envelope.
pub(crate) const MAX_ENCODED_ENTRY_BYTES: usize =
    (MAX_REPLY_BYTES - MAX_SNAPSHOT_FRAMING_BYTES - MAX_ENCODED_CUTOFFS_BYTES)
        / MAX_ENTRIES_PER_SESSION;

const _: () = assert!(
    MAX_ENTRIES_PER_SESSION * MAX_ENCODED_ENTRY_BYTES
        + MAX_ENCODED_CUTOFFS_BYTES
        + MAX_SNAPSHOT_FRAMING_BYTES
        <= MAX_REPLY_BYTES
);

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

#[cfg(test)]
impl Default for Destination {
    fn default() -> Self {
        Self::Address {
            protocol: String::new(),
            ip: None,
            port: None,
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

#[cfg(test)]
impl Default for EntryKey {
    fn default() -> Self {
        Self {
            kind: Kind::NetworkDenial,
            destination: Destination::default(),
            credential: None,
        }
    }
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

/// The site facts of one attempt lane on a row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AttemptFacts {
    pub(crate) seq: u64,
    pub(crate) layer: String,
    pub(crate) site: String,
    pub(crate) ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<GuestName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    pub(crate) revision: u64,
}

/// The surviving announced attempt of one row under the session's cutoffs.
pub(crate) struct AnnouncedView<'a> {
    pub(crate) row: &'a RefusalEntry,
    pub(crate) facts: &'a AttemptFacts,
    /// Surviving announced count (never counts ignored or cut attempts).
    pub(crate) announced_count: u64,
    /// Canonical ignorable name only when `facts` is the surviving ignorable lane.
    pub(crate) ignorable_name: Option<crate::ignores::IgnoredName>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_ignorable: Option<AttemptFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_unignorable: Option<AttemptFacts>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) has_ignorable_attempt: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) ignorable_announced_count: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) unignorable_count: u64,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn derived_ignorable_name(
    key: &EntryKey,
    has_ignorable_attempt: bool,
) -> Option<crate::ignores::IgnoredName> {
    if !has_ignorable_attempt {
        return None;
    }
    match &key.destination {
        Destination::Host { name, .. } | Destination::DnsName { name } => {
            crate::ignores::IgnoredName::parse(name).ok()
        }
        Destination::Address { .. } => None,
    }
}

#[cfg(test)]
#[allow(clippy::derivable_impls)]
impl Default for RefusalEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            key: EntryKey::default(),
            layer: String::new(),
            last_site: String::new(),
            last_ip: None,
            name: None,
            last_location: None,
            last_reason: None,
            last_revision: 0,
            count: 0,
            ignored: None,
            first_ms: 0,
            last_ms: 0,
            last_ignorable: None,
            last_unignorable: None,
            has_ignorable_attempt: false,
            ignorable_announced_count: 0,
            unignorable_count: 0,
        }
    }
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
    #[serde(default)]
    last_ignorable: Option<AttemptFacts>,
    #[serde(default)]
    last_unignorable: Option<AttemptFacts>,
    #[serde(default)]
    has_ignorable_attempt: bool,
    #[serde(default)]
    ignorable_announced_count: u64,
    #[serde(default)]
    unignorable_count: u64,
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
            last_ignorable: fields.last_ignorable,
            last_unignorable: fields.last_unignorable,
            has_ignorable_attempt: fields.has_ignorable_attempt,
            ignorable_announced_count: fields.ignorable_announced_count,
            unignorable_count: fields.unignorable_count,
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
    #[serde(default, deserialize_with = "deserialize_cutoffs")]
    ignore_cutoffs: BTreeMap<crate::ignores::IgnoredName, u64>,
}

fn deserialize_cutoffs<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<crate::ignores::IgnoredName, u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeMap::<String, u64>::deserialize(deserializer)?;
    if raw.len() > crate::ignores::MAX_SESSION_IGNORES {
        return Err(serde::de::Error::custom(
            "a session carries more ignore cutoffs than this build reads",
        ));
    }
    let mut cutoffs = BTreeMap::new();
    for (text, cutoff) in raw {
        let name = crate::ignores::IgnoredName::parse(&text)
            .map_err(|error| serde::de::Error::custom(error.to_string()))?;
        if name.as_str() != text {
            return Err(serde::de::Error::custom(
                "an ignore cutoff named a non-canonical destination",
            ));
        }
        cutoffs.insert(name, cutoff);
    }
    Ok(cutoffs)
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
            ignore_cutoffs: fields.ignore_cutoffs,
        }
    }
}

impl<'de> Deserialize<'de> for SessionSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        SnapshotFields::<crate::ignores::LenientMark>::deserialize(deserializer).map(Into::into)
    }
}

impl RefusalEntry {
    /// The surviving announced attempt under `cutoffs`, if any.
    pub(crate) fn announced_view(
        &self,
        cutoffs: &BTreeMap<crate::ignores::IgnoredName, u64>,
    ) -> Option<AnnouncedView<'_>> {
        let ignorable_name = derived_ignorable_name(&self.key, self.has_ignorable_attempt);
        let surviving_ignorable = self.last_ignorable.as_ref().filter(|facts| {
            ignorable_name
                .as_ref()
                .is_some_and(|name| facts.seq > cutoffs.get(name).copied().unwrap_or(0))
        });
        let surviving_unignorable = self.last_unignorable.as_ref();
        let (facts, selected_name) = match (surviving_ignorable, surviving_unignorable) {
            (Some(ignorable), Some(unignorable)) => {
                if ignorable.seq > unignorable.seq {
                    (ignorable, ignorable_name)
                } else {
                    (unignorable, None)
                }
            }
            (Some(ignorable), None) => (ignorable, ignorable_name),
            (None, Some(unignorable)) => (unignorable, None),
            (None, None) => return None,
        };
        let announced_count = (if surviving_ignorable.is_some() {
            self.ignorable_announced_count
        } else {
            0
        }) + self.unignorable_count;
        Some(AnnouncedView {
            row: self,
            facts,
            announced_count,
            ignorable_name: selected_name,
        })
    }

    /// Projected row for existing grantability/render/offer helpers: surviving
    /// facts and announced count overwrite row fields; ignored history stays.
    pub(crate) fn projected(&self, view: &AnnouncedView<'_>) -> RefusalEntry {
        let facts = view.facts;
        let mut projected = self.clone();
        projected.layer = facts.layer.clone();
        projected.last_site = facts.site.clone();
        projected.last_ip = facts.ip;
        projected.name = facts.name.clone().or_else(|| self.name.clone());
        projected.last_location = facts.location.clone();
        projected.last_reason = facts.reason.clone();
        projected.last_revision = facts.revision;
        projected.count = view.announced_count;
        projected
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) ignore_cutoffs: BTreeMap<crate::ignores::IgnoredName, u64>,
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
            ignore_cutoffs: BTreeMap::new(),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ignore_cutoff: Option<(crate::ignores::IgnoredName, u64)>,
}

/// Whether one ingest may be announced, and what the once-per-session hint would
/// name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ingested {
    /// Not ignored: the hint may fire, naming this destination.
    Announced {
        seq: u64,
        destination: Option<String>,
        canonical: Option<crate::ignores::IgnoredName>,
    },
    /// Recorded but not announced — an ignored attempt, or a suppressed count.
    Quiet,
}

/// One prompt takeover's first-write ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PromptTicket {
    pub(crate) entry_id: String,
    pub(crate) seq: u64,
    pub(crate) ignorable_name: Option<crate::ignores::IgnoredName>,
    pub(crate) generation: u64,
}

/// One desktop helper handoff's first-write ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DesktopTicket {
    pub(crate) revision: u64,
    pub(crate) included: Vec<(String, u64, Option<crate::ignores::IgnoredName>)>,
}

/// The visibility commit ticket shared by Hint, Prompt and Desktop.
#[derive(Clone, Debug)]
pub(crate) enum FirstWriteTicket {
    Hint {
        generation: u64,
        seq: u64,
        name: Option<crate::ignores::IgnoredName>,
    },
    Prompt(PromptTicket),
    Desktop {
        revision: u64,
        included: Vec<(String, u64, Option<crate::ignores::IgnoredName>)>,
    },
}

/// The outcome of one first-write attempt under the live lock.
pub(crate) enum FirstWriteOutcome {
    Committed { written: usize },
    Cancelled,
    Stale,
    Retry,
    Failed(std::io::Error),
}

/// One announced attempt kept for authoritative hint recovery even when its row
/// could not be retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HintAttempt {
    pub(crate) seq: u64,
    pub(crate) target: Option<String>,
    pub(crate) ignorable: Option<crate::ignores::IgnoredName>,
}

/// One live session's entries, counters and revision.
#[derive(Debug)]
pub(crate) struct SessionRefusals {
    snapshot: SessionSnapshot,
    index: HashMap<EntryKey, usize>,
    /// This launch's declared and project ignores, fixed before the first record.
    ignores: crate::ignores::DeclaredIgnores,
    ingest_seq: u64,
    ignore_cutoffs: BTreeMap<crate::ignores::IgnoredName, u64>,
    session_ignores: crate::ignores::SessionIgnores,
    unignorable_hint: Option<HintAttempt>,
    unretained_hints: BTreeMap<crate::ignores::IgnoredName, HintAttempt>,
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
            ingest_seq: 0,
            ignore_cutoffs: BTreeMap::new(),
            session_ignores: crate::ignores::SessionIgnores::new(),
            unignorable_hint: None,
            unretained_hints: BTreeMap::new(),
            #[cfg(test)]
            id_assignments: std::cell::Cell::new(0),
        }
    }

    /// Resume from a snapshot read back from the log, rebuilding the index.
    pub(crate) fn resume(snapshot: SessionSnapshot) -> Self {
        let index = snapshot
            .entries
            .iter()
            .enumerate()
            .map(|(position, entry)| (entry.key.clone(), position))
            .collect();
        let ignore_cutoffs = snapshot.ignore_cutoffs.clone();
        let slot_seq = snapshot
            .entries
            .iter()
            .flat_map(|entry| {
                [
                    entry.last_ignorable.as_ref().map(|facts| facts.seq),
                    entry.last_unignorable.as_ref().map(|facts| facts.seq),
                ]
                .into_iter()
                .flatten()
            })
            .max()
            .unwrap_or(0);
        let ingest_seq = ignore_cutoffs
            .values()
            .copied()
            .max()
            .unwrap_or(0)
            .max(slot_seq);
        Self {
            snapshot,
            index,
            ignores: crate::ignores::DeclaredIgnores::default(),
            ingest_seq,
            ignore_cutoffs,
            session_ignores: crate::ignores::SessionIgnores::new(),
            unignorable_hint: None,
            unretained_hints: BTreeMap::new(),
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

    /// One bounded page of this launch's adopted ignores (#904 PR 1).
    ///
    /// A read: the set was fixed before the first refusal and nothing here can
    /// change it. Copied under the caller's lock and encoded after it is released,
    /// so a page never holds the ingest lock across I/O.
    pub(crate) fn ignore_page(
        &self,
        after: Option<&crate::ignores::IgnoredName>,
    ) -> crate::ignores::IgnorePage {
        self.session_ignores
            .page(&self.snapshot.info.id, &self.ignores, after)
    }

    pub(crate) fn cutoff_for(&self, name: &crate::ignores::IgnoredName) -> u64 {
        self.ignore_cutoffs.get(name).copied().unwrap_or(0)
    }

    pub(crate) fn declared_ignore(
        &self,
        name: &crate::ignores::IgnoredName,
    ) -> Option<crate::ignores::DeclaredIgnore> {
        self.ignores.get(name).cloned()
    }

    pub(crate) fn project_ignore(
        &self,
        name: &crate::ignores::IgnoredName,
    ) -> Option<crate::ignores::ProjectIgnore> {
        self.ignores.project_record(name).cloned()
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.snapshot.ended_ms.is_some()
    }

    /// Whether an announcement ticket for one attempt still names a surviving
    /// lane on the row: the ignorable lane must not be cut at/after `seq`, and
    /// the lane's latest attempt seq must be at least `seq`.
    pub(crate) fn ticket_row_valid(
        &self,
        entry_id: &str,
        seq: u64,
        ignorable_name: Option<&crate::ignores::IgnoredName>,
    ) -> bool {
        let Some(entry) = self
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.id == entry_id)
        else {
            return false;
        };
        match ignorable_name {
            Some(name) => {
                if seq <= self.cutoff_for(name) {
                    return false;
                }
                let derived = derived_ignorable_name(&entry.key, entry.has_ignorable_attempt);
                derived.as_ref() == Some(name)
                    && entry
                        .last_ignorable
                        .as_ref()
                        .is_some_and(|facts| facts.seq >= seq)
            }
            None => entry
                .last_unignorable
                .as_ref()
                .is_some_and(|facts| facts.seq >= seq),
        }
    }

    fn record_hint_obligation(
        &mut self,
        seq: u64,
        target: Option<String>,
        ignorable: Option<crate::ignores::IgnoredName>,
    ) {
        match ignorable {
            None => {
                if self.unignorable_hint.is_none() {
                    self.unignorable_hint = Some(HintAttempt {
                        seq,
                        target,
                        ignorable: None,
                    });
                }
            }
            Some(name) => {
                let cutoff = self.cutoff_for(&name);
                let replace = match self.unretained_hints.get(&name) {
                    Some(existing) => existing.seq <= cutoff || seq < existing.seq,
                    None => self.unretained_hints.len() < crate::ignores::MAX_SESSION_IGNORES + 1,
                };
                if replace {
                    self.unretained_hints.insert(
                        name.clone(),
                        HintAttempt {
                            seq,
                            target,
                            ignorable: Some(name),
                        },
                    );
                }
            }
        }
    }

    /// The earliest announced attempt still surviving every cutoff, combining
    /// retained rows, compact obligations for unretained attempts and the
    /// unignorable lane.
    pub(crate) fn first_surviving_hint(&self) -> Option<HintAttempt> {
        let mut best: Option<HintAttempt> = None;
        let mut consider = |candidate: HintAttempt| {
            if best
                .as_ref()
                .is_none_or(|current| candidate.seq < current.seq)
            {
                best = Some(candidate);
            }
        };
        for entry in &self.snapshot.entries {
            if let Some(view) = entry.announced_view(&self.ignore_cutoffs) {
                consider(HintAttempt {
                    seq: view.facts.seq,
                    target: entry.key.destination.hint_target(),
                    ignorable: view.ignorable_name.clone(),
                });
            }
        }
        for (name, attempt) in &self.unretained_hints {
            if attempt.seq > self.cutoff_for(name) {
                consider(attempt.clone());
            }
        }
        if let Some(attempt) = &self.unignorable_hint {
            consider(attempt.clone());
        }
        best
    }

    pub(crate) fn apply_session_ignore(
        &mut self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
        row_id: Option<&str>,
    ) -> (crate::ignores::SessionIgnoreResult, Option<Update>) {
        use crate::ignores::SessionIgnoreResult;
        if self.ignores.get(name).is_some() || self.ignores.project_record(name).is_some() {
            let result = self.session_ignores.apply(name, record_id, &self.ignores);
            return (result, None);
        }
        if let Some(row_id) = row_id {
            let not_ignorable = |reason: &str| {
                (
                    SessionIgnoreResult::NotIgnorable {
                        destination: name.as_str().to_owned(),
                        reason: reason.to_owned(),
                    },
                    None,
                )
            };
            let Some(row) = self
                .snapshot
                .entries
                .iter()
                .find(|entry| entry.id == row_id)
            else {
                return not_ignorable("no refusal row with that ID exists in this session");
            };
            if !row.has_ignorable_attempt {
                return not_ignorable(
                    "this refusal has no eligible hostname attempt that a session ignore can cover",
                );
            }
            let canonical = derived_ignorable_name(&row.key, row.has_ignorable_attempt);
            if canonical.as_ref() != Some(name) {
                return not_ignorable("the refusal's destination does not match that hostname");
            }
        }
        let result = self.session_ignores.apply(name, record_id, &self.ignores);
        if !matches!(result, SessionIgnoreResult::Applied { .. }) {
            return (result, None);
        }
        let cutoff = self.cutoff_for(name).max(self.ingest_seq);
        self.ignore_cutoffs.insert(name.clone(), cutoff);
        self.snapshot.ignore_cutoffs.insert(name.clone(), cutoff);
        if self
            .unretained_hints
            .get(name)
            .is_some_and(|attempt| attempt.seq <= cutoff)
        {
            self.unretained_hints.remove(name);
        }
        let mut update = self.bump(None);
        update.ignore_cutoff = Some((name.clone(), cutoff));
        (result, Some(update))
    }

    pub(crate) fn apply_session_unignore(
        &mut self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
    ) -> (crate::ignores::SessionUnignoreResult, Option<Update>) {
        let result = self.session_ignores.remove(name, record_id, &self.ignores);
        let removed = matches!(
            result,
            crate::ignores::SessionUnignoreResult::Removed { .. }
        );
        if !removed {
            return (result, None);
        }
        (result, Some(self.bump(None)))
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

    /// [`Self::ingest_attempt`] without the announcement, for the tests that only
    /// ask whether anything moved.
    #[cfg(test)]
    pub(crate) fn ingest(&mut self, record: &NetworkLogRecord) -> Option<Update> {
        self.ingest_attempt(record).map(|(update, _)| update)
    }

    fn ingest_refusal(&mut self, refusal: &NetworkRefusal, at_ms: i64) -> (Update, Ingested) {
        self.ingest_seq = self.ingest_seq.saturating_add(1);
        let seq = self.ingest_seq;
        let layer = wire(refusal.layer);
        let kind = classify(refusal.site, refusal.layer);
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
        let ignorable_name = crate::ignores::ignorable_hostname(&key, &layer, &site, name.as_ref());
        let ignored_by =
            crate::ignores::ignored_by(&self.ignores, &key, &layer, &site, name.as_ref())
                .map(str::to_owned);
        let session_ignored =
            self.session_ignores
                .ignores_attempt(&key, &layer, &site, name.as_ref());
        let ignored_label = match (ignored_by, session_ignored) {
            (Some(label), _) => Some(label),
            (None, true) => Some("session".to_owned()),
            (None, false) => None,
        };
        let destination_text = key.destination.hint_target();
        let announcement = if let Some(label) = ignored_label.as_deref() {
            let _ = label;
            Ingested::Quiet
        } else {
            self.record_hint_obligation(seq, destination_text.clone(), ignorable_name.clone());
            Ingested::Announced {
                seq,
                destination: destination_text,
                canonical: ignorable_name.clone(),
            }
        };

        if let Some(position) = self.index.get(&key).copied() {
            let mut candidate = self.snapshot.entries[position].clone();
            candidate.count = candidate.count.saturating_add(1);
            candidate.last_ms = at_ms;
            candidate.last_ip = refusal.dst_ip;
            candidate.last_site = site.clone();
            candidate.layer = layer.clone();
            candidate.last_revision = refusal.revision;
            if last_location.is_some() {
                candidate.last_location = last_location.clone();
            }
            if last_reason.is_some() {
                candidate.last_reason = last_reason.clone();
            }
            let cutoff = ignorable_name
                .as_ref()
                .map(|canonical| self.cutoff_for(canonical))
                .unwrap_or(0);
            if let Some(label) = ignored_label.as_deref() {
                candidate.ignored = Some(match candidate.ignored.take() {
                    Some(mut mark) => {
                        mark.count = mark.count.saturating_add(1);
                        mark
                    }
                    None => crate::ignores::Ignored::first(label),
                });
                if ignorable_name.is_some() {
                    candidate.has_ignorable_attempt = true;
                }
            } else if ignorable_name.is_some() {
                candidate.has_ignorable_attempt = true;
                let reset = candidate
                    .last_ignorable
                    .as_ref()
                    .is_none_or(|facts| facts.seq <= cutoff);
                if reset {
                    candidate.ignorable_announced_count = 1;
                } else {
                    candidate.ignorable_announced_count =
                        candidate.ignorable_announced_count.saturating_add(1);
                }
                candidate.last_ignorable = Some(AttemptFacts {
                    seq,
                    layer: layer.clone(),
                    site: site.clone(),
                    ip: refusal.dst_ip,
                    name: slot_name(name.as_ref(), candidate.name.as_ref()),
                    location: last_location.clone(),
                    reason: last_reason.clone(),
                    revision: refusal.revision,
                });
            } else {
                candidate.unignorable_count = candidate.unignorable_count.saturating_add(1);
                candidate.last_unignorable = Some(AttemptFacts {
                    seq,
                    layer: layer.clone(),
                    site: site.clone(),
                    ip: refusal.dst_ip,
                    name: slot_name(name.as_ref(), candidate.name.as_ref()),
                    location: last_location.clone(),
                    reason: last_reason.clone(),
                    revision: refusal.revision,
                });
            }
            if self.over_encoded_bound(&candidate) {
                self.snapshot.lost = self.snapshot.lost.saturating_add(1);
                return (self.bump(None), announcement);
            }
            self.snapshot.entries[position] = candidate.clone();
            return (self.bump(Some(candidate)), announcement);
        }
        if self.snapshot.entries.len() >= MAX_ENTRIES_PER_SESSION {
            self.snapshot.lost = self.snapshot.lost.saturating_add(1);
            return (self.bump(None), announcement);
        }
        let id = self.assign_id(&key);
        let mut entry = RefusalEntry {
            id,
            key: key.clone(),
            layer: layer.clone(),
            last_site: site.clone(),
            last_ip: refusal.dst_ip,
            name: name.clone(),
            last_location: last_location.clone(),
            last_reason: last_reason.clone(),
            last_revision: refusal.revision,
            count: 1,
            ignored: ignored_label.as_deref().map(crate::ignores::Ignored::first),
            first_ms: at_ms,
            last_ms: at_ms,
            last_ignorable: None,
            last_unignorable: None,
            has_ignorable_attempt: false,
            ignorable_announced_count: 0,
            unignorable_count: 0,
        };
        if ignored_label.is_some() {
            if ignorable_name.is_some() {
                entry.has_ignorable_attempt = true;
            }
        } else if ignorable_name.is_some() {
            entry.has_ignorable_attempt = true;
            entry.ignorable_announced_count = 1;
            entry.last_ignorable = Some(AttemptFacts {
                seq,
                layer: layer.clone(),
                site: site.clone(),
                ip: refusal.dst_ip,
                name: slot_name(name.as_ref(), name.as_ref()),
                location: last_location.clone(),
                reason: last_reason.clone(),
                revision: refusal.revision,
            });
        } else {
            entry.unignorable_count = 1;
            entry.last_unignorable = Some(AttemptFacts {
                seq,
                layer,
                site,
                ip: refusal.dst_ip,
                name: slot_name(name.as_ref(), name.as_ref()),
                location: last_location,
                reason: last_reason,
                revision: refusal.revision,
            });
        }
        if self.over_encoded_bound(&entry) {
            self.snapshot.lost = self.snapshot.lost.saturating_add(1);
            return (self.bump(None), announcement);
        }
        self.index.insert(key, self.snapshot.entries.len());
        self.snapshot.entries.push(entry.clone());
        (self.bump(Some(entry)), announcement)
    }

    /// B4's mixed-input guard: with declarations in this session, a row that is
    /// already this large would overflow the socket reply or the session log once
    /// a mark (at most 179 encoded bytes) is added to it, so the attempt is
    /// counted as lost instead of kept.
    ///
    /// The bound is the encoded entry, mark included: 512 of them plus framing fit
    /// the 1 MiB reply bound, and every row this build could already write is far
    /// below it. The guard's cost is exactly the case it refuses — a *forged* full
    /// name in the key, which is not clipped and not a name any allow could cover.
    /// The bound applies to an unmarked proposal too, because then the proposal is
    /// its own including-mark encoding.
    ///
    /// A session with no ignores keeps the pre-#895 behaviour exactly: no new
    /// restriction on a launch that declared nothing, and none on reading a
    /// historical log.
    fn over_encoded_bound(&self, entry: &RefusalEntry) -> bool {
        serde_json::to_vec(entry).is_ok_and(|encoded| encoded.len() > MAX_ENCODED_ENTRY_BYTES)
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
    pub(crate) fn mark_gap(&mut self) -> Option<Update> {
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
            ignore_cutoff: None,
        }
    }
}

fn slot_name(evidence: Option<&GuestName>, row_name: Option<&GuestName>) -> Option<GuestName> {
    match (evidence, row_name) {
        (Some(evidence), Some(row_name)) if evidence == row_name => None,
        (evidence, _) => evidence.cloned(),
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

/// The destination an allowance would have to name (§5).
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

/// Which of the three kinds a `(site, layer)` pair is (§5).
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

pub(crate) mod feed;
pub(crate) mod log;

// `session_control::tests` and `refusal::log::tests` measure their two encoders
// against the same snapshots (ADR-0088 B4), so the fixtures are shared.
#[cfg(test)]
pub(crate) mod tests;
