//! Ignored destinations: exact hostnames whose network denials are recorded but
//! never announced (ADR-0088, #895).
//!
//! An ignore is **not** authority. It never reaches [`crate::egress_policy`] and
//! never becomes a policy rule: it decides only whether a refusal is announced,
//! and the refusal itself stays exactly as it was. That is why the type lives in
//! its own module rather than beside the allowance grammar — `crate::allowances`,
//! `crate::network` and `crate::egress_policy` must be able to stay free of any
//! dependence on it.
//!
//! # Grammar
//!
//! The accepted spelling is the hostname allowance grammar's
//! ([ADR-0037](docs/adr/0037-hostname-egress-allowances.md)) *without* its scope
//! suffixes: no scheme, no port, no address. An ignore covers its name on every
//! port, so a port would be a claim this release cannot honour, and an address is
//! not a destination a name-based ignore can recognise.
//!
//! Every check runs on the **raw** text, in one order, so each refusal names the
//! nearest mistake. The order is load-bearing: a scope-based check would read
//! `tcp://h` as "hostname `tcp` on the intercepted ports" and accept it, and an
//! address check that ran after the port check would report `2001:db8::1` as a
//! malformed port.

use crate::egress_grammar::AllowanceError;
use crate::egress_hostname::CanonicalHostname;
use crate::egress_policy::Allowance;
use crate::network_requests::{MAX_REPORTED_REQUESTS, NetworkRequestError, NetworkRequests};
use crate::refusal::{Destination, EntryKey, GuestName, RefusalEntry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// At most this many entries per declaration, for the reason
/// `network_requests::MAX_NETWORK_REQUESTS` has one: one field cannot cost the
/// launcher unbounded memory or an unbounded doctor row.
pub(crate) const MAX_IGNORES: usize = 64;

/// The most bytes a declared mark adds to a row's compact encoding.
///
/// `,"ignored":{"tool":"` (20) + a 64-byte label of escaped quote/backslash bytes
/// (128) + `","count":` (10) + 20 digits + `}` (1). A marked row has no
/// credential fields, so this is the whole difference between a row with a mark
/// and the same row without one. Session ignores are never encoded in a raw row, so
/// no production guard measures in terms of this constant: path 3 bounds the raw
/// candidate by `MAX_ENCODED_ENTRY_BYTES` alone. The tests assert the number
/// against a real encode rather than trusting the arithmetic.
#[cfg(test)]
pub(crate) const MAX_ENCODED_MARK_BYTES: usize = 179;

/// The longest tool label a refusal row may carry.
///
/// A tool name has no length bound, and the mark is repeated in every snapshot
/// the refusal log writes, so the label is the prefix that fits in one 64-byte
/// field. The prefix is cut on a character boundary, so it can never split a
/// scalar, and it introduces no character the name did not already carry: the one
/// restriction `[[tools]]` puts on a name is that it holds no whitespace and no
/// control character, and a prefix of such a name satisfies the same rule.
pub(crate) const MAX_IGNORE_LABEL_BYTES: usize = 64;

/// One ignored destination: the exact hostname, canonicalized the way an
/// allowance's name is, so `Play.Example.COM.` and `play.example.com` are one
/// name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct IgnoredName(CanonicalHostname);

impl IgnoredName {
    pub(crate) fn parse(text: &str) -> Result<Self, IgnoreNameError> {
        // A scheme comes first, and on the raw text: `tcp://h` carries a colon,
        // so a port check that ran first would call it a port and the allowance
        // grammar would accept it as the host `tcp` on the default ports.
        if text.contains("://") {
            return Err(IgnoreNameError::Scheme);
        }
        match Allowance::parse(text) {
            // An address is recognised before the port check because a whole
            // target is one: `192.0.2.1` and `[::1]` carry colons that are not
            // ports.
            Ok(Allowance::Address(_)) => Err(IgnoreNameError::Address),
            Ok(Allowance::Hostname(hostname)) => {
                if text.contains(':') {
                    Err(IgnoreNameError::Port)
                } else {
                    Ok(Self(hostname.into_request_parts().0))
                }
            }
            Err(error) => {
                if text.contains(':') {
                    Err(IgnoreNameError::Port)
                } else {
                    Err(IgnoreNameError::Grammar(error))
                }
            }
        }
    }

    /// The canonical spelling: lowercase, no trailing dot.
    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[allow(dead_code)]
    pub(crate) fn canonical(&self) -> &CanonicalHostname {
        &self.0
    }
}

impl Serialize for IgnoredName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for IgnoredName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let name = IgnoredName::parse(&text).map_err(serde::de::Error::custom)?;
        if name.as_str() != text {
            return Err(serde::de::Error::custom(
                "an ignored destination must be canonical",
            ));
        }
        Ok(name)
    }
}

/// Why one spelling is not an ignored destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IgnoreNameError {
    Scheme,
    Address,
    Port,
    Grammar(AllowanceError),
}

impl fmt::Display for IgnoreNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scheme => formatter.write_str(
                "name the host without a scheme; an ignore covers the name on every port",
            ),
            Self::Port => formatter
                .write_str("name the host without a port; an ignore covers the name on every port"),
            Self::Address => formatter.write_str(
                "an IP address or CIDR cannot be ignored; only a hostname's refusals can",
            ),
            // One source for the grammar's own sentences: the request field and
            // this one refuse a malformed name in exactly the same words.
            Self::Grammar(error) => {
                write!(formatter, "{}", NetworkRequestError::Grammar(*error))
            }
        }
    }
}

/// One declaration's validated `ignore_egress` list: a set, because a name
/// declared twice is one destination and the fold labels it once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct IgnoreEgress(BTreeSet<IgnoredName>);

impl IgnoreEgress {
    pub(crate) fn parse(raw: &[String]) -> Result<Self, IgnoreEgressError> {
        if raw.len() > MAX_IGNORES {
            return Err(IgnoreEgressError {
                position: None,
                reason: IgnoreEgressReason::TooMany,
            });
        }
        let mut names = BTreeSet::new();
        for (position, text) in raw.iter().enumerate() {
            let name = IgnoredName::parse(text).map_err(|reason| IgnoreEgressError {
                position: Some(position),
                reason: IgnoreEgressReason::Name(reason),
            })?;
            names.insert(name);
        }
        Ok(Self(names))
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = &IgnoredName> {
        self.0.iter()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IgnoreEgressReason {
    TooMany,
    Name(IgnoreNameError),
}

impl fmt::Display for IgnoreEgressReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooMany => formatter
                .write_str("more than 64 entries; ignore only the names the tool is known to try"),
            Self::Name(error) => error.fmt(formatter),
        }
    }
}

/// One refused `ignore_egress` field, reported against the entry's **raw** index
/// so the reader can find it in the file they wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IgnoreEgressError {
    position: Option<usize>,
    reason: IgnoreEgressReason,
}

impl fmt::Display for IgnoreEgressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.position {
            Some(position) => write!(formatter, "ignore_egress[{position}]: {}", self.reason),
            None => write!(formatter, "ignore_egress: {}", self.reason),
        }
    }
}

impl std::error::Error for IgnoreEgressError {}

/// The first raw entry naming a hostname this same declaration also requests, on
/// any port.
///
/// Per declaration, never across a closure: one tool requesting what another
/// ignores is legal, and the launch then allows the name, so the ignore is moot.
pub(crate) fn first_conflict(
    raw: &[String],
    requests: &NetworkRequests,
) -> Option<(usize, IgnoredName)> {
    raw.iter().enumerate().find_map(|(position, text)| {
        let name = IgnoredName::parse(text).ok()?;
        requests
            .iter()
            .any(|request| request.name() == &name.0)
            .then_some((position, name))
    })
}

/// Where a declared ignore came from, carried so the CLI can point at the
/// config file without loading config itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeclaredSource(crate::config::ToolOrigin);

impl DeclaredSource {
    pub(crate) fn from_origin(origin: &crate::config::ToolOrigin) -> Self {
        Self(origin.clone())
    }

    #[cfg(test)]
    pub(crate) fn built_in() -> Self {
        Self(crate::config::ToolOrigin::BuiltIn)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn user(file: std::path::PathBuf) -> Self {
        Self(crate::config::ToolOrigin::User(file))
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn project(file: std::path::PathBuf) -> Self {
        Self(crate::config::ToolOrigin::Project(file))
    }

    /// The literal source label doctor prints.
    pub(crate) fn label(&self) -> String {
        self.0.label()
    }
}

/// One declared ignore: the declaring tool and where its declaration lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeclaredIgnore {
    pub(crate) tool: String,
    pub(crate) source: DeclaredSource,
}

/// One project-store ignore adopted by this launch. The record id travels with
/// the adopted source so a listing can prove which store row it saw in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectIgnore {
    pub(crate) record_id: RecordId,
    pub(crate) source: String,
}

/// A launch's ignored destinations: declared tools and adopted project-store
/// records, each carrying its own source.
///
/// A name may appear in both maps: the fold's first declaring tool still owns
/// the row's `ignored (tool …)` mark, while the listing shows the project source
/// beside it. A project-only entry labels its row `project`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ProjectMap(BTreeMap<IgnoredName, ProjectIgnore>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeclaredIgnores {
    tools: BTreeMap<IgnoredName, DeclaredIgnore>,
    // Boxed to keep `DeclaredIgnores` itself small: it travels inside
    // `LaunchTarget::Direct`, whose enum size clippy bounds.
    projects: Box<ProjectMap>,
}

impl DeclaredIgnores {
    /// Record `name` as ignored by `tool`, keeping an earlier declarer: the fold
    /// visits a root before any member, so the root's own label wins.
    pub(crate) fn insert_first_with_source(
        &mut self,
        name: &IgnoredName,
        tool: &str,
        source: DeclaredSource,
    ) {
        self.tools
            .entry(name.clone())
            .or_insert_with(|| DeclaredIgnore {
                tool: tool.to_owned(),
                source,
            });
    }

    pub(crate) fn insert_first(
        &mut self,
        name: &IgnoredName,
        tool: &str,
        origin: &crate::config::ToolOrigin,
    ) {
        self.insert_first_with_source(name, tool, DeclaredSource::from_origin(origin));
    }

    /// Adopt one project-store record for this launch.
    pub(crate) fn insert_project(
        &mut self,
        name: &IgnoredName,
        record_id: RecordId,
        source: String,
    ) {
        self.projects
            .0
            .insert(name.clone(), ProjectIgnore { record_id, source });
    }

    pub(crate) fn get(&self, name: &IgnoredName) -> Option<&DeclaredIgnore> {
        self.tools.get(name)
    }

    pub(crate) fn project_record(&self, name: &IgnoredName) -> Option<&ProjectIgnore> {
        self.projects.0.get(name)
    }

    /// Declared tool entries, in canonical name order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&IgnoredName, &DeclaredIgnore)> {
        self.tools.iter()
    }

    pub(crate) fn project_iter(&self) -> impl Iterator<Item = (&IgnoredName, &ProjectIgnore)> {
        self.projects.0.iter()
    }

    /// The label `access` prints for an ignored attempt: the declaring tool, or
    /// `project` for a project-store entry.
    fn label_for(&self, name: &IgnoredName) -> Option<&str> {
        if let Some(ignore) = self.tools.get(name) {
            return Some(ignore.tool.as_str());
        }
        self.projects.0.contains_key(name).then_some("project")
    }

    /// This set then `other`: a carried `default_tools` closure adds destinations
    /// and never relabels one this launch's own closure already names.
    pub(crate) fn union(&self, other: &Self) -> Self {
        let mut merged = Self {
            tools: self.tools.clone(),
            projects: self.projects.clone(),
        };
        for (name, ignore) in &other.tools {
            merged
                .tools
                .entry(name.clone())
                .or_insert_with(|| ignore.clone());
        }
        for (name, ignore) in other.projects.0.iter() {
            merged
                .projects
                .0
                .entry(name.clone())
                .or_insert_with(|| ignore.clone());
        }
        merged
    }

    pub(crate) fn len(&self) -> usize {
        self.tools.len() + self.projects.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tools.is_empty() && self.projects.0.is_empty()
    }

    /// A launch's ignores from `(name, declaring tool)` pairs, for tests in every
    /// module that needs one (one builder, so a fixture cannot disagree with the
    /// parse it is standing in for).
    #[cfg(test)]
    pub(crate) fn for_tests(pairs: &[(&str, &str)]) -> Self {
        let mut declared = Self::default();
        for (name, tool) in pairs {
            declared.insert_first_with_source(
                &IgnoredName::parse(name).expect("a fixture ignore name"),
                tool,
                DeclaredSource::built_in(),
            );
        }
        declared
    }

    /// `doctor`'s row segment: `; ignore_egress=<list>`, bounded like the
    /// `network_requests` column beside it, or nothing when the fold is empty.
    ///
    /// A name this row's own launch requests is marked `moot: requested on
    /// port(s) …`, because a grant covers neither every port nor an address. Which
    /// authority decides that is the caller's: `granting` is `None` unless the
    /// row's folded requests are the ones this launch would actually grant.
    pub(crate) fn doctor_display(&self, own: usize, granting: Option<&NetworkRequests>) -> String {
        if self.is_empty() {
            return String::new();
        }
        let entries: Vec<String> = self
            .tools
            .iter()
            .take(MAX_REPORTED_REQUESTS)
            .map(|(name, _tool)| {
                let ports = granting
                    .map(|requests| requested_ports(requests, name))
                    .unwrap_or_default();
                format!("{}{}", name.as_str(), moot_suffix(&ports))
            })
            .collect();
        let mut list = entries.join(",");
        if self.len() > entries.len() {
            list.push_str(&format!(",+{} more", self.len() - entries.len()));
        }
        if own == self.len() {
            format!("; ignore_egress={list}")
        } else {
            // The same shape as `network_requests`' `(own N)`: the fold can carry
            // more than this definition declares, and the row says which it is.
            format!("; ignore_egress={list} (own {own})")
        }
    }
}

/// The ports this request set grants for `name`, ascending and deduplicated.
fn requested_ports(requests: &NetworkRequests, name: &IgnoredName) -> Vec<u16> {
    let mut ports: Vec<u16> = requests
        .iter()
        .filter(|request| request.name() == &name.0)
        .map(|request| request.port().get())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn moot_suffix(ports: &[u16]) -> String {
    match ports {
        [] => String::new(),
        [port] => format!(" (moot: requested on port {port})"),
        ports => format!(
            " (moot: requested on ports {})",
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("/")
        ),
    }
}

mod listing;
pub(crate) mod session;
pub(crate) mod store;
#[cfg(test)]
pub(crate) mod tests;

#[allow(unused_imports)]
pub(crate) use session::{
    MAX_SESSION_IGNORES, RecordId, SessionIgnoreResult, SessionIgnores, SessionUnignoreResult,
};
pub(crate) use store::{
    ProjectIgnoreView, RecordOutcome as ProjectIgnoreRecordOutcome,
    ViewState as ProjectIgnoreViewState, for_launch as project_ignores_for_launch,
};

// The read side of #904 PR 1 — everything a client needs to ask a session what it
// adopted and to refuse a page it cannot use — is part of this module's public
// surface, and only these names.
#[cfg(test)]
pub(crate) use listing::PAGE_NAMES;
pub(crate) use listing::{AdoptedIgnore, IgnorePage, WireSource};

/// One row's mark: how many of its attempts were ignored, and which tool declared
/// the ignore.
///
/// The mark lives on the row rather than on the session, because a session's set
/// never changes after launch and a per-session set would repeat every name in
/// every snapshot. `announced = count - ignored.count` is then exact for a row
/// that mixes ignored and announced attempts (an SNI attempt and an HTTP `Host`
/// attempt share one `Host` row), and the full `count` stays in the log and the
/// table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Ignored {
    pub(crate) tool: String,
    pub(crate) count: u64,
}

impl Ignored {
    /// A fresh mark for one ignored attempt, its label clipped to
    /// [`MAX_IGNORE_LABEL_BYTES`] on a character boundary.
    pub(crate) fn first(tool: &str) -> Self {
        Self {
            tool: label_prefix(tool).to_owned(),
            count: 1,
        }
    }
}

fn label_prefix(tool: &str) -> &str {
    if tool.len() <= MAX_IGNORE_LABEL_BYTES {
        return tool;
    }
    &tool[..crate::refusal::floor_char_boundary(tool, MAX_IGNORE_LABEL_BYTES)]
}

/// A mark decoded from a **buffered** deserializer, by walking the value.
///
/// This is the socket wire's decoder: `Reply`'s tagged envelope buffers its payload
/// into serde's `Content` before any field is deserialized, so the mark cannot be
/// captured as raw JSON there. Walking is still skip-based for everything it does
/// not understand — every unknown key and every wrong-typed value is skipped with
/// [`serde::de::IgnoredAny`] — so no depth this build can be handed is fatal.
#[derive(Default)]
pub(crate) struct LenientMark(pub(crate) Option<Ignored>);

impl From<LenientMark> for Option<Ignored> {
    fn from(mark: LenientMark) -> Self {
        mark.0
    }
}

impl<'de> Deserialize<'de> for LenientMark {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(MarkVisitor).map(Self)
    }
}

/// A mark captured as **raw JSON** and parsed separately.
///
/// The project log's read is a directly driven parser, where a raw capture is a
/// *textual skip*: a valid JSON value this build cannot read — a number outside the
/// float range, or any depth of nesting — is skipped without being coerced, and the
/// strict shape is decoded from the captured text afterwards. Any failure there is
/// an absent mark (`parse_mark`), never a decode error, so an unsupported log mark
/// can never cost the file.
#[derive(Default)]
pub(crate) struct RawMark(pub(crate) Option<Ignored>);

impl From<RawMark> for Option<Ignored> {
    fn from(mark: RawMark) -> Self {
        mark.0
    }
}

impl<'de> Deserialize<'de> for RawMark {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?;
        Ok(Self(parse_mark(raw.get())))
    }
}

/// The one accepted shape, decoded from a mark's captured raw JSON.
///
/// The captured text goes through [`LenientMark`], the same walk the socket reply
/// uses, so the *shape* has one definition rather than two that can drift: an
/// object, with exactly one `tool` string and one `count` integer. Everything else
/// is absent — a positional array (which a derived struct would happily read as
/// "the fields in order"), a number or string, an unknown key, a repeated key, and
/// any value the second parse cannot follow, including a number outside the float
/// range or a depth past the parser's limit. That second parse's failure is safe
/// precisely because the raw capture above already consumed the text.
fn parse_mark(raw: &str) -> Option<Ignored> {
    serde_json::from_str::<LenientMark>(raw).ok()?.0
}

struct MarkVisitor;

impl<'de> serde::de::Visitor<'de> for MarkVisitor {
    type Value = Option<Ignored>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an ignore mark, or any value this build ignores")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut tool: Option<String> = None;
        let mut count: Option<u64> = None;
        let mut unsupported = false;
        while let Some(key) = map.next_key::<TolerantKey>()? {
            match key.0.as_deref() {
                // A repeated key is not the one shape this build writes: serde's own
                // strict decode refuses it, so a walk must too rather than take the
                // last value.
                Some("tool") => match map.next_value::<TolerantStringValue>()?.0 {
                    Some(value) if tool.is_none() => tool = Some(value),
                    _ => unsupported = true,
                },
                Some("count") => match map.next_value::<TolerantU64Value>()?.0 {
                    Some(value) if count.is_none() => count = Some(value),
                    _ => unsupported = true,
                },
                // A key this build does not know: the shape is not the one it
                // writes, and `deny_unknown_fields` on a future field must not
                // turn a log into damage either.
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                    unsupported = true;
                }
            }
        }
        if unsupported {
            return Ok(None);
        }
        match (tool, count) {
            (Some(tool), Some(count)) if displayable_label(&tool) => {
                Ok(Some(Ignored { tool, count }))
            }
            _ => Ok(None),
        }
    }

    // Every non-object shape: a number, a string, an array, a boolean, null.
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_bytes<E>(self, _: &[u8]) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, value: D) -> Result<Self::Value, D::Error> {
        value.deserialize_any(self)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

/// One of the mark's keys, or a note that it is not a key this build can read.
struct TolerantKey(Option<String>);

impl<'de> Deserialize<'de> for TolerantKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(TolerantKey(deserializer.deserialize_any(TolerantString)?.0))
    }
}

/// A string, or `None` for any other value — which is skipped, never read
/// recursively, so a hostile shape costs the mark and not the row.
struct TolerantStringValue(Option<String>);

struct TolerantString;

impl<'de> serde::de::Visitor<'de> for TolerantString {
    type Value = TolerantStringValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string, or any value this build skips")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(Some(value.to_owned())))
    }
    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(Some(value)))
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(None))
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(None))
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(None))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(None))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(None))
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(TolerantStringValue(None))
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, value: D) -> Result<Self::Value, D::Error> {
        value.deserialize_any(self)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map
            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
            .is_some()
        {}
        Ok(TolerantStringValue(None))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(TolerantStringValue(None))
    }
}

impl<'de> Deserialize<'de> for TolerantStringValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TolerantString)
    }
}

/// A non-negative integer, or `None` for any other value, skipped the same way.
struct TolerantU64Value(Option<u64>);

struct TolerantU64;

impl<'de> serde::de::Visitor<'de> for TolerantU64 {
    type Value = TolerantU64Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an unsigned integer, or any value this build skips")
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(TolerantU64Value(Some(value)))
    }
    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(TolerantU64Value(u64::try_from(value).ok()))
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(TolerantU64Value(None))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(TolerantU64Value(None))
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(TolerantU64Value(None))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(TolerantU64Value(None))
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(TolerantU64Value(None))
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, value: D) -> Result<Self::Value, D::Error> {
        value.deserialize_any(self)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map
            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
            .is_some()
        {}
        Ok(TolerantU64Value(None))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(TolerantU64Value(None))
    }
}

impl<'de> Deserialize<'de> for TolerantU64Value {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TolerantU64)
    }
}

/// Whether a mark's label is safe to show: the character rules every accepted
/// tool name satisfies, and nothing more.
///
/// The full-name rules are deliberately not applied. A label is a *prefix* of a
/// tool name, so an all-dots or reserved spelling cannot arise from a real
/// declaration; applying those rules here would only add ways for a valid name's
/// prefix to be discarded. The length bound mirrors
/// [`MAX_IGNORE_LABEL_BYTES`], so a mark this build would write is one it reads.
fn displayable_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_IGNORE_LABEL_BYTES
        && !label
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

/// Why a row cannot be ignored, either structurally or because the live server
/// found no eligible Name-lane attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CannotIgnore(String);

impl CannotIgnore {
    pub(crate) fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }

    pub(crate) fn reason(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CannotIgnore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for CannotIgnore {}

/// Offline structural precheck: derive the canonical ignore name from a row's
/// destination when its shape can ever be a Name-lane attempt. Plain-HTTP-only
/// rows are not rejected here because a mixed row may carry an eligible SNI
/// attempt; the live server is authoritative.
pub(crate) fn ignorable_name_precheck(entry: &RefusalEntry) -> Result<IgnoredName, CannotIgnore> {
    if entry.key.kind != crate::refusal::Kind::NetworkDenial {
        return Err(CannotIgnore::new(match entry.key.kind {
            crate::refusal::Kind::CredentialRefusal => {
                "a credential refusal is not an egress decision an ignore can cover"
            }
            crate::refusal::Kind::PolicyLock => "a policy lock cannot be ignored",
            crate::refusal::Kind::NetworkDenial => unreachable!(),
        }));
    }
    if entry.layer == "platform" {
        return Err(CannotIgnore::new(
            "a platform-layer refusal cannot be ignored",
        ));
    }
    match &entry.key.destination {
        Destination::Address { .. } => Err(CannotIgnore::new(IgnoreNameError::Address.to_string())),
        Destination::Host { name, .. } | Destination::DnsName { name } => {
            IgnoredName::parse(name).map_err(|error| CannotIgnore::new(error.to_string()))
        }
    }
}

/// What this attempt would be granted, if anything, asked of the very predicate
/// `access allow` and the access prompt use.
///
/// The question is per runtime record, not per aggregate row, because a row keeps
/// its first `name` and an SNI attempt and an HTTP `Host` attempt can share one
/// row. It is put to [`crate::allowances::grantable_attempt`] as the *facts* this
/// record carries — never as a row assembled with an invented ID and timestamps —
/// so ports, sites, name sources, the platform layer, a policy lock, a credential
/// refusal, an address and a `dns-resolver` site all get the same answer "not
/// grantable" and therefore "not ignorable", with no second rule to drift.
///
/// Returns the declaring tool label when this attempt's canonical hostname is
/// ignored by a declaration.
pub(crate) fn ignorable_hostname(
    key: &EntryKey,
    layer: &str,
    site: &str,
    evidence: Option<&GuestName>,
) -> Option<IgnoredName> {
    if matches!(key.destination, Destination::Address { .. }) {
        return None;
    }
    let attempt = crate::allowances::GrantableAttempt {
        layer,
        kind: key.kind,
        destination: &key.destination,
        site,
        evidence,
    };
    match crate::allowances::grantable_attempt(&attempt) {
        crate::allowances::Grantable::Allowance(Allowance::Hostname(hostname)) => {
            Some(IgnoredName(hostname.into_request_parts().0))
        }
        _ => None,
    }
}

pub(crate) fn ignored_by<'a>(
    set: &'a DeclaredIgnores,
    key: &EntryKey,
    layer: &str,
    site: &str,
    evidence: Option<&GuestName>,
) -> Option<&'a str> {
    if set.is_empty() {
        return None;
    }
    let name = ignorable_hostname(key, layer, site, evidence)?;
    set.label_for(&name)
}

/// The ACTION cell's prefix for an ignored row, or nothing.
///
/// The action itself is unchanged and follows: an ignore never removes the allow
/// command, because the destination is still refused. A row whose marks cover
/// every attempt says so plainly; a mixed one counts the announced attempts, so
/// the number the reader sees is the number that was announced.
pub(crate) fn action_prefix(entry: &RefusalEntry) -> String {
    let Some(ignored) = &entry.ignored else {
        return String::new();
    };
    // The label is decoded leniently but is still log text: escaped where it
    // becomes something a reader prints.
    let label = crate::config::escape_str(&ignored.tool);
    let named = match ignored.tool.as_str() {
        "project" | "session" => ignored.tool.clone(),
        _ => format!("tool {label}"),
    };
    if ignored.count >= entry.count {
        format!("ignored ({named}); ")
    } else {
        format!(
            "ignored ({named}) for {} of {}; ",
            ignored.count, entry.count
        )
    }
}
