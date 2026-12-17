//! Session-only mutable ignores: fresh record identities on every re-add and a
//! bounded observed-history table so a replayed request can never acknowledge or
//! remove a fence it did not observe (#916).

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use super::listing::{IgnorePage, PAGE_NAMES, WireIgnore, WireSource};
use super::{DeclaredIgnores, IgnoredName, label_prefix};

/// At most this many session ignore entries (active marks and tombstones
/// together), the same 64-name shape as [`super::MAX_IGNORES`].
pub(crate) const MAX_SESSION_IGNORES: usize = 64;
/// Bounded per-destination history of observed record ids.
pub(crate) const MAX_OBSERVED_RECORDS_PER_NAME: usize = 16;
/// Bounded session-wide history for requests whose destination has no entry
/// yet (`Full` at capacity, `unignore` of a fresh inactive name).
pub(crate) const MAX_UNPLACED_OBSERVED_RECORDS: usize = 16;

/// Fresh identity for one successful mutation, drawn from the CSPRNG and never
/// derived from a clock.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RecordId(String);

impl RecordId {
    pub(crate) fn generate() -> Self {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("the kernel CSPRNG is available");
        Self(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        (text.len() == 32
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(text.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn for_tests(text: &str) -> Self {
        Self::parse(text).expect("a 32-hex test record id")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObservedKind {
    Add,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObservedOutcome {
    Applied,
    NotApplied,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ObservedRecord {
    pub(crate) id: RecordId,
    pub(crate) kind: ObservedKind,
    pub(crate) outcome: ObservedOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SessionIgnoreEntry {
    active: Option<RecordId>,
    last_removed: Option<RecordId>,
    observed: VecDeque<ObservedRecord>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionIgnoreTable {
    generation: u64,
    entries: BTreeMap<IgnoredName, SessionIgnoreEntry>,
    unplaced_observed: VecDeque<(IgnoredName, ObservedRecord)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub(crate) enum SessionIgnoreResult {
    Applied {
        destination: String,
        record_id: String,
        generation: u64,
    },
    AlreadyApplied {
        destination: String,
        record_id: String,
        generation: u64,
    },
    AlreadyPresent {
        destination: String,
        record_id: String,
        generation: u64,
    },
    Superseded {
        destination: String,
        record_id: String,
        generation: u64,
    },
    Declared {
        destination: String,
        tool: String,
        source: String,
    },
    Project {
        destination: String,
        record_id: String,
    },
    NotIgnorable {
        destination: String,
        reason: String,
    },
    Full {
        destination: String,
        max: usize,
    },
    Ending {
        destination: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub(crate) enum SessionUnignoreResult {
    Removed {
        destination: String,
        record_id: String,
        removed_record_id: String,
        generation: u64,
    },
    AlreadyRemoved {
        destination: String,
        record_id: String,
        generation: u64,
    },
    NotIgnored {
        destination: String,
        generation: u64,
    },
    Superseded {
        destination: String,
        record_id: String,
        generation: u64,
    },
    Declared {
        destination: String,
        tool: String,
        source: String,
    },
    Project {
        destination: String,
        record_id: String,
    },
    Ending {
        destination: String,
    },
}

impl SessionIgnoreTable {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// True once any destination has an entry (active mark or tombstone); a
    /// `Full` or fresh-inactive `unignore` records only in the unplaced ring and
    /// never arms path 3.
    pub(crate) fn ever_entered(&self) -> bool {
        !self.entries.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    #[cfg(test)]
    pub(crate) fn is_active(&self, name: &IgnoredName) -> bool {
        self.entries
            .get(name)
            .is_some_and(|entry| entry.active.is_some())
    }

    pub(crate) fn active_record(&self, name: &IgnoredName) -> Option<&RecordId> {
        self.entries
            .get(name)
            .and_then(|entry| entry.active.as_ref())
    }

    /// Whether the destination has any entry, active or tombstone. Path 3
    /// treats a proposal as marked when this is true or the row already carries
    /// an ignore floor.
    pub(crate) fn has_entry_for(&self, name: &IgnoredName) -> bool {
        self.entries.contains_key(name)
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }

    fn observed_record(&self, name: &IgnoredName, id: &RecordId) -> Option<ObservedRecord> {
        if let Some(entry) = self.entries.get(name) {
            if entry.active.as_ref() == Some(id) {
                return Some(ObservedRecord {
                    id: id.clone(),
                    kind: ObservedKind::Add,
                    outcome: ObservedOutcome::Applied,
                });
            }
            if entry.last_removed.as_ref() == Some(id) {
                return Some(ObservedRecord {
                    id: id.clone(),
                    kind: ObservedKind::Remove,
                    outcome: ObservedOutcome::Applied,
                });
            }
            if let Some(record) = entry.observed.iter().find(|record| &record.id == id) {
                return Some(record.clone());
            }
        }
        self.unplaced_observed
            .iter()
            .find(|(observed_name, record)| observed_name == name && &record.id == id)
            .map(|(_, record)| record.clone())
    }

    pub(crate) fn is_observed(&self, name: &IgnoredName, id: &RecordId) -> bool {
        self.observed_record(name, id).is_some()
    }

    /// Whether an attempt's own Name-lane facts match an active session mark.
    /// Plain HTTP (`LaneKey::Other`) attempts never match and stay announced.
    pub(crate) fn ignores_attempt(
        &self,
        key: &crate::refusal::EntryKey,
        layer: &str,
        site: &str,
        evidence: Option<&crate::refusal::GuestName>,
    ) -> bool {
        crate::refusal::announcement::counters::ADMISSION_MUTABLE_PROBES.bump();
        if matches!(key.destination, crate::refusal::Destination::Address { .. }) {
            return false;
        }
        let attempt = crate::allowances::GrantableAttempt {
            layer,
            kind: key.kind,
            destination: &key.destination,
            site,
            evidence,
        };
        match crate::allowances::grantable_attempt(&attempt) {
            crate::allowances::Grantable::Allowance(crate::egress_policy::Allowance::Hostname(
                hostname,
            )) => {
                let canonical = hostname.into_request_parts().0;
                self.entries
                    .iter()
                    .any(|(name, entry)| entry.active.is_some() && name.0 == canonical)
            }
            _ => false,
        }
    }

    /// Record one valid request id exactly once. An already-observed id never
    /// pushes again and never evicts anything.
    pub(crate) fn observe(&mut self, name: &IgnoredName, record: ObservedRecord) {
        if self.is_observed(name, &record.id) {
            return;
        }
        if let Some(entry) = self.entries.get_mut(name) {
            entry.observed.push_back(record);
            while entry.observed.len() > MAX_OBSERVED_RECORDS_PER_NAME {
                let active = entry.active.as_ref();
                let last_removed = entry.last_removed.as_ref();
                if let Some(position) = entry.observed.iter().position(|observed| {
                    Some(&observed.id) != active && Some(&observed.id) != last_removed
                }) {
                    entry.observed.remove(position);
                } else {
                    break;
                }
            }
        } else {
            self.push_unplaced(name, record);
        }
    }

    fn push_unplaced(&mut self, name: &IgnoredName, record: ObservedRecord) {
        self.unplaced_observed.push_back((name.clone(), record));
        while self.unplaced_observed.len() > MAX_UNPLACED_OBSERVED_RECORDS {
            self.unplaced_observed.pop_front();
        }
    }

    pub(crate) fn apply(
        &mut self,
        name: &IgnoredName,
        record_id: &RecordId,
        declared: &DeclaredIgnores,
    ) -> SessionIgnoreResult {
        let destination = name.as_str().to_owned();
        if let Some(declared_ignore) = declared.get(name) {
            return SessionIgnoreResult::Declared {
                destination,
                tool: declared_ignore.tool.clone(),
                source: declared_ignore.source.label(),
            };
        }
        if let Some(project) = declared.project_record(name) {
            return SessionIgnoreResult::Project {
                destination,
                record_id: project.record_id.as_str().to_owned(),
            };
        }
        if let Some(observed) = self.observed_record(name, record_id) {
            if observed.kind == ObservedKind::Add
                && observed.outcome == ObservedOutcome::Applied
                && self.active_record(name) == Some(record_id)
            {
                return SessionIgnoreResult::AlreadyApplied {
                    destination,
                    record_id: record_id.as_str().to_owned(),
                    generation: self.generation,
                };
            }
            return SessionIgnoreResult::Superseded {
                destination,
                record_id: record_id.as_str().to_owned(),
                generation: self.generation,
            };
        }
        if let Some(existing) = self.active_record(name).cloned() {
            self.observe(
                name,
                ObservedRecord {
                    id: record_id.clone(),
                    kind: ObservedKind::Add,
                    outcome: ObservedOutcome::NotApplied,
                },
            );
            return SessionIgnoreResult::AlreadyPresent {
                destination,
                record_id: existing.as_str().to_owned(),
                generation: self.generation,
            };
        }
        if !self.entries.contains_key(name) && self.entries.len() >= MAX_SESSION_IGNORES {
            self.observe(
                name,
                ObservedRecord {
                    id: record_id.clone(),
                    kind: ObservedKind::Add,
                    outcome: ObservedOutcome::NotApplied,
                },
            );
            return SessionIgnoreResult::Full {
                destination,
                max: MAX_SESSION_IGNORES,
            };
        }
        self.generation = self.generation.saturating_add(1);
        self.entries
            .entry(name.clone())
            .or_insert_with(|| SessionIgnoreEntry {
                active: None,
                last_removed: None,
                observed: VecDeque::new(),
            });
        self.observe(
            name,
            ObservedRecord {
                id: record_id.clone(),
                kind: ObservedKind::Add,
                outcome: ObservedOutcome::Applied,
            },
        );
        if let Some(entry) = self.entries.get_mut(name) {
            entry.active = Some(record_id.clone());
        }
        SessionIgnoreResult::Applied {
            destination,
            record_id: record_id.as_str().to_owned(),
            generation: self.generation,
        }
    }

    pub(crate) fn remove(
        &mut self,
        name: &IgnoredName,
        record_id: &RecordId,
        declared: &DeclaredIgnores,
    ) -> SessionUnignoreResult {
        let destination = name.as_str().to_owned();
        if let Some(declared_ignore) = declared.get(name) {
            return SessionUnignoreResult::Declared {
                destination,
                tool: declared_ignore.tool.clone(),
                source: declared_ignore.source.label(),
            };
        }
        if let Some(project) = declared.project_record(name) {
            return SessionUnignoreResult::Project {
                destination,
                record_id: project.record_id.as_str().to_owned(),
            };
        }
        if let Some(observed) = self.observed_record(name, record_id) {
            return match observed.kind {
                ObservedKind::Add => SessionUnignoreResult::Superseded {
                    destination,
                    record_id: record_id.as_str().to_owned(),
                    generation: self.generation,
                },
                ObservedKind::Remove => {
                    let active = self
                        .entries
                        .get(name)
                        .and_then(|entry| entry.active.as_ref());
                    if active.is_some() {
                        SessionUnignoreResult::Superseded {
                            destination,
                            record_id: record_id.as_str().to_owned(),
                            generation: self.generation,
                        }
                    } else {
                        match observed.outcome {
                            ObservedOutcome::Applied => {
                                let last_removed = self
                                    .entries
                                    .get(name)
                                    .and_then(|entry| entry.last_removed.as_ref());
                                if last_removed == Some(record_id) {
                                    SessionUnignoreResult::AlreadyRemoved {
                                        destination,
                                        record_id: record_id.as_str().to_owned(),
                                        generation: self.generation,
                                    }
                                } else {
                                    SessionUnignoreResult::Superseded {
                                        destination,
                                        record_id: record_id.as_str().to_owned(),
                                        generation: self.generation,
                                    }
                                }
                            }
                            ObservedOutcome::NotApplied => SessionUnignoreResult::NotIgnored {
                                destination,
                                generation: self.generation,
                            },
                        }
                    }
                }
            };
        }
        let active = self
            .entries
            .get(name)
            .and_then(|entry| entry.active.clone());
        if let Some(removed) = active {
            self.generation = self.generation.saturating_add(1);
            self.observe(
                name,
                ObservedRecord {
                    id: record_id.clone(),
                    kind: ObservedKind::Remove,
                    outcome: ObservedOutcome::Applied,
                },
            );
            if let Some(entry) = self.entries.get_mut(name) {
                entry.active = None;
                entry.last_removed = Some(record_id.clone());
            }
            return SessionUnignoreResult::Removed {
                destination,
                record_id: record_id.as_str().to_owned(),
                removed_record_id: removed.as_str().to_owned(),
                generation: self.generation,
            };
        }
        self.observe(
            name,
            ObservedRecord {
                id: record_id.clone(),
                kind: ObservedKind::Remove,
                outcome: ObservedOutcome::NotApplied,
            },
        );
        SessionUnignoreResult::NotIgnored {
            destination,
            generation: self.generation,
        }
    }

    /// One v5 page: declared sources plus active session marks, at most one of
    /// each per canonical name. Tombstone-only names are omitted.
    pub(crate) fn page(
        &self,
        session: &crate::refusal::SessionId,
        declared: &DeclaredIgnores,
        after: Option<&IgnoredName>,
    ) -> IgnorePage {
        let start = match after {
            Some(after) => std::ops::Bound::Excluded(after),
            None => std::ops::Bound::Unbounded,
        };
        type PageSlot<'a> = (Option<&'a str>, Option<&'a RecordId>, Option<&'a RecordId>);
        let mut names: BTreeMap<IgnoredName, PageSlot<'_>> = BTreeMap::new();
        for (name, declared_ignore) in declared.iter() {
            names
                .entry(name.clone())
                .and_modify(|slot| slot.0 = Some(declared_ignore.tool.as_str()))
                .or_insert((Some(declared_ignore.tool.as_str()), None, None));
        }
        for (name, project) in declared.project_iter() {
            names
                .entry(name.clone())
                .and_modify(|slot| slot.2 = Some(&project.record_id))
                .or_insert((None, None, Some(&project.record_id)));
        }
        for (name, entry) in self.entries.iter() {
            if let Some(active) = &entry.active {
                names
                    .entry(name.clone())
                    .and_modify(|slot| slot.1 = Some(active))
                    .or_insert((None, Some(active), None));
            }
        }
        let mut rows = Vec::new();
        let mut more = false;
        for (name, (tool, active, project)) in names.range((start, std::ops::Bound::Unbounded)) {
            if rows.len() == PAGE_NAMES {
                more = true;
                break;
            }
            let mut sources = Vec::new();
            if let Some(tool) = tool {
                let label = label_prefix(tool);
                sources.push(WireSource::Tool {
                    label: label.to_owned(),
                    clipped: label.len() != tool.len(),
                });
            }
            if let Some(project) = project {
                sources.push(WireSource::Project {
                    record_id: project.as_str().to_owned(),
                });
            }
            if let Some(active) = active {
                sources.push(WireSource::Session {
                    record_id: active.as_str().to_owned(),
                });
            }
            rows.push(WireIgnore {
                name: name.as_str().to_owned(),
                sources,
            });
        }
        IgnorePage {
            session: session.clone(),
            generation: self.generation,
            capabilities: vec!["session-ignore".to_owned(), "project-ignore".to_owned()],
            rows,
            more,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ignores::DeclaredIgnores;

    fn name(text: &str) -> IgnoredName {
        IgnoredName::parse(text).expect("a valid ignore name")
    }

    fn id(seed: u8) -> RecordId {
        RecordId::for_tests(&format!("{seed:02x}").repeat(16))
    }

    fn declared(pairs: &[(&str, &str)]) -> DeclaredIgnores {
        DeclaredIgnores::for_tests(pairs)
    }

    #[test]
    fn u01_record_id_is_fresh_and_never_time_derived() {
        let first = RecordId::generate();
        let second = RecordId::generate();
        assert_ne!(first, second);
        assert_eq!(first.as_str().len(), 32);
        assert!(RecordId::parse(first.as_str()).is_some());
        assert!(RecordId::parse(&first.as_str().to_uppercase()).is_none());
        assert!(RecordId::parse("abcd").is_none());
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        assert!(matches!(
            table.apply(&name("x.example"), &first, &none),
            SessionIgnoreResult::Applied { .. }
        ));
        let removal = RecordId::generate();
        assert!(matches!(
            table.remove(&name("x.example"), &removal, &none),
            SessionUnignoreResult::Removed { .. }
        ));
        assert!(matches!(
            table.apply(&name("x.example"), &second, &none),
            SessionIgnoreResult::Applied { .. }
        ));
        assert!(table.is_observed(&name("x.example"), &first));
        assert!(table.is_observed(&name("x.example"), &second));
    }

    #[test]
    fn u02_table_bounds_at_64_and_full_changes_nothing() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        for i in 0..MAX_SESSION_IGNORES {
            let n = name(&format!("n{i}.example"));
            assert!(matches!(
                table.apply(&n, &id((i + 1) as u8), &none),
                SessionIgnoreResult::Applied { .. }
            ));
        }
        let generation = table.generation();
        let overflow = name("overflow.example");
        let record = id(200);
        assert_eq!(
            table.apply(&overflow, &record, &none),
            SessionIgnoreResult::Full {
                destination: "overflow.example".to_owned(),
                max: MAX_SESSION_IGNORES,
            }
        );
        assert_eq!(table.entry_count(), MAX_SESSION_IGNORES);
        assert_eq!(table.generation(), generation);
        assert!(!table.has_entry_for(&overflow));
        assert!(table.is_observed(&overflow, &record));
        // A tombstone re-add stays within capacity; a fresh name at capacity
        // still never evicts one.
        let existing = name("n0.example");
        assert!(matches!(
            table.remove(&existing, &id(201), &none),
            SessionUnignoreResult::Removed { .. }
        ));
        assert_eq!(
            table.apply(&name("fresh.example"), &id(203), &none),
            SessionIgnoreResult::Full {
                destination: "fresh.example".to_owned(),
                max: MAX_SESSION_IGNORES,
            }
        );
        assert!(matches!(
            table.apply(&existing, &id(202), &none),
            SessionIgnoreResult::Applied { .. }
        ));
        assert_eq!(table.entry_count(), MAX_SESSION_IGNORES);
    }

    #[test]
    fn u03_retry_same_record_id_is_already_applied_only_while_fence_current() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let r = name("x.example");
        let a = id(1);
        let applied = table.apply(&r, &a, &none);
        let generation = match &applied {
            SessionIgnoreResult::Applied { generation, .. } => *generation,
            other => panic!("expected applied, got {other:?}"),
        };
        assert_eq!(
            table.apply(&r, &a, &none),
            SessionIgnoreResult::AlreadyApplied {
                destination: "x.example".to_owned(),
                record_id: a.as_str().to_owned(),
                generation,
            }
        );
    }

    #[test]
    fn u04_multi_cycle_old_ids_are_superseded_and_never_reapply() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let r = name("x.example");
        let (r1, u1, r2, u2, r3) = (id(1), id(2), id(3), id(4), id(5));
        assert!(matches!(
            table.apply(&r, &r1, &none),
            SessionIgnoreResult::Applied { .. }
        ));
        assert!(matches!(
            table.remove(&r, &u1, &none),
            SessionUnignoreResult::Removed { .. }
        ));
        assert!(matches!(
            table.apply(&r, &r2, &none),
            SessionIgnoreResult::Applied { .. }
        ));
        assert!(matches!(
            table.remove(&r, &u2, &none),
            SessionUnignoreResult::Removed { .. }
        ));
        assert!(matches!(
            table.apply(&r, &r3, &none),
            SessionIgnoreResult::Applied { .. }
        ));
        assert!(matches!(
            table.remove(&r, &u1, &none),
            SessionUnignoreResult::Superseded { .. }
        ));
        assert!(table.is_active(&r));
        assert_eq!(table.active_record(&r), Some(&r3));
        assert!(matches!(
            table.apply(&r, &r1, &none),
            SessionIgnoreResult::Superseded { .. }
        ));
        assert_eq!(table.active_record(&r), Some(&r3));
        assert!(matches!(
            table.remove(&r, &u2, &none),
            SessionUnignoreResult::Superseded { .. }
        ));
        assert!(matches!(
            table.apply(&r, &r3, &none),
            SessionIgnoreResult::AlreadyApplied { .. }
        ));
    }

    #[test]
    fn u05_two_cycle_inactive_retry_old_ignore_is_superseded() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let r = name("x.example");
        let (r1, u1, r2, u2) = (id(1), id(2), id(3), id(4));
        table.apply(&r, &r1, &none);
        table.remove(&r, &u1, &none);
        table.apply(&r, &r2, &none);
        table.remove(&r, &u2, &none);
        assert!(matches!(
            table.apply(&r, &r1, &none),
            SessionIgnoreResult::Superseded { .. }
        ));
        assert!(!table.is_active(&r));
        assert_eq!(
            table.remove(&r, &u2, &none),
            SessionUnignoreResult::AlreadyRemoved {
                destination: "x.example".to_owned(),
                record_id: u2.as_str().to_owned(),
                generation: table.generation(),
            }
        );
        assert!(matches!(
            table.remove(&r, &u1, &none),
            SessionUnignoreResult::Superseded { .. }
        ));
    }

    #[test]
    fn u06_unignore_with_active_mark_record_id_is_superseded() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let r = name("x.example");
        let active = id(1);
        table.apply(&r, &active, &none);
        assert!(matches!(
            table.remove(&r, &active, &none),
            SessionUnignoreResult::Superseded { .. }
        ));
        assert_eq!(table.active_record(&r), Some(&active));
    }

    #[test]
    fn u07_declared_mark_is_reported_owned_and_not_removed() {
        let mut table = SessionIgnoreTable::new();
        let declared = declared(&[("x.example", "build")]);
        let r = name("x.example");
        let a = id(1);
        assert!(matches!(
            table.apply(&r, &a, &declared),
            SessionIgnoreResult::Declared { ref tool, ref source, .. }
                if tool == "build" && source == "built-in"
        ));
        assert!(!table.is_observed(&r, &a));
        assert!(!table.ever_entered());
        assert!(matches!(
            table.remove(&r, &a, &declared),
            SessionUnignoreResult::Declared { ref tool, ref source, .. }
                if tool == "build" && source == "built-in"
        ));
        assert!(!table.ever_entered());
    }

    #[test]
    fn u08_unignore_absent_is_not_ignored_and_old_id_is_superseded_after_mark() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let r = name("x.example");
        let absent = id(1);
        assert!(matches!(
            table.remove(&r, &absent, &none),
            SessionUnignoreResult::NotIgnored { .. }
        ));
        assert!(matches!(
            table.remove(&r, &absent, &none),
            SessionUnignoreResult::NotIgnored { .. }
        ));
        let active = id(2);
        table.apply(&r, &active, &none);
        assert!(matches!(
            table.remove(&r, &absent, &none),
            SessionUnignoreResult::Superseded { .. }
        ));
        assert_eq!(table.active_record(&r), Some(&active));
    }

    #[test]
    fn u09_page_v5_lists_tool_and_session_sources() {
        let mut table = SessionIgnoreTable::new();
        let none = DeclaredIgnores::default();
        let declared = declared(&[("a.example", "build"), ("both.example", "build")]);
        let record = id(7);
        assert!(matches!(
            table.apply(&name("both.example"), &record, &none),
            SessionIgnoreResult::Applied { .. }
        ));
        assert!(matches!(
            table.apply(&name("session.example"), &record, &none),
            SessionIgnoreResult::Applied { .. }
        ));
        let session = crate::refusal::SessionId::parse("0123abcd").expect("a session id");
        let page = table.page(&session, &declared, None);
        assert_eq!(page.generation, 2);
        assert_eq!(
            page.capabilities,
            vec!["session-ignore".to_owned(), "project-ignore".to_owned()]
        );
        let names: Vec<&str> = page.rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, vec!["a.example", "both.example", "session.example"]);
        assert_eq!(
            page.rows[1].sources,
            vec![
                WireSource::Tool {
                    label: "build".to_owned(),
                    clipped: false
                },
                WireSource::Session {
                    record_id: record.as_str().to_owned()
                }
            ]
        );
        assert_eq!(
            page.rows[2].sources,
            vec![WireSource::Session {
                record_id: record.as_str().to_owned()
            }]
        );
    }

    #[test]
    fn u10_observed_history_bounded_and_protected_ids_survive() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let r = name("x.example");
        let active = id(1);
        table.apply(&r, &active, &none);
        let last_removed = id(2);
        // Re-add after removal so both active and last_removed are current.
        table.remove(&r, &last_removed, &none);
        let active2 = id(3);
        table.apply(&r, &active2, &none);
        // 20 fresh already-present requests: all observed without evicting the
        // protected active/last_removed ids.
        for i in 10..30u8 {
            assert!(matches!(
                table.apply(&r, &id(i), &none),
                SessionIgnoreResult::AlreadyPresent { .. }
            ));
        }
        let entry = table.entries.get(&r).expect("an entry");
        assert!(entry.observed.len() <= MAX_OBSERVED_RECORDS_PER_NAME);
        assert!(table.is_observed(&r, &active2));
        assert!(table.is_observed(&r, &last_removed));
        // A duplicate observation never pushes again.
        let len = entry.observed.len();
        table.observe(
            &r,
            ObservedRecord {
                id: active2.clone(),
                kind: ObservedKind::Add,
                outcome: ObservedOutcome::Applied,
            },
        );
        assert_eq!(table.entries.get(&r).expect("an entry").observed.len(), len);
        // The oldest unprotected id is evicted after enough records: id(4) is
        // fresh by the explicit bound, while current protection holds.
        for i in 30..70u8 {
            table.apply(&r, &id(i), &none);
        }
        assert!(!table.is_observed(&r, &id(4)));
        assert!(table.is_observed(&r, &active2));
    }

    #[test]
    fn u11_active_id_survives_fresh_already_present_and_full_requests() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let active = id(1);
        table.apply(&name("x.example"), &active, &none);
        // Fill the remaining 63 entries.
        for i in 0..(MAX_SESSION_IGNORES - 1) {
            let n = name(&format!("n{i}.example"));
            table.apply(&n, &id((i + 2) as u8), &none);
        }
        for i in 0..16u8 {
            table.apply(&name("x.example"), &id(100 + i), &none);
        }
        for i in 0..16u8 {
            let n = name(&format!("full{i}.example"));
            assert!(matches!(
                table.apply(&n, &id(150 + i), &none),
                SessionIgnoreResult::Full { .. }
            ));
        }
        assert!(table.is_observed(&name("x.example"), &active));
        assert!(matches!(
            table.remove(&name("x.example"), &active, &none),
            SessionUnignoreResult::Superseded { .. }
        ));
        assert_eq!(table.active_record(&name("x.example")), Some(&active));
        assert_eq!(table.entry_count(), MAX_SESSION_IGNORES);
    }

    #[test]
    fn u12_full_retry_matches_chosen_rule_and_unplaced_ring_evicts() {
        let mut table = SessionIgnoreTable::new();
        let none = declared(&[]);
        let names: Vec<IgnoredName> = (0..MAX_SESSION_IGNORES)
            .map(|i| name(&format!("n{i}.example")))
            .collect();
        for (i, n) in names.iter().enumerate() {
            table.apply(n, &id((i + 1) as u8), &none);
        }
        let target = name("x.example");
        let full_id = id(240);
        assert!(matches!(
            table.apply(&target, &full_id, &none),
            SessionIgnoreResult::Full { max: 64, .. }
        ));
        assert!(matches!(
            table.apply(&target, &full_id, &none),
            SessionIgnoreResult::Superseded { .. }
        ));
        // Unignore leaves a tombstone, so all 64 entries stay occupied: a fresh
        // name is Full with no eviction, and re-adding the tombstone stays within
        // the bound without dropping its observed history.
        assert!(matches!(
            table.remove(&names[0], &id(241), &none),
            SessionUnignoreResult::Removed { .. }
        ));
        assert_eq!(table.entry_count(), MAX_SESSION_IGNORES);
        assert!(matches!(
            table.apply(&target, &full_id, &none),
            SessionIgnoreResult::Superseded { .. }
        ));
        let fresh = id(242);
        assert!(matches!(
            table.apply(&target, &fresh, &none),
            SessionIgnoreResult::Full { max: 64, .. }
        ));
        assert!(!table.has_entry_for(&target));
        assert_eq!(table.entry_count(), MAX_SESSION_IGNORES);
        assert!(matches!(
            table.remove(&names[0], &id(241), &none),
            SessionUnignoreResult::AlreadyRemoved { .. }
        ));
        assert!(table.is_observed(&names[0], &id(1)));
        assert!(matches!(
            table.apply(&names[0], &id(243), &none),
            SessionIgnoreResult::Applied { .. }
        ));
        assert_eq!(table.entry_count(), MAX_SESSION_IGNORES);
        // Evict the old full id from the 16-entry unplaced ring.
        for i in 0..16u8 {
            let n = name(&format!("other{i}.example"));
            table.apply(&n, &id(200 + i), &none);
        }
        assert!(!table.is_observed(&target, &full_id));
    }
}
