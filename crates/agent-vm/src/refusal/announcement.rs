//! Typed announcement data contract (#915 and).
//!
//! Every announcement type lives here and is **never** serialized to the socket
//! or the log. The raw [`crate::refusal::SessionSnapshot`] / [`crate::refusal::Update`]
//! carriers are untouched: no serialized field is added, and no-mutable wire/log
//! bytes change. This module holds the identities, the bounded per-row attempt
//! history, the sparse per-surface presentation overlays, the ordered ring
//! events, and the per-surface discharge state machine that #915 adds *beside*
//! the legacy representation.
//!
//! Decoding stays in `crate::refusal`; synchronization stays in
//! `crate::refusal::feed`; rendering and grant authority stay where they are.
//! This module owns only the typed shapes and the pure state-machine rules.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::allowances::{AllowanceScope, Grantable, GrantableAttempt, grantable_attempt};
use crate::egress_hostname::CanonicalHostname;
use crate::egress_policy::Allowance;
use crate::refusal::{
    Destination, GuestName, Kind, RefusalEntry, SessionId, SessionSnapshot, Update,
};

// ---------------------------------------------------------------------------
// Identities, order and bounded attempt history
// ---------------------------------------------------------------------------

/// A stored refusal ID; never re-derived once assigned.
pub(crate) type RowId = String;

/// Admitted attempt ordinal per row, starting at 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Ordinal(pub u64);

impl Ordinal {
    #[allow(dead_code)]
    pub(crate) const ONE: Self = Self(1);

    pub(crate) fn get(self) -> u64 {
        self.0
    }

    pub(crate) fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// `SessionSnapshot::rev` (post-bump).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Revision(pub u64);

impl Revision {
    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

/// Cut/activation/observed-gap serial, session-wide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Epoch(pub u64);

impl Epoch {
    #[allow(dead_code)]
    pub(crate) fn get(self) -> u64 {
        self.0
    }

    #[allow(dead_code)]
    pub(crate) fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CutId(pub u64);

/// Per (surface, row) presentation generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ViewGen(pub u64);

impl ViewGen {
    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

/// Per surface handoff/operation generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OpGen(pub u64);

impl OpGen {
    #[allow(dead_code)]
    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

/// Per Prompt frame reservation generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FrameGen(pub u64);

/// Monotone under the live lock, one per published item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PubSeq(pub u64);

impl PubSeq {
    #[allow(dead_code)]
    pub(crate) fn get(self) -> u64 {
        self.0
    }

    #[allow(dead_code)]
    pub(crate) fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// One of the three announcement surfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Surface {
    Hint,
    Prompt,
    Desktop,
}

impl Surface {
    pub(crate) const ALL: [Surface; 3] = [Surface::Hint, Surface::Prompt, Surface::Desktop];
    pub(crate) const COUNT: usize = Self::ALL.len();

    pub(crate) fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|surface| *surface == self)
            .unwrap_or(0)
    }
}

/// Which lane an attempt belongs to, computed only from closed facts during
/// affected derivation/recheck/activation seeding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum LaneKey {
    /// Grantable to `Allowance::Hostname`: canonical domain across ports/DNS.
    Name(CanonicalHostname),
    /// Everything else.
    Other,
}

/// Inclusive `lo <= hi` ordinal range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OrdRange {
    pub(crate) lo: Ordinal,
    pub(crate) hi: Ordinal,
}

impl OrdRange {
    pub(crate) fn new(lo: Ordinal, hi: Ordinal) -> Self {
        debug_assert!(lo <= hi);
        Self { lo, hi }
    }

    #[allow(dead_code)]
    pub(crate) fn singleton(ordinal: Ordinal) -> Self {
        Self {
            lo: ordinal,
            hi: ordinal,
        }
    }

    pub(crate) fn contains(self, ordinal: Ordinal) -> bool {
        self.lo <= ordinal && ordinal <= self.hi
    }

    /// Whether `self` and `other` overlap or are adjacent, so a union merges
    /// them into one interval without filling the hole between them.
    fn adjacent_or_overlapping(self, other: OrdRange) -> bool {
        // `other.lo` falls inside or immediately after `self`, or `self.lo`
        // falls inside or immediately after `other`.
        (self.lo <= other.hi.next()) && (other.lo <= self.hi.next())
    }
}

/// Sorted disjoint ranges; never fills holes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LaneCoverage {
    pub(crate) ranges: Vec<OrdRange>,
}

impl LaneCoverage {
    /// Merge one interval in, keeping the set sorted and disjoint and never
    /// filling the hole between two non-adjacent intervals. Overlapping and
    /// adjacent intervals merge (lossless union/compact).
    pub(crate) fn union_interval(&mut self, lo: Ordinal, hi: Ordinal) {
        if lo > hi {
            return;
        }
        let mut intervals = self.ranges.clone();
        intervals.push(OrdRange::new(lo, hi));
        intervals.sort_by_key(|range| range.lo);
        let mut merged: Vec<OrdRange> = Vec::with_capacity(intervals.len());
        for range in intervals {
            match merged.last_mut() {
                Some(last) if last.adjacent_or_overlapping(range) => {
                    last.hi = last.hi.max(range.hi);
                }
                _ => merged.push(range),
            }
        }
        self.ranges = merged;
    }

    pub(crate) fn contains(&self, ordinal: Ordinal) -> bool {
        self.ranges.iter().any(|r| r.contains(ordinal))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

/// Per-lane coverage for one surface's presentation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LaneSet {
    pub(crate) name: LaneCoverage,
    pub(crate) other: LaneCoverage,
}

impl LaneSet {
    /// Whether an admitted ordinal is inside either lane's coverage.
    pub(crate) fn contains(&self, ordinal: Ordinal) -> bool {
        self.name.contains(ordinal) || self.other.contains(ordinal)
    }

    /// Whether both lanes are empty.
    pub(crate) fn is_empty(&self) -> bool {
        self.name.is_empty() && self.other.is_empty()
    }

    /// The flat admitted-ordinal ranges of both lanes (receipt recording uses
    /// flat ordinals; lane membership is not a receipt concern). Unsorted input
    /// is fine: `compact_ranges` merges and sorts.
    pub(crate) fn ord_ranges(&self) -> Vec<OrdRange> {
        let mut ranges = self.name.ranges.clone();
        ranges.extend(self.other.ranges.iter().copied());
        ranges
    }
}

/// Exact coverage of one row's presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RowCoverage {
    pub(crate) id: RowId,
    pub(crate) view_gen: ViewGen,
    pub(crate) cuts_epoch: Epoch,
    pub(crate) lanes: LaneSet,
}

/// One surface's fold progress over a row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Progress {
    pub(crate) raw_through: Ordinal,
    pub(crate) announced: u64,
    pub(crate) coverage: LaneSet,
    pub(crate) view_gen: ViewGen,
}

/// Which key kind retains attempt history. Only `Host` and `DnsName` rows on a
/// tenant `NetworkDenial` keep one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptDestinationKind {
    Host,
    DnsName,
}

/// The exact closed facts of one attempt, spelling/truncation/source included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptEvidence {
    pub(crate) name: Option<GuestName>,
    pub(crate) site: String,
    pub(crate) ip: Option<IpAddr>,
    pub(crate) observed_ms: i64,
    pub(crate) policy_revision: u64,
}

/// One admitted attempt's row-local record. Appended only **after** the attempt
/// is committed to the raw row. No session-wide `admission_rev`, cross-row order
/// or hint order is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptRecord {
    pub(crate) ordinal: Ordinal,
    pub(crate) at_ms: i64,
    pub(crate) layer: String,
    pub(crate) site: String,
    pub(crate) destination_kind: AttemptDestinationKind,
    /// The decoded wire protocol, retained as a closed fact so lane
    /// classification can reconstruct grantability without the raw row.
    pub(crate) protocol: String,
    /// The decoded wire port, retained for the same reason.
    pub(crate) port: Option<u16>,
    pub(crate) evidence: AttemptEvidence,
    /// Computed only when this launch has declarations, else `false`.
    pub(crate) ignored: bool,
}

impl AttemptRecord {
    /// Lane classification from the record's closed facts only.
    ///
    /// `Name(canonical)` for attempts grantable to `Allowance::Hostname`;
    /// `Other` otherwise. Computed on demand, never on an unmarked cold
    /// admission, and never stored.
    pub(crate) fn lane_key(&self) -> LaneKey {
        let destination = self.reconstructed_destination();
        let attempt = GrantableAttempt {
            layer: &self.layer,
            kind: Kind::NetworkDenial,
            destination: &destination,
            site: &self.site,
            evidence: self.evidence.name.as_ref(),
        };
        match grantable_attempt(&attempt) {
            Grantable::Allowance(Allowance::Hostname(hostname)) => {
                LaneKey::Name(hostname.into_request_parts().0)
            }
            _ => LaneKey::Other,
        }
    }

    /// The grantable destination this attempt's own facts resolve to, if any.
    /// `None` when the attempt is not grantable (plain HTTP, platform layer, or
    /// an invalid spelling). This is the *witness* side of [`OfferAuthority`].
    pub(crate) fn witness_allowance(&self) -> Option<Allowance> {
        let destination = self.reconstructed_destination();
        let attempt = GrantableAttempt {
            layer: &self.layer,
            kind: Kind::NetworkDenial,
            destination: &destination,
            site: &self.site,
            evidence: self.evidence.name.as_ref(),
        };
        match grantable_attempt(&attempt) {
            Grantable::Allowance(allowance) => Some(allowance),
            _ => None,
        }
    }

    /// Reconstruct the raw `Destination` from the retained closed facts, for the
    /// one grantability decision both lane classification and the witness side of
    /// offer authority share.
    fn reconstructed_destination(&self) -> Destination {
        let name = self
            .evidence
            .name
            .as_ref()
            .map(|name| name.name.to_ascii_lowercase())
            .unwrap_or_default();
        match self.destination_kind {
            AttemptDestinationKind::Host => Destination::Host {
                protocol: self.protocol.clone(),
                name,
                port: self.port,
            },
            AttemptDestinationKind::DnsName => Destination::DnsName { name },
        }
    }
}

/// At most this many admitted attempt records per Host/DnsName row.
pub(crate) const MAX_RETAINED_ATTEMPTS_PER_ROW: usize = 64;

/// One row's bounded attempt history.
#[derive(Clone, Debug, Default)]
pub(crate) struct AttemptHistoryRow {
    pub(crate) records: Vec<AttemptRecord>,
    /// Set when the 65th admitted attempt arrived; growth stops, never evicts.
    pub(crate) overflow: bool,
}

/// Bounded per-admitted-row attempt history. Keys only admitted `RowId`s; rebuilt
/// empty by `resume`.
#[derive(Clone, Debug, Default)]
pub(crate) struct AttemptHistoryStore {
    pub(crate) rows: HashMap<RowId, AttemptHistoryRow>,
}

impl AttemptHistoryStore {
    pub(crate) fn new() -> Self {
        Self {
            rows: HashMap::new(),
        }
    }

    /// Append one admitted record after the raw row commit. Returns the appended
    /// record's ordinal; on the 65th admitted attempt sets `overflow` and stops
    /// growing (the record is still admitted — only the bounded history stops).
    pub(crate) fn append(&mut self, id: &RowId, record: AttemptRecord) -> Ordinal {
        counters::ATTEMPT_HISTORY_WRITES.bump();
        let ordinal = record.ordinal;
        let row = self.rows.entry(id.clone()).or_insert_with(|| {
            counters::ATTEMPT_HISTORY_ALLOCATIONS.bump();
            AttemptHistoryRow::default()
        });
        if !row.overflow {
            if row.records.len() < MAX_RETAINED_ATTEMPTS_PER_ROW {
                counters::ATTEMPT_HISTORY_RETAINED_BYTES.add(record_retained_bytes(&record));
                row.records.push(record);
            } else {
                // The 65th admitted attempt overflows; never approximate.
                row.overflow = true;
            }
        }
        ordinal
    }

    pub(crate) fn get(&self, id: &RowId) -> Option<&AttemptHistoryRow> {
        self.rows.get(id)
    }
}

fn record_retained_bytes(record: &AttemptRecord) -> u64 {
    // A conservative accounting of the owned bytes this record retains: the
    // evidence name (when present) and the wire strings.
    let mut bytes = std::mem::size_of::<AttemptRecord>() as u64;
    bytes += record.layer.len() as u64;
    bytes += record.site.len() as u64;
    bytes += record.evidence.site.len() as u64;
    if let Some(name) = &record.evidence.name {
        bytes += name.name.len() as u64;
        bytes += name.source.len() as u64;
    }
    bytes
}

// ---------------------------------------------------------------------------
// Admission-bound presentation and carriers
// ---------------------------------------------------------------------------

/// Whether the witness and the raw row agree on one actionable destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OfferAuthority {
    pub(crate) witness: Option<Allowance>,
    pub(crate) raw: Option<Allowance>,
    /// `Some(D)` only if both `Ok(D)` equal and the offer succeeds.
    pub(crate) actionable: Option<Allowance>,
}

/// A transient affected-row presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PresentedRow {
    pub(crate) row: RefusalEntry,
    pub(crate) witness: AttemptEvidence,
    pub(crate) witness_ordinal: Ordinal,
    pub(crate) first_ordinal: Ordinal,
    pub(crate) raw_ordinal: Ordinal,
    pub(crate) lanes: LaneSet,
    pub(crate) authority: OfferAuthority,
    pub(crate) complete: Completeness,
}

/// One row's presentation for a surface at a revision.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // sparse overlay entry; boxing legacy rows would allocate per row
pub(crate) enum RowPresentation {
    /// Unaffected: exact raw row at this revision.
    #[allow(dead_code)]
    Legacy(RefusalEntry),
    /// Affected, selected > 0.
    Presented(Box<PresentedRow>),
    /// Affected, zero selected.
    Quiet {
        id: RowId,
        revision: Revision,
        reason: QuietReason,
    },
    /// Affected, cannot present honestly.
    Incomplete {
        id: RowId,
        revision: Revision,
        reason: IncompleteReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuietReason {
    AllExcluded,
    Cut,
    Ignored,
    Settled,
}

/// The pinned quiet precedence: Cut > Ignored > Settled > AllExcluded.
pub(crate) fn quiet_reason(cut: bool, ignored: bool, settled: bool) -> QuietReason {
    if cut {
        QuietReason::Cut
    } else if ignored {
        QuietReason::Ignored
    } else if settled {
        QuietReason::Settled
    } else {
        QuietReason::AllExcluded
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Completeness {
    Complete,
    Incomplete(IncompleteReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum IncompleteReason {
    MissingAttemptEvidence,
    AttemptHistoryOverflow,
    SomeRefusalsNotRetained,
    #[allow(dead_code)]
    UnreadUpdatesLost,
    NoLiveCheckpoint,
    UnknownDeliveryOutcome,
    FinalJournalOverflow,
}

impl IncompleteReason {
    /// The fixed phrase the user-visible incomplete notice carries.
    pub(crate) fn notice_reason(self) -> &'static str {
        match self {
            Self::NoLiveCheckpoint => "delivery history unavailable",
            Self::MissingAttemptEvidence => "attempt evidence unavailable",
            Self::AttemptHistoryOverflow => "attempt evidence exceeded retention bound",
            Self::SomeRefusalsNotRetained => "some refusals were not retained",
            Self::UnreadUpdatesLost => "some earlier refusal updates were not retained",
            Self::UnknownDeliveryOutcome => "delivery outcome unknown",
            Self::FinalJournalOverflow => "final delivery transitions exceeded retention bound",
        }
    }
}

/// The one notice line for an incomplete session. The SID is a validated
/// [`SessionId`]; the whole line passes through [`crate::one_line::text`].
pub(crate) fn incomplete_notice_text(sid: &SessionId, reason: IncompleteReason) -> String {
    let raw = format!(
        "==> Session {}: refusal announcements incomplete: {}; run `agent-vm access --session {}` to inspect retained refusals.",
        sid.as_str(),
        reason.notice_reason(),
        sid.as_str()
    );
    crate::one_line::text(&raw).to_string()
}

/// Why a recovery request could not continue exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum RecoveryProblem {
    LogOnly,
    MissingProgress,
    WrongOwner,
    FutureCursor,
    ExhaustedPosition,
    SourceGap,
    AmbiguousHandoff,
}

impl RecoveryProblem {
    #[allow(dead_code)]
    pub(crate) fn reason(self) -> IncompleteReason {
        match self {
            Self::LogOnly => IncompleteReason::NoLiveCheckpoint,
            Self::MissingProgress | Self::WrongOwner | Self::FutureCursor => {
                IncompleteReason::MissingAttemptEvidence
            }
            Self::ExhaustedPosition | Self::SourceGap => IncompleteReason::SomeRefusalsNotRetained,
            Self::AmbiguousHandoff => IncompleteReason::UnknownDeliveryOutcome,
        }
    }
}

/// One per-surface change published alongside (or, when active, without) a raw
/// update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RowChange {
    pub(crate) surface: Surface,
    pub(crate) id: RowId,
    pub(crate) view_gen: ViewGen,
    pub(crate) revision: Revision,
    pub(crate) epoch: Epoch,
    pub(crate) presentation: RowPresentation,
    pub(crate) coverage: LaneSet,
    pub(crate) provenance: (Option<Ordinal>, Completeness),
}

/// The typed ring payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EventPayload {
    /// One legacy raw update, 1:1 with a base ring item; affected rows ride along.
    Update {
        raw: Update,
        affected: Vec<RowChange>,
    },
    /// Only published while projection is active.
    #[allow(dead_code)]
    CutBatch {
        rev: Revision,
        epoch: Epoch,
        cut: CutId,
        changes: Vec<RowChange>,
        notice: Option<Completeness>,
    },
    #[allow(dead_code)]
    Withdraw {
        surface: Surface,
        rev: Revision,
        epoch: Epoch,
        changes: Vec<RowChange>,
    },
    /// One applied session ignore transition, raw-less and shared by all
    /// surfaces.
    IgnoreBatch {
        rev: Revision,
        epoch: Epoch,
        record_id: String,
        changes: Vec<RowChange>,
        notice: Option<Completeness>,
    },
}

/// One ring item with its monotone publish sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublishedEvent {
    pub(crate) pub_seq: PubSeq,
    pub(crate) payload: EventPayload,
}

/// Per-surface sparse snapshot overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SurfaceSnapshot {
    pub(crate) surface: Surface,
    pub(crate) view_gen: ViewGen,
    pub(crate) rows: HashMap<RowId, PresentedEntry>,
}

impl SurfaceSnapshot {
    pub(crate) fn new(surface: Surface) -> Self {
        Self {
            surface,
            view_gen: ViewGen(0),
            rows: HashMap::new(),
        }
    }
}

/// One sparse (non-`Legacy`) overlay entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PresentedEntry {
    pub(crate) presentation: RowPresentation,
    pub(crate) view_gen: ViewGen,
    pub(crate) cuts_epoch: Epoch,
    pub(crate) coverage: LaneSet,
    pub(crate) provenance: (Option<Ordinal>, Completeness),
}

/// The sparse overlay: mutable obligation book (lazy) plus the three surfaces.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct SparseOverlay {
    pub(crate) mutable: Option<Box<Book>>,
    pub(crate) surfaces: [SurfaceSnapshot; Surface::COUNT],
}

impl SparseOverlay {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self {
            mutable: None,
            surfaces: [
                SurfaceSnapshot::new(Surface::Hint),
                SurfaceSnapshot::new(Surface::Prompt),
                SurfaceSnapshot::new(Surface::Desktop),
            ],
        }
    }
}

/// A typed snapshot: one raw carrier plus per-surface sparse overlays.
#[derive(Clone, Debug)]
pub(crate) struct TypedSnapshot {
    pub(crate) raw: SessionSnapshot,
    pub(crate) rev: Revision,
    #[allow(dead_code)]
    pub(crate) epoch: Epoch,
    pub(crate) pub_seq: PubSeq,
    #[allow(dead_code)]
    pub(crate) complete: Completeness,
    pub(crate) surfaces: [SurfaceSnapshot; Surface::COUNT],
}

// ---------------------------------------------------------------------------
// Discharge state machine
// ---------------------------------------------------------------------------

/// Why an attempt is excluded from debt on a surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExcludeReason {
    Cut,
    Ignore,
    #[allow(dead_code)]
    Baseline,
}

/// Per-surface attempt state, keyed by `(RowId, Ordinal)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AttemptState {
    Excluded {
        reason: ExcludeReason,
    },
    Owed {
        wait: WaitDisposition,
    },
    Staged {
        op: OpGen,
        frame: FrameTag,
    },
    InFlight {
        op: OpGen,
        cut_pending: bool,
    },
    Delivered {
        op: OpGen,
        cut_pending: bool,
    },
    Answered {
        op: Option<OpGen>,
        scope: AllowanceScope,
        kind: AnswerKind,
    },
    Declined {
        reason: DeclinedReason,
    },
    Withdrawn {
        op: OpGen,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameTag {
    Queued,
    Reserved(FrameGen),
    Visible,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitDisposition {
    Immediate,
    AwaitingSignal { since: std::time::Instant },
    PromptQueued,
    Cutting { deadline: std::time::Instant },
    Visible { deadline: std::time::Instant },
}

impl WaitDisposition {
    /// The same rule as `coalesce::AttemptDisposition::deadline <= now` plus
    /// immediate mode; `PromptQueued` never promotes.
    pub(crate) fn postable(&self, now: std::time::Instant, cut_backstop: Duration) -> bool {
        match self {
            Self::Immediate => true,
            Self::PromptQueued => false,
            Self::AwaitingSignal { since } => now >= *since + cut_backstop,
            Self::Cutting { deadline } | Self::Visible { deadline } => now >= *deadline,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnswerKind {
    CountScoped,
    StopAskingNever,
    AlreadyAnswered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeclinedReason {
    NotGrantable,
    QueueFull,
    #[allow(dead_code)]
    Suppressed,
    Settling,
    InputClosed,
    #[allow(dead_code)]
    RetryGap,
}

/// The mutable obligation book. Lazy: `None` until the first mutable mark/cut.
///
/// Built incrementally in later steps; the shape is fixed by so the sparse
/// overlay and the final carrier can name it now.
#[derive(Clone, Debug, Default)]
pub(crate) struct Book {
    /// Per `(surface, row, ordinal)` attempt state.
    pub(crate) states: HashMap<(Surface, RowId, Ordinal), AttemptState>,
    /// Per-attempt lane, computed during seed from closed facts (never on an
    /// unmarked cold admission).
    pub(crate) lanes: HashMap<(Surface, RowId, Ordinal), LaneKey>,
    /// The retained wait disposition of every admitted attempt, kept beside its
    /// state so release transitions restore the exact wait even when the state
    /// is `Staged`/`InFlight`/`Delivered` (those variants carry no wait).
    pub(crate) waits: HashMap<(Surface, RowId, Ordinal), WaitDisposition>,
    /// Per-surface, per-row lane cut floors (Other never cut, stored typed).
    pub(crate) cut_floors: HashMap<(Surface, RowId), RowLaneFloors>,
    /// Session ignore floors per `(surface, row)`, kept separate from cuts so
    /// the pinned quiet precedence can tell them apart.
    pub(crate) ignore_floors: HashMap<(Surface, RowId), RowLaneFloors>,
    /// Staged/InFlight/Delivered attempts whose surviving operation has been
    /// ignored and must map to `Excluded { Ignore }` rather than return to debt.
    pub(crate) ignore_pending: HashSet<(Surface, RowId, Ordinal)>,
    /// Prompt Enter frames the writer accepted into its queue, before its write
    /// ack; their `Reserved` attempts are past the pre-Enter cancel boundary.
    enter_accepted: HashSet<(Surface, OpGen, FrameGen)>,
    /// `never`/`StopAsking` destination suppressions: a canonical-allowance set
    /// applied across surfaces/rows/future attempts, never an ordinal bound.
    /// `AlreadyAnswered` is a per-attempt `Answered { kind: AlreadyAnswered }`
    /// state (and the fence's `answered_locked`), never a separate ledger.
    #[allow(dead_code)]
    pub(crate) never: Vec<Allowance>,
    /// Next op/frame/view generation per surface.
    pub(crate) next_op: [u64; Surface::COUNT],
    pub(crate) next_frame: [u64; Surface::COUNT],
    #[allow(dead_code)]
    pub(crate) next_view: [u64; Surface::COUNT],
}

impl Book {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self {
            states: HashMap::new(),
            lanes: HashMap::new(),
            waits: HashMap::new(),
            cut_floors: HashMap::new(),
            ignore_floors: HashMap::new(),
            ignore_pending: HashSet::new(),
            enter_accepted: HashSet::new(),
            never: Vec::new(),
            next_op: [1, 1, 1],
            next_frame: [1, 1, 1],
            next_view: [0, 0, 0],
        }
    }

    /// Draw the next operation generation for one surface.
    pub(crate) fn next_op_gen(&mut self, surface: Surface) -> OpGen {
        let value = self.next_op[surface.index()];
        self.next_op[surface.index()] = value.saturating_add(1);
        OpGen(value)
    }

    /// Draw the next frame reservation generation for one surface.
    pub(crate) fn next_frame_gen(&mut self, surface: Surface) -> FrameGen {
        let value = self.next_frame[surface.index()];
        self.next_frame[surface.index()] = value.saturating_add(1);
        FrameGen(value)
    }

    /// Draw the next presentation generation for one surface.
    #[allow(dead_code)]
    pub(crate) fn next_view_gen(&mut self, surface: Surface) -> ViewGen {
        let value = self.next_view[surface.index()];
        self.next_view[surface.index()] = value.saturating_add(1);
        ViewGen(value)
    }

    /// Seed one surface's attempt states from admitted history rows.
    ///
    /// Ignored attempts become `Excluded { Ignore }`; everything else
    /// `Owed { Immediate }` (the surface default; Prompt/Desktop-specific waits
    /// are imported by the activation import, deferred here). Lane
    /// classification is computed once during seed — projection work, counted,
    /// never on an unmarked cold admission.
    #[allow(dead_code)]
    pub(crate) fn seed(&mut self, surface: Surface, rows: &[(RowId, &AttemptHistoryRow)]) {
        counters::PROJECTION_ENTER.bump();
        for (id, row) in rows {
            for record in &row.records {
                let lane = record.lane_key();
                let wait = WaitDisposition::Immediate;
                let state = if record.ignored {
                    AttemptState::Excluded {
                        reason: ExcludeReason::Ignore,
                    }
                } else {
                    AttemptState::Owed { wait }
                };
                self.lanes
                    .insert((surface, id.clone(), record.ordinal), lane);
                self.waits
                    .insert((surface, id.clone(), record.ordinal), wait);
                self.states
                    .insert((surface, id.clone(), record.ordinal), state);
            }
        }
    }

    /// The per-row current max admitted ordinal on one surface (admitted
    /// ordinals are contiguous, so this is the last ordinal present).
    #[allow(dead_code)]
    pub(crate) fn max_ordinal(&self, surface: Surface, id: &RowId) -> Option<Ordinal> {
        self.states
            .iter()
            .filter(|((s, row, _), _)| *s == surface && row == id)
            .map(|((_, _, ordinal), _)| *ordinal)
            .max()
    }

    /// Apply a name cut for one canonical domain on one surface.
    ///
    /// `floors` maps each matching row to its current max admitted ordinal
    /// (sampled by the owner at cut time). The cut is inclusive `<= floor`, the
    /// floor is `max`-merged and never moves back, and later attempts (ordinals
    /// `> floor`) survive.
    pub(crate) fn cut(
        &mut self,
        surface: Surface,
        floors: &HashMap<RowId, Ordinal>,
    ) -> Vec<CutChange> {
        counters::PROJECTION_ENTER.bump();
        counters::SELECTION_ENTER.bump();
        let mut affected: Vec<CutChange> = Vec::new();
        let mut invalidated_ops: Vec<OpGen> = Vec::new();
        let mut ordered_floors: Vec<(&RowId, &Ordinal)> = floors.iter().collect();
        ordered_floors.sort_by_key(|(id, _)| id.as_str());
        for (id, floor) in ordered_floors {
            let entry = self.cut_floors.entry((surface, id.clone())).or_default();
            entry.name = Some(match entry.name {
                Some(existing) => existing.max(*floor),
                None => *floor,
            });
            self.next_view[surface.index()] += 1;
            let view_gen = ViewGen(self.next_view[surface.index()]);
            // Transition matching Name-lane attempts `<= floor`. A row has one
            // canonical domain, so every Name-lane attempt matches.
            let ordinals: Vec<Ordinal> = self
                .states
                .keys()
                .filter(|(s, row, _)| *s == surface && row == id)
                .map(|(_, _, ordinal)| *ordinal)
                .collect();
            for ordinal in ordinals {
                if ordinal > *floor {
                    continue;
                }
                let Some(LaneKey::Name(_)) = self.lanes.get(&(surface, id.clone(), ordinal)) else {
                    continue;
                };
                if let Some(state) = self.states.get_mut(&(surface, id.clone(), ordinal)) {
                    match state {
                        AttemptState::Staged { op, .. } => {
                            invalidated_ops.push(*op);
                            *state = AttemptState::Excluded {
                                reason: ExcludeReason::Cut,
                            };
                        }
                        AttemptState::Owed { .. } | AttemptState::Declined { .. } => {
                            *state = AttemptState::Excluded {
                                reason: ExcludeReason::Cut,
                            };
                        }
                        AttemptState::InFlight { cut_pending, .. }
                        | AttemptState::Delivered { cut_pending, .. } => {
                            *cut_pending = true;
                        }
                        AttemptState::Answered { .. }
                        | AttemptState::Withdrawn { .. }
                        | AttemptState::Excluded { .. } => {}
                    }
                }
            }
            affected.push(CutChange {
                id: id.clone(),
                view_gen,
                floor: *floor,
            });
        }
        // Invalidate only the staged ops whose covered attempts intersect the
        // cut; their non-cut staged survivors are released back to `Owed`.
        invalidated_ops.sort();
        invalidated_ops.dedup();
        for op in invalidated_ops {
            self.release_op(surface, op);
        }
        affected
    }

    /// Fold one newly admitted attempt into the book (post-activation), for one
    /// surface. The attempt is `Excluded { Ignore }` when ignored, `Excluded {
    /// Cut }` when its Name-lane ordinal is at/below the surface's cut floor, and
    /// `Owed { Immediate }` otherwise.
    pub(crate) fn on_attempt(&mut self, surface: Surface, id: &RowId, record: &AttemptRecord) {
        counters::PROJECTION_ENTER.bump();
        if record.ordinal.get() as usize > MAX_RETAINED_ATTEMPTS_PER_ROW {
            return;
        }
        let lane = record.lane_key();
        let cut_floor = self
            .cut_floors
            .get(&(surface, id.clone()))
            .copied()
            .unwrap_or_default()
            .name;
        let cut_excluded = match (&lane, cut_floor) {
            (LaneKey::Name(_), Some(floor)) => record.ordinal <= floor,
            _ => false,
        };
        let ignore_floor = self
            .ignore_floors
            .get(&(surface, id.clone()))
            .and_then(|floors| floors.name);
        let ignore_floor_excluded = match (&lane, ignore_floor) {
            (LaneKey::Name(_), Some(floor)) => record.ordinal <= floor,
            _ => false,
        };
        let wait = WaitDisposition::Immediate;
        let state = if record.ignored || ignore_floor_excluded {
            AttemptState::Excluded {
                reason: ExcludeReason::Ignore,
            }
        } else if cut_excluded {
            AttemptState::Excluded {
                reason: ExcludeReason::Cut,
            }
        } else {
            AttemptState::Owed { wait }
        };
        if record.ignored && matches!(&lane, LaneKey::Name(_)) {
            let entry = self.ignore_floors.entry((surface, id.clone())).or_default();
            entry.name = Some(match entry.name {
                Some(existing) => existing.max(record.ordinal),
                None => record.ordinal,
            });
        }
        self.lanes
            .insert((surface, id.clone(), record.ordinal), lane);
        self.waits
            .insert((surface, id.clone(), record.ordinal), wait);
        self.states
            .insert((surface, id.clone(), record.ordinal), state);
    }

    /// The admitted ordinals on `(surface, row)` covered by a per-lane coverage.
    fn covered_ordinals(&self, surface: Surface, row: &RowId, coverage: &LaneSet) -> Vec<Ordinal> {
        let mut ordinals: Vec<Ordinal> = self
            .states
            .keys()
            .filter(|(s, r, o)| *s == surface && r == row && coverage.contains(*o))
            .map(|(_, _, o)| *o)
            .collect();
        ordinals.sort();
        ordinals
    }

    /// The admitted ordinals on `(surface, row)` covered by flat receipt ranges.
    fn covered_by_ranges(
        &self,
        surface: Surface,
        row: &RowId,
        ranges: &[OrdRange],
    ) -> Vec<Ordinal> {
        let mut ordinals: Vec<Ordinal> = self
            .states
            .keys()
            .filter(|(s, r, o)| {
                *s == surface && r == row && ranges.iter().any(|range| range.contains(*o))
            })
            .map(|(_, _, o)| *o)
            .collect();
        ordinals.sort();
        ordinals
    }

    /// Whether an ordinal is cut-excluded on this surface: a Name-lane attempt
    /// at/below the Name cut floor. `Other` is never cut.
    fn cut_excluded(
        &self,
        surface: Surface,
        row: &RowId,
        ordinal: Ordinal,
        floors: &RowLaneFloors,
    ) -> bool {
        match self.lanes.get(&(surface, row.clone(), ordinal)) {
            Some(LaneKey::Name(_)) => floors.name.is_some_and(|floor| ordinal <= floor),
            _ => false,
        }
    }

    /// Whether an ordinal is ignore-excluded on this surface: explicitly pending
    /// from a surviving operation, or a Name-lane attempt at/below the ignore
    /// floor. `Other` is never ignore-excluded.
    fn ignore_excluded(&self, surface: Surface, row: &RowId, ordinal: Ordinal) -> bool {
        let key = (surface, row.clone(), ordinal);
        if self.ignore_pending.contains(&key) {
            return true;
        }
        match self.lanes.get(&key) {
            Some(LaneKey::Name(_)) => self
                .ignore_floors
                .get(&(surface, row.clone()))
                .and_then(|floors| floors.name)
                .is_some_and(|floor| ordinal <= floor),
            _ => false,
        }
    }

    /// Return a released staged/in-flight attempt to debt, or keep it excluded
    /// when the ignore floor/pending flag covers it.
    fn settle_released_attempt(&mut self, surface: Surface, row: &RowId, ordinal: Ordinal) {
        let key = (surface, row.clone(), ordinal);
        let excluded = self.ignore_excluded(surface, row, ordinal);
        self.ignore_pending.remove(&key);
        if excluded {
            self.states.insert(
                key,
                AttemptState::Excluded {
                    reason: ExcludeReason::Ignore,
                },
            );
        } else {
            let wait = self
                .waits
                .get(&key)
                .copied()
                .unwrap_or(WaitDisposition::Immediate);
            self.states.insert(key, AttemptState::Owed { wait });
        }
    }

    /// Update only `Owed` attempts (and their retained wait) for the given
    /// admitted ordinals; never moves `Staged`/`InFlight`/terminal states.
    /// Returns how many attempts were updated.
    pub(crate) fn set_disposition(
        &mut self,
        surface: Surface,
        row: &RowId,
        ordinals: &[Ordinal],
        wait: WaitDisposition,
    ) -> usize {
        let mut updated = 0;
        for &ordinal in ordinals {
            let key = (surface, row.clone(), ordinal);
            if matches!(self.states.get(&key), Some(AttemptState::Owed { .. })) {
                self.waits.insert(key.clone(), wait);
                self.states.insert(key, AttemptState::Owed { wait });
                updated += 1;
            }
        }
        updated
    }

    /// Stage one covered set of attempts under an operation: requires
    /// every covered attempt currently `Owed`, transitions them to
    /// `Staged { op, frame }`, else returns `NotOwed` and changes nothing.
    pub(crate) fn stage(
        &mut self,
        surface: Surface,
        row: &RowId,
        op: OpGen,
        coverage: &LaneSet,
        frame: FrameTag,
    ) -> StageOutcome {
        let ordinals = self.covered_ordinals(surface, row, coverage);
        let all_owed = ordinals.iter().all(|ordinal| {
            matches!(
                self.states.get(&(surface, row.clone(), *ordinal)),
                Some(AttemptState::Owed { .. })
            )
        });
        if !all_owed {
            return StageOutcome::NotOwed;
        }
        for ordinal in ordinals {
            self.states.insert(
                (surface, row.clone(), ordinal),
                AttemptState::Staged { op, frame },
            );
        }
        StageOutcome::Staged
    }

    /// Stage only `added_coverage` attempts not already `Staged { op,.. }` for a
    /// redraw: shared visible coverage is never restaged; those `Owed`
    /// become `Staged { op, frame: Reserved(fg) }`.
    pub(crate) fn stage_redraw(
        &mut self,
        surface: Surface,
        row: &RowId,
        op: OpGen,
        fg: FrameGen,
        added_coverage: &LaneSet,
    ) {
        for ordinal in self.covered_ordinals(surface, row, added_coverage) {
            let key = (surface, row.clone(), ordinal);
            match self.states.get(&key) {
                Some(AttemptState::Staged { op: existing, .. }) if *existing == op => {
                    // Already staged for this op; never restage shared coverage.
                }
                Some(AttemptState::Owed { .. }) => {
                    self.states.insert(
                        key,
                        AttemptState::Staged {
                            op,
                            frame: FrameTag::Reserved(fg),
                        },
                    );
                }
                _ => { /* terminal / other op untouched */ }
            }
        }
    }

    /// Promote `Staged { op, frame: Reserved(fg) }` to `Visible` when the writer
    /// accepts the question's first frame ( `frame_written`).
    pub(crate) fn frame_written(&mut self, surface: Surface, op: OpGen, fg: FrameGen) -> usize {
        let keys: Vec<(RowId, Ordinal)> = self
            .states
            .iter()
            .filter(|((s, _, _), state)| {
                *s == surface
                    && matches!(
                     state,
                     AttemptState::Staged {
                     op: o,
                     frame: FrameTag::Reserved(f)
                     } if *o == op && *f == fg
                    )
            })
            .map(|((_, row, ordinal), _)| (row.clone(), *ordinal))
            .collect();
        let written = keys.len();
        for (row, ordinal) in keys {
            self.states.insert(
                (surface, row, ordinal),
                AttemptState::Staged {
                    op,
                    frame: FrameTag::Visible,
                },
            );
        }
        self.enter_accepted
            .retain(|(s, o, f)| !(*s == surface && *o == op && *f == fg));
        written
    }

    /// Record that the writer accepted the Enter frame for `op` into its queue;
    /// from here the frame is past the pre-Enter cancel boundary even though the
    /// Book state stays `Reserved` until the write ack promotes it to `Visible`.
    pub(crate) fn mark_enter_accepted(&mut self, surface: Surface, op: OpGen, fg: FrameGen) {
        self.enter_accepted.insert((surface, op, fg));
    }

    fn enter_frame_accepted(&self, surface: Surface, op: OpGen, frame: FrameTag) -> bool {
        matches!(frame, FrameTag::Reserved(fg) if self.enter_accepted.contains(&(surface, op, fg)))
    }

    /// Whether this op still has any `Reserved(fg)` coverage in the Book (used by
    /// the first-frame gate to reject a frame whose attempts were cut meanwhile).
    pub(crate) fn has_reserved_frame(&self, surface: Surface, op: OpGen, fg: FrameGen) -> bool {
        self.states.iter().any(|((s, _, _), state)| {
            *s == surface
                && matches!(
                 state,
                 AttemptState::Staged {
                 op: o,
                 frame: FrameTag::Reserved(f)
                 } if *o == op && *f == fg
                )
        })
    }

    /// Transition `Staged { op, frame: Queued }` coverage for an op to
    /// `Reserved(fg)` when its waiting question becomes the shown one.
    pub(crate) fn reserve_queued(&mut self, surface: Surface, op: OpGen, fg: FrameGen) -> bool {
        let mut changed = false;
        for ((s, _, _), state) in self.states.iter_mut() {
            if *s == surface
                && matches!(
                 state,
                 AttemptState::Staged {
                 op: o,
                 frame: FrameTag::Queued
                 } if *o == op
                )
            {
                *state = AttemptState::Staged {
                    op,
                    frame: FrameTag::Reserved(fg),
                };
                changed = true;
            }
        }
        changed
    }

    /// Release `Staged { op, frame: Reserved(fg) }` attempts back to `Owed` with
    /// their preserved wait disposition; terminal and `Visible` states untouched.
    pub(crate) fn release_frame(&mut self, surface: Surface, op: OpGen, fg: FrameGen) {
        let released: Vec<(RowId, Ordinal)> = self
            .states
            .iter()
            .filter(|((s, _, _), state)| {
                *s == surface
                    && matches!(
                     state,
                     AttemptState::Staged {
                     op: o,
                     frame: FrameTag::Reserved(f)
                     } if *o == op && *f == fg
                    )
            })
            .map(|((_, row, ordinal), _)| (row.clone(), *ordinal))
            .collect();
        for (row, ordinal) in released {
            self.settle_released_attempt(surface, &row, ordinal);
        }
        self.enter_accepted
            .retain(|(s, o, f)| !(*s == surface && *o == op && *f == fg));
    }

    /// Release a staged op's remaining attempts (Queued/Reserved/Visible) back to
    /// `Owed` with their retained wait disposition, preserving terminals. Used on
    /// question close/withdraw without answer, stale handoff, spawn failure and
    /// partial-op cancel.
    pub(crate) fn release_op(&mut self, surface: Surface, op: OpGen) {
        self.enter_accepted
            .retain(|(s, o, _)| !(*s == surface && *o == op));
        let released: Vec<(RowId, Ordinal)> = self
            .states
            .iter()
            .filter(|((s, _, _), state)| {
                *s == surface && matches!(state, AttemptState::Staged { op: o,.. } if *o == op)
            })
            .map(|((_, row, ordinal), _)| (row.clone(), *ordinal))
            .collect();
        for (row, ordinal) in released {
            self.settle_released_attempt(surface, &row, ordinal);
        }
    }

    /// Cut invalidation: release only an op's non-cut staged survivors to `Owed`.
    /// The matched attempts were already `Excluded { Cut }` by [`Self::cut`], so
    /// they are not `Staged` anymore and this is exactly [`Self::release_op`].
    #[allow(dead_code)]
    pub(crate) fn invalidate_op(&mut self, surface: Surface, op: OpGen) {
        self.release_op(surface, op);
    }

    /// The linearization point against cuts and duplicate handoff.
    ///
    /// Requires every attempt covered by the handed-off coverage still
    /// `Staged { op, frame: Visible }`. Returns `Committed { op, coverage }` once
    /// (single-use); `Stale` when any covered attempt was cut/excluded/settled
    /// meanwhile; `NotStaged` when a covered attempt is still queued/reserved or
    /// the op no longer owns the coverage; `AlreadyCommitted` on a second call.
    pub(crate) fn try_begin_handoff(
        &mut self,
        surface: Surface,
        row: &RowId,
        op: OpGen,
        coverage: &LaneSet,
    ) -> HandoffOutcome {
        let ordinals = self.covered_ordinals(surface, row, coverage);
        if ordinals.is_empty() {
            return HandoffOutcome::NotStaged;
        }
        let mut already_committed = false;
        let mut not_visible = false;
        for ordinal in &ordinals {
            match self.states.get(&(surface, row.clone(), *ordinal)) {
                Some(AttemptState::Staged {
                    op: o,
                    frame: FrameTag::Visible,
                }) if *o == op => {}
                Some(AttemptState::Staged {
                    op: o,
                    frame: FrameTag::Queued | FrameTag::Reserved(_),
                }) if *o == op => not_visible = true,
                Some(AttemptState::InFlight { op: o, .. })
                | Some(AttemptState::Delivered { op: o, .. })
                    if *o == op =>
                {
                    already_committed = true;
                }
                Some(AttemptState::Answered { op: Some(o), .. }) if *o == op => {
                    already_committed = true;
                }
                _ => return HandoffOutcome::Stale,
            }
        }
        if already_committed {
            return HandoffOutcome::AlreadyCommitted;
        }
        if not_visible {
            return HandoffOutcome::NotStaged;
        }
        for ordinal in ordinals {
            self.states.insert(
                (surface, row.clone(), ordinal),
                AttemptState::InFlight {
                    op,
                    cut_pending: false,
                },
            );
        }
        HandoffOutcome::Committed {
            op,
            coverage: coverage.clone(),
        }
    }

    /// Atomic multi-row Desktop handoff: require every covered attempt on every
    /// row to be `Staged { op, Visible }`, then commit all rows in one step. No
    /// row changes state unless all rows are ready.
    pub(crate) fn try_begin_handoff_rows(
        &mut self,
        surface: Surface,
        op: OpGen,
        rows: &[(RowId, LaneSet)],
    ) -> bool {
        let mut commit = Vec::with_capacity(rows.len());
        for (row, coverage) in rows {
            let ordinals = self.covered_ordinals(surface, row, coverage);
            if ordinals.is_empty() {
                return false;
            }
            for ordinal in &ordinals {
                match self.states.get(&(surface, row.clone(), *ordinal)) {
                    Some(AttemptState::Staged {
                        op: staged_op,
                        frame: FrameTag::Visible,
                    }) if *staged_op == op => {}
                    _ => return false,
                }
            }
            commit.push((row.clone(), ordinals));
        }
        for (row, ordinals) in commit {
            for ordinal in ordinals {
                self.states.insert(
                    (surface, row.clone(), ordinal),
                    AttemptState::InFlight {
                        op,
                        cut_pending: false,
                    },
                );
            }
        }
        true
    }

    /// Prompt answer commit: `try_begin_handoff` on the handed-off
    /// coverage, then — only if committed — transition covered attempts to
    /// `Answered { op: Some(op), scope, kind }` in the same critical section.
    /// `Stale` releases the op. No raw/offer recheck happens here.
    pub(crate) fn commit_answer(
        &mut self,
        surface: Surface,
        row: &RowId,
        op: OpGen,
        coverage: &LaneSet,
        scope: AllowanceScope,
        kind: AnswerKind,
    ) -> AnswerCommitOutcome {
        match self.try_begin_handoff(surface, row, op, coverage) {
            HandoffOutcome::Committed { op, .. } => {
                for ordinal in self.covered_ordinals(surface, row, coverage) {
                    self.states.insert(
                        (surface, row.clone(), ordinal),
                        AttemptState::Answered {
                            op: Some(op),
                            scope,
                            kind,
                        },
                    );
                }
                AnswerCommitOutcome::Committed
            }
            HandoffOutcome::Stale => {
                self.release_op(surface, op);
                AnswerCommitOutcome::Stale
            }
            HandoffOutcome::AlreadyCommitted => AnswerCommitOutcome::AlreadyCommitted,
            HandoffOutcome::NotStaged => AnswerCommitOutcome::NotStaged,
        }
    }

    /// Authoritative-answer fence: transition covered Prompt/Desktop attempts
    /// that are still live work to `Answered { kind: AlreadyAnswered }` so an
    /// affected handoff never stages/posts/grants again.
    pub(crate) fn mark_already_answered(&mut self, row: &RowId, ranges: &[OrdRange]) {
        for surface in [Surface::Prompt, Surface::Desktop] {
            for ordinal in self.covered_by_ranges(surface, row, ranges) {
                let key = (surface, row.clone(), ordinal);
                if matches!(
                    self.states.get(&key),
                    Some(AttemptState::Owed { .. })
                        | Some(AttemptState::Staged { .. })
                        | Some(AttemptState::InFlight { .. })
                ) {
                    self.states.insert(
                        key,
                        AttemptState::Answered {
                            op: None,
                            scope: AllowanceScope::Session,
                            kind: AnswerKind::AlreadyAnswered,
                        },
                    );
                }
            }
        }
    }

    /// Prompt-only decline receipt for exact coverage: Owed/Staged Prompt
    /// attempts become `Declined { reason }` (never discharges another surface).
    pub(crate) fn decline_coverage(
        &mut self,
        surface: Surface,
        row: &RowId,
        coverage: &LaneSet,
        reason: DeclinedReason,
    ) {
        for ordinal in self.covered_ordinals(surface, row, coverage) {
            let key = (surface, row.clone(), ordinal);
            if matches!(
                self.states.get(&key),
                Some(AttemptState::Owed { .. }) | Some(AttemptState::Staged { .. })
            ) {
                counters::SELECTION_ENTER.bump();
                self.states.insert(key, AttemptState::Declined { reason });
            }
        }
    }

    /// Settle the exact covered attempts cross-surface on a committed answer
    /// (Prompt answer terminal effect): still-Owed attempts become `Answered`.
    /// Already-cut/excluded/terminal attempts keep their state.
    pub(crate) fn settle_answer_cross_surface(
        &mut self,
        surface: Surface,
        row: &RowId,
        coverage: &LaneSet,
        op: Option<OpGen>,
        scope: AllowanceScope,
        kind: AnswerKind,
    ) {
        for ordinal in self.covered_ordinals(surface, row, coverage) {
            let key = (surface, row.clone(), ordinal);
            if matches!(self.states.get(&key), Some(AttemptState::Owed { .. })) {
                counters::SELECTION_ENTER.bump();
                self.states
                    .insert(key, AttemptState::Answered { op, scope, kind });
            }
        }
    }

    /// Matching Post ack (`Posted { ok: true }`) settles the op's own committed
    /// `InFlight { op }` attempts inside the receipt's exact covered ordinals to
    /// `Delivered { op, cut_pending }`. Terminal states are untouched;
    /// `Owed`/`Staged` are never settled by an ack.
    pub(crate) fn settle_post_ack(
        &mut self,
        surface: Surface,
        row: &RowId,
        op: OpGen,
        coverage: &LaneSet,
    ) {
        for ordinal in self.covered_ordinals(surface, row, coverage) {
            let key = (surface, row.clone(), ordinal);
            if let Some(AttemptState::InFlight { op: o, cut_pending }) = self.states.get(&key)
                && *o == op
            {
                self.states.insert(
                    key,
                    AttemptState::Delivered {
                        op,
                        cut_pending: *cut_pending,
                    },
                );
            }
        }
    }

    /// Post failure/unknown outcome (`auth: notDetermined`, `deny`, child loss,
    /// write error/EOF/timeout/bad seq) settles nothing permanently: each
    /// covered `InFlight { op }` attempt becomes `Excluded { Cut }` when
    /// `cut_pending`/at-or-below the cut floor, else `Owed` with its preserved
    /// wait disposition (postable) for retry. Terminals stay terminal.
    pub(crate) fn release_post_failure(
        &mut self,
        surface: Surface,
        row: &RowId,
        op: OpGen,
        coverage: &LaneSet,
    ) {
        let floors = self
            .cut_floors
            .get(&(surface, row.clone()))
            .copied()
            .unwrap_or_default();
        for ordinal in self.covered_ordinals(surface, row, coverage) {
            let key = (surface, row.clone(), ordinal);
            if let Some(AttemptState::InFlight { op: o, cut_pending }) = self.states.get(&key)
                && *o == op
            {
                let cut_excluded =
                    *cut_pending || self.cut_excluded(surface, row, ordinal, &floors);
                let ignore_excluded = self.ignore_excluded(surface, row, ordinal);
                if cut_excluded {
                    self.ignore_pending.remove(&key);
                    self.states.insert(
                        key,
                        AttemptState::Excluded {
                            reason: ExcludeReason::Cut,
                        },
                    );
                } else if ignore_excluded {
                    self.settle_released_attempt(surface, row, ordinal);
                } else {
                    let wait = self
                        .waits
                        .get(&key)
                        .copied()
                        .unwrap_or(WaitDisposition::Immediate);
                    self.states.insert(key, AttemptState::Owed { wait });
                }
            }
        }
    }

    /// Prompt-only withdrawal: covered Prompt `Staged` attempts become
    /// `Withdrawn { op }` (or `Excluded { Ignore }` when ignore-excluded);
    /// uncovered `Staged { op }` survivors are released to `Owed`; Desktop
    /// pending waits intersecting the coverage promote to `Immediate` fallback.
    /// No `Answered`/`never`/grant/hint claim is emitted.
    pub(crate) fn withdraw_prompt(&mut self, row: &RowId, op: OpGen, coverage: &LaneSet) {
        for ordinal in self.covered_ordinals(Surface::Prompt, row, coverage) {
            let key = (Surface::Prompt, row.clone(), ordinal);
            if matches!(self.states.get(&key), Some(AttemptState::Staged { .. })) {
                if self.ignore_excluded(Surface::Prompt, row, ordinal) {
                    self.settle_released_attempt(Surface::Prompt, row, ordinal);
                } else {
                    self.states.insert(key, AttemptState::Withdrawn { op });
                }
            }
        }
        self.release_op(Surface::Prompt, op);
        for ordinal in self.covered_ordinals(Surface::Desktop, row, coverage) {
            let key = (Surface::Desktop, row.clone(), ordinal);
            if matches!(self.states.get(&key), Some(AttemptState::Owed { .. })) {
                self.waits.insert(key.clone(), WaitDisposition::Immediate);
                self.states.insert(
                    key,
                    AttemptState::Owed {
                        wait: WaitDisposition::Immediate,
                    },
                );
            }
        }
    }

    /// Apply session ignore floors to one surface for one canonical name.
    ///
    /// `floors` maps every matching row to its sampled max admitted ordinal.
    /// Surface-aware: Prompt `Staged { frame: Visible }` is question-frame
    /// accepted, not Enter accepted, so it stays `Staged` with `ignore_pending`
    /// for the relay's pre-Enter decision; Desktop `Staged { frame: Visible }` is
    /// pre-handoff and cancellable. Operations are invalidated only when they
    /// retain no unnamed staged attempt; mixed operations stay alive and
    /// recompose their unnamed survivors.
    pub(crate) fn apply_ignore_floors(
        &mut self,
        surface: Surface,
        floors: &HashMap<RowId, Ordinal>,
        named_canonical: &CanonicalHostname,
    ) -> Vec<CutChange> {
        counters::PROJECTION_ENTER.bump();
        counters::SELECTION_ENTER.bump();
        let mut ordered_floors: Vec<(&RowId, &Ordinal)> = floors.iter().collect();
        ordered_floors.sort_by_key(|(id, _)| id.as_str());
        let mut affected = Vec::new();
        let mut candidate_ops: Vec<OpGen> = Vec::new();
        for (id, floor) in ordered_floors {
            let entry = self.ignore_floors.entry((surface, id.clone())).or_default();
            entry.name = Some(match entry.name {
                Some(existing) => existing.max(*floor),
                None => *floor,
            });
            self.next_view[surface.index()] += 1;
            let view_gen = ViewGen(self.next_view[surface.index()]);
            let ordinals: Vec<Ordinal> = self
                .states
                .keys()
                .filter(|(s, row, _)| *s == surface && row == id)
                .map(|(_, _, ordinal)| *ordinal)
                .collect();
            for ordinal in ordinals {
                if ordinal > *floor {
                    continue;
                }
                let key = (surface, id.clone(), ordinal);
                let matches_name = matches!(
                    self.lanes.get(&key),
                    Some(LaneKey::Name(name)) if name == named_canonical
                );
                if !matches_name {
                    continue;
                }
                match self.states.get(&key).cloned() {
                    Some(AttemptState::Owed { .. }) | Some(AttemptState::Declined { .. }) => {
                        self.ignore_pending.remove(&key);
                        self.states.insert(
                            key,
                            AttemptState::Excluded {
                                reason: ExcludeReason::Ignore,
                            },
                        );
                    }
                    Some(AttemptState::Staged { op, frame }) => {
                        let keep = surface == Surface::Prompt
                            && (frame == FrameTag::Visible
                                || self.enter_frame_accepted(surface, op, frame));
                        if keep {
                            self.ignore_pending.insert(key);
                        } else {
                            self.ignore_pending.remove(&key);
                            self.states.insert(
                                key,
                                AttemptState::Excluded {
                                    reason: ExcludeReason::Ignore,
                                },
                            );
                            candidate_ops.push(op);
                        }
                    }
                    Some(AttemptState::InFlight { .. }) | Some(AttemptState::Delivered { .. }) => {
                        self.ignore_pending.insert(key);
                    }
                    Some(AttemptState::Answered { .. })
                    | Some(AttemptState::Withdrawn { .. })
                    | Some(AttemptState::Excluded { .. })
                    | None => {}
                }
            }
            affected.push(CutChange {
                id: id.clone(),
                view_gen,
                floor: *floor,
            });
        }
        candidate_ops.sort();
        candidate_ops.dedup();
        for op in candidate_ops {
            let has_surviving_staged = self.states.iter().any(|((s, row, ordinal), state)| {
                *s == surface
                    && matches!(state, AttemptState::Staged { op: o, .. } if *o == op)
                    && (!self.ignore_excluded(surface, row, *ordinal)
                        || self
                            .ignore_pending
                            .contains(&(surface, row.clone(), *ordinal)))
            });
            if !has_surviving_staged {
                self.release_op(surface, op);
            }
        }
        affected
    }

    /// Prompt pre-Enter ignore cancel: covered Prompt staged attempts become
    /// `Excluded { Ignore }` (never `Withdrawn`/`Owed`), then the floor-aware
    /// release returns non-excluded survivors to `Owed`. No withdrawal receipt is
    /// recorded by the caller.
    pub(crate) fn release_ignored_prompt(&mut self, row: &str, op: OpGen, coverage: &LaneSet) {
        let row = &row.to_owned();
        for ordinal in self.covered_ordinals(Surface::Prompt, row, coverage) {
            let key = (Surface::Prompt, row.clone(), ordinal);
            if matches!(self.states.get(&key), Some(AttemptState::Staged { .. })) {
                self.ignore_pending.remove(&key);
                self.states.insert(
                    key,
                    AttemptState::Excluded {
                        reason: ExcludeReason::Ignore,
                    },
                );
            }
        }
        self.release_op(Surface::Prompt, op);
    }

    /// Whether every Prompt attempt staged by `op` on `row` is named by the
    /// ignore floor/pending flag or already `Excluded { Ignore }`, with at least
    /// one staged attempt and no unnamed staged attempt remaining.
    pub(crate) fn prompt_op_solely_ignored(&self, row: &str, op: OpGen) -> bool {
        let row = row.to_owned();
        for ((s, r, ordinal), state) in &self.states {
            if *s != Surface::Prompt || r != &row {
                continue;
            }
            if matches!(state, AttemptState::Staged { op: o, .. } if *o == op)
                && !self.ignore_excluded(Surface::Prompt, &row, *ordinal)
            {
                return false;
            }
        }
        true
    }

    /// Remaining unnamed staged coverage for one Prompt op on a row, if any.
    pub(crate) fn prompt_op_remaining_coverage(&self, row: &str, op: OpGen) -> Option<LaneSet> {
        let row = row.to_owned();
        let mut lanes = LaneSet::default();
        let mut any = false;
        for ((s, r, ordinal), state) in &self.states {
            if *s != Surface::Prompt || r != &row {
                continue;
            }
            if matches!(state, AttemptState::Staged { op: o, .. } if *o == op)
                && !self.ignore_excluded(Surface::Prompt, &row, *ordinal)
            {
                any = true;
                match self.lanes.get(&(Surface::Prompt, row.clone(), *ordinal)) {
                    Some(LaneKey::Name(_)) => lanes.name.union_interval(*ordinal, *ordinal),
                    _ => lanes.other.union_interval(*ordinal, *ordinal),
                }
            }
        }
        any.then_some(lanes)
    }

    /// Whether the row has an ignore floor on this surface.
    pub(crate) fn has_ignore_floor(&self, surface: Surface, row: &RowId) -> bool {
        self.ignore_floors
            .get(&(surface, row.clone()))
            .is_some_and(|floors| floors.name.is_some())
    }

    /// Record a `never`/`StopAsking` destination suppression (deduped). Applied
    /// across surfaces/rows/future attempts, never an ordinal bound.
    pub(crate) fn suppress_destination(&mut self, destination: Allowance) {
        if !self.never.contains(&destination) {
            self.never.push(destination);
        }
    }

    /// The selected postable `Owed` attempts for recomposition: `(ordinal, lane)`
    /// ascending, only attempts whose retained wait is postable now. Selection
    /// is the owner's under the live lock; consumers never recompute it.
    pub(crate) fn selected_owed(
        &self,
        surface: Surface,
        row: &RowId,
        now: std::time::Instant,
        backstop: Duration,
    ) -> Vec<(Ordinal, LaneKey)> {
        counters::SELECTION_ENTER.bump();
        let mut selected: Vec<(Ordinal, LaneKey)> = self
            .states
            .iter()
            .filter(|((s, r, _), state)| {
                *s == surface
                    && r == row
                    && matches!(state, AttemptState::Owed { wait } if wait.postable(now, backstop))
            })
            .map(|((_, _, ordinal), _)| {
                let lane = self
                    .lanes
                    .get(&(surface, row.clone(), *ordinal))
                    .cloned()
                    .unwrap_or(LaneKey::Other);
                (*ordinal, lane)
            })
            .collect();
        selected.sort_by_key(|(ordinal, _)| *ordinal);
        selected
    }

    /// Whether the book holds no non-`Excluded` work for a row (post-receipt
    /// quiet detection): every attempt is `Excluded`/`Answered`/`Delivered`/
    /// `Withdrawn`/`Declined`.
    #[allow(dead_code)]
    pub(crate) fn row_is_quiet(&self, surface: Surface, row: &RowId) -> bool {
        !self.states.iter().any(|((s, r, _), state)| match state {
            AttemptState::Owed { .. }
            | AttemptState::Staged { .. }
            | AttemptState::InFlight { .. } => *s == surface && r == row,
            _ => false,
        })
    }

    /// Every admitted ordinal on `(surface, row)`, ascending.
    fn row_ordinals(&self, surface: Surface, row: &RowId) -> Vec<Ordinal> {
        let mut ordinals: Vec<Ordinal> = self
            .states
            .keys()
            .filter(|(s, r, _)| *s == surface && r == row)
            .map(|(_, _, o)| *o)
            .collect();
        ordinals.sort();
        ordinals
    }

    /// Import one surface's exact cold ledger onto the seeded book under the live
    /// lock ( activation): only subscription `baselines` become
    /// `Excluded { Baseline }`; observed-above-baseline stays debt; terminal
    /// receipts fold in pre-state; Prompt questions import as `Staged` in shown+
    /// waiting order; Desktop pending/notified/pending_op import with exact wait
    /// dispositions. Returns the ledger's typed overflow, if any.
    pub(crate) fn import_cold_ledger(
        &mut self,
        surface: Surface,
        ledger: &ColdLedger,
    ) -> Option<IncompleteReason> {
        // 1. Subscription baseline only: `Owed <= baseline` -> `Excluded{Baseline}`.
        for (id, baseline) in &ledger.baselines {
            for ordinal in self.row_ordinals(surface, id) {
                if ordinal <= *baseline {
                    let key = (surface, id.clone(), ordinal);
                    if matches!(self.states.get(&key), Some(AttemptState::Owed { .. })) {
                        counters::COLD_IMPORT_ATTEMPTS.bump();
                        self.states.insert(
                            key,
                            AttemptState::Excluded {
                                reason: ExcludeReason::Baseline,
                            },
                        );
                    }
                }
            }
        }
        // 2. Exact terminal receipts fold over Owed/Staged pre-states only.
        // Answers are terminal cross-surface (Prompt answer settles Desktop and
        // Prompt; AlreadyAnswered(D) only its Name(D) lane, never Other).
        for (id, receipts) in &ledger.rows {
            for receipt in &receipts.answered {
                let ColdReceiptKind::Answer {
                    scope,
                    answer,
                    destination,
                } = &receipt.kind
                else {
                    continue;
                };
                let already_answered_domain = match (answer, destination) {
                    (AnswerKind::AlreadyAnswered, Some(Allowance::Hostname(host))) => {
                        Some(host.clone().into_request_parts().0)
                    }
                    _ => None,
                };
                for target in [Surface::Prompt, Surface::Desktop] {
                    for ordinal in self.covered_by_ranges(target, id, &receipt.ranges) {
                        if let Some(domain) = &already_answered_domain {
                            let lane_matches = matches!(
                             self.lanes.get(&(target, id.clone(), ordinal)),
                             Some(LaneKey::Name(name)) if name == domain
                            );
                            if !lane_matches {
                                continue;
                            }
                        }
                        let key = (target, id.clone(), ordinal);
                        if matches!(
                            self.states.get(&key),
                            Some(AttemptState::Owed { .. }) | Some(AttemptState::Staged { .. })
                        ) {
                            counters::COLD_IMPORT_ATTEMPTS.bump();
                            self.states.insert(
                                key,
                                AttemptState::Answered {
                                    op: receipt.op,
                                    scope: *scope,
                                    kind: *answer,
                                },
                            );
                        }
                    }
                }
            }
            for receipt in &receipts.declined {
                let ColdReceiptKind::Declined { reason } = &receipt.kind else {
                    continue;
                };
                for ordinal in self.covered_by_ranges(surface, id, &receipt.ranges) {
                    let key = (surface, id.clone(), ordinal);
                    if matches!(
                        self.states.get(&key),
                        Some(AttemptState::Owed { .. }) | Some(AttemptState::Staged { .. })
                    ) {
                        counters::COLD_IMPORT_ATTEMPTS.bump();
                        self.states
                            .insert(key, AttemptState::Declined { reason: *reason });
                    }
                }
            }
            for ordinal in self.covered_by_ranges(surface, id, &receipts.withdrawn) {
                let key = (surface, id.clone(), ordinal);
                if matches!(
                    self.states.get(&key),
                    Some(AttemptState::Owed { .. }) | Some(AttemptState::Staged { .. })
                ) {
                    counters::COLD_IMPORT_ATTEMPTS.bump();
                    // The cold withdrawn receipt carries no op; the terminal
                    // identity only matters for matching, so a fixed sentinel is
                    // exact for the folded context.
                    self.states
                        .insert(key, AttemptState::Withdrawn { op: OpGen(0) });
                }
            }
        }
        // Destination-scoped receipts: only `never` suppresses globally;
        // AlreadyAnswered is handled per exact lane above; Prompt settling is
        // surface-local and kept in the ledger.
        for receipt in &ledger.destinations {
            if receipt.kind == DestinationReceiptKind::NeverSuppressed {
                self.suppress_destination(receipt.destination.clone());
            }
        }
        // 3. Live dispositions: Prompt shown+waiting questions and Desktop
        // pending/notified/pending_op, in recorded order.
        if let Some(prompt) = &ledger.prompt {
            for question in &prompt.questions {
                counters::COLD_IMPORT_QUESTIONS.bump();
                let frame = match question.state {
                    ColdQuestionState::Queued => FrameTag::Queued,
                    ColdQuestionState::Reserved(fg) => FrameTag::Reserved(fg),
                    ColdQuestionState::Visible => FrameTag::Visible,
                };
                for ordinal in self.covered_ordinals(surface, &question.row, &question.coverage) {
                    let key = (surface, question.row.clone(), ordinal);
                    if matches!(
                        self.states.get(&key),
                        Some(AttemptState::Owed { .. }) | Some(AttemptState::Staged { .. })
                    ) {
                        counters::COLD_IMPORT_ATTEMPTS.bump();
                        self.states.insert(
                            key,
                            AttemptState::Staged {
                                op: question.op,
                                frame,
                            },
                        );
                    }
                }
                if question.enter_accepted
                    && let ColdQuestionState::Reserved(fg) = question.state
                {
                    self.mark_enter_accepted(surface, question.op, fg);
                }
            }
        }
        if let Some(desktop) = &ledger.desktop {
            for (id, pending) in &desktop.pending {
                for (ordinal, attempt) in &pending.attempts {
                    let key = (surface, id.clone(), *ordinal);
                    if matches!(self.states.get(&key), Some(AttemptState::Owed { .. })) {
                        counters::COLD_IMPORT_ATTEMPTS.bump();
                        self.waits.insert(key.clone(), attempt.disposition);
                        self.states.insert(
                            key,
                            AttemptState::Owed {
                                wait: attempt.disposition,
                            },
                        );
                    }
                }
            }
            for (id, notified) in &desktop.notified {
                for ordinal in self.covered_ordinals(surface, id, &notified.delivered) {
                    let key = (surface, id.clone(), ordinal);
                    if !matches!(
                        self.states.get(&key),
                        Some(AttemptState::Answered { .. })
                            | Some(AttemptState::Withdrawn { .. })
                            | Some(AttemptState::Excluded { .. })
                            | Some(AttemptState::Declined { .. })
                    ) {
                        counters::COLD_IMPORT_ATTEMPTS.bump();
                        self.states.insert(
                            key,
                            AttemptState::Delivered {
                                op: notified.op.unwrap_or(OpGen(0)),
                                cut_pending: false,
                            },
                        );
                    }
                }
            }
            if let Some(post) = &desktop.pending_op {
                for row_coverage in &post.coverage {
                    for ordinal in
                        self.covered_ordinals(surface, &row_coverage.id, &row_coverage.lanes)
                    {
                        let key = (surface, row_coverage.id.clone(), ordinal);
                        if matches!(self.states.get(&key), Some(AttemptState::Owed { .. })) {
                            counters::COLD_IMPORT_ATTEMPTS.bump();
                            self.states.insert(
                                key,
                                AttemptState::InFlight {
                                    op: post.op,
                                    cut_pending: false,
                                },
                            );
                        }
                    }
                }
            }
            // Remaining notified coverage not delivered/in-flight is postable
            // owed debt ready to recompose (never promoted from queued waits).
            for (id, notified) in &desktop.notified {
                for ordinal in self.covered_ordinals(surface, id, &notified.coverage) {
                    let key = (surface, id.clone(), ordinal);
                    if matches!(self.states.get(&key), Some(AttemptState::Owed { .. })) {
                        self.waits.insert(key.clone(), WaitDisposition::Immediate);
                        self.states.insert(
                            key,
                            AttemptState::Owed {
                                wait: WaitDisposition::Immediate,
                            },
                        );
                    }
                }
            }
        }
        // 4. Completed post acks settle only covered InFlight/Delivered attempts
        // with the matching op (exact coverage/op, never ID/whole row).
        for (id, receipts) in &ledger.rows {
            for receipt in &receipts.post_acked {
                let Some(op) = receipt.op else {
                    continue;
                };
                for ordinal in self.covered_by_ranges(surface, id, &receipt.ranges) {
                    let key = (surface, id.clone(), ordinal);
                    let matches_op = match self.states.get(&key) {
                        Some(AttemptState::InFlight { op: current, .. })
                        | Some(AttemptState::Delivered { op: current, .. }) => *current == op,
                        _ => false,
                    };
                    if matches_op {
                        counters::COLD_IMPORT_ATTEMPTS.bump();
                        self.states.insert(
                            key,
                            AttemptState::Delivered {
                                op,
                                cut_pending: false,
                            },
                        );
                    }
                }
            }
        }
        ledger.overflow
    }

    /// The per-row lane cut floors for one surface, for the final carrier's
    /// explicit floors.
    #[allow(dead_code)]
    pub(crate) fn cut_floors(&self, surface: Surface) -> HashMap<RowId, RowLaneFloors> {
        self.cut_floors
            .iter()
            .filter(|((s, _), _)| *s == surface)
            .map(|((_, row), floors)| (row.clone(), *floors))
            .collect()
    }
}

/// One row's change from a cut: its new presentation generation and floor.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct CutChange {
    pub(crate) id: RowId,
    pub(crate) view_gen: ViewGen,
    pub(crate) floor: Ordinal,
}

/// Explicit per-lane max cut ordinal at freeze; retained even when no
/// `cut_pending` bit is present.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RowLaneFloors {
    pub(crate) name: Option<Ordinal>,
    pub(crate) other: Option<Ordinal>,
}

/// The outcome of [`Book::stage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageOutcome {
    Staged,
    NotOwed,
}

/// The outcome of [`Book::try_begin_handoff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HandoffOutcome {
    Committed { op: OpGen, coverage: LaneSet },
    Stale,
    NotStaged,
    AlreadyCommitted,
}

/// The outcome of [`Book::commit_answer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnswerCommitOutcome {
    Committed,
    Stale,
    NotStaged,
    AlreadyCommitted,
}

// ---------------------------------------------------------------------------
// Owner-visible exact cold state and receipts
// ---------------------------------------------------------------------------

/// One cold-receipt interval record: exact covered admitted ordinals plus the
/// op/kind that settled them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ColdIntervalReceipt {
    pub(crate) ranges: Vec<OrdRange>,
    pub(crate) op: Option<OpGen>,
    pub(crate) kind: ColdReceiptKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ColdReceiptKind {
    Answer {
        scope: AllowanceScope,
        answer: AnswerKind,
        destination: Option<Allowance>,
    },
    PostAcked {
        seq: u64,
        kind: OpKind,
        banner_id: String,
    },
    Declined {
        reason: DeclinedReason,
    },
}

/// One row's exact folded receipts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ColdRowReceipts {
    pub(crate) answered: Vec<ColdIntervalReceipt>,
    pub(crate) post_acked: Vec<ColdIntervalReceipt>,
    pub(crate) withdrawn: Vec<OrdRange>,
    pub(crate) declined: Vec<ColdIntervalReceipt>,
}

impl ColdRowReceipts {
    /// Whether an admitted ordinal is settled by any receipt/disposition.
    pub(crate) fn covers(&self, ordinal: Ordinal) -> bool {
        self.answered
            .iter()
            .chain(self.post_acked.iter())
            .chain(self.declined.iter())
            .any(|receipt| receipt.ranges.iter().any(|range| range.contains(ordinal)))
            || self.withdrawn.iter().any(|range| range.contains(ordinal))
    }

    /// The total number of `OrdRange` intervals across every receipt list.
    fn total_intervals(&self) -> usize {
        self.answered.iter().map(|r| r.ranges.len()).sum::<usize>()
            + self
                .post_acked
                .iter()
                .map(|r| r.ranges.len())
                .sum::<usize>()
            + self.withdrawn.len()
            + self.declined.iter().map(|r| r.ranges.len()).sum::<usize>()
    }
}

/// `Absent | Present { id } | Ambiguous` — banner presence, never coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ColdAckPresence {
    Absent,
    Present { id: String },
    Ambiguous,
}

/// One Prompt question's exact cold record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ColdQuestion {
    pub(crate) question_id: u64,
    pub(crate) op: OpGen,
    pub(crate) view_gen: ViewGen,
    pub(crate) row: RowId,
    pub(crate) coverage: LaneSet,
    pub(crate) state: ColdQuestionState,
    /// The writer accepted this question's Enter frame into its queue before
    /// the Book activated, so the import must preserve its pre-Enter boundary.
    pub(crate) enter_accepted: bool,
    pub(crate) deadline: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ColdQuestionState {
    Queued,
    Reserved(FrameGen),
    Visible,
}

/// The Prompt surface's cold dispositions (shown + waiting order, bounded).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ColdPromptState {
    pub(crate) questions: Vec<ColdQuestion>,
    pub(crate) suppressed: Vec<Allowance>,
    pub(crate) settling: Vec<Allowance>,
    pub(crate) overflowed: Vec<Allowance>,
    pub(crate) input_open: bool,
    pub(crate) cpr_answers: bool,
}

/// One Desktop pending attempt's cold wait disposition and lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ColdPendingAttempt {
    pub(crate) disposition: WaitDisposition,
    pub(crate) lane: LaneKey,
}

/// One Desktop pending row's exact coverage and per-attempt dispositions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ColdPendingRow {
    pub(crate) coverage: LaneSet,
    pub(crate) attempts: BTreeMap<Ordinal, ColdPendingAttempt>,
}

/// One Desktop notified row's exact coverage/delivered/op.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ColdNotifiedRow {
    pub(crate) coverage: LaneSet,
    pub(crate) delivered: LaneSet,
    pub(crate) alerted: bool,
    pub(crate) op: Option<OpGen>,
}

/// The Desktop op/banner in flight (one sent post).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ColdPost {
    pub(crate) op: OpGen,
    pub(crate) seq: u64,
    pub(crate) kind: OpKind,
    pub(crate) banner_id: String,
    pub(crate) coverage: Vec<RowCoverage>,
}

/// The Desktop surface's cold dispositions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ColdDesktopState {
    pub(crate) pending: HashMap<RowId, ColdPendingRow>,
    pub(crate) notified: HashMap<RowId, ColdNotifiedRow>,
    pub(crate) destinations: HashMap<RowId, Allowance>,
    pub(crate) acked: Option<ColdAckPresence>,
    pub(crate) pending_op: Option<ColdPost>,
    pub(crate) early_signals: HashMap<RowId, Vec<crate::notify::coalesce::PromptSignal>>,
    pub(crate) revision: u64,
    pub(crate) dirty: bool,
    pub(crate) last_post_at: Option<Instant>,
}

impl ColdDesktopState {
    pub(crate) fn new() -> Self {
        Self {
            pending: HashMap::new(),
            notified: HashMap::new(),
            destinations: HashMap::new(),
            acked: None,
            pending_op: None,
            early_signals: HashMap::new(),
            revision: 0,
            dirty: false,
            last_post_at: None,
        }
    }
}

/// The kind of a deduped destination receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DestinationReceiptKind {
    NeverSuppressed,
    AlreadyAnswered,
    PromptSettling,
}

/// One deduped destination receipt per surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ColdDestinationReceipt {
    pub(crate) kind: DestinationReceiptKind,
    pub(crate) destination: Allowance,
}

/// The owner-visible exact cold state one consumer registers at subscription
///. Consumer progress sharing, never a shadow obligation table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ColdLedger {
    pub(crate) surface: Surface,
    /// Subscription snapshot prefix only; immutable after install; seeds
    /// `Excluded { Baseline }` only.
    pub(crate) baselines: HashMap<RowId, Ordinal>,
    /// Highest admitted ordinal folded/observed; never baseline/discharge.
    pub(crate) observed: HashMap<RowId, Ordinal>,
    pub(crate) rows: HashMap<RowId, ColdRowReceipts>,
    pub(crate) destinations: Vec<ColdDestinationReceipt>,
    pub(crate) prompt: Option<ColdPromptState>,
    pub(crate) desktop: Option<ColdDesktopState>,
    pub(crate) overflow: Option<IncompleteReason>,
}

impl ColdLedger {
    pub(crate) fn new(surface: Surface) -> Self {
        let (prompt, desktop) = match surface {
            Surface::Prompt => (Some(ColdPromptState::default()), None),
            Surface::Desktop => (None, Some(ColdDesktopState::new())),
            Surface::Hint => (None, None),
        };
        Self {
            surface,
            baselines: HashMap::new(),
            observed: HashMap::new(),
            rows: HashMap::new(),
            destinations: Vec::new(),
            prompt,
            desktop,
            overflow: None,
        }
    }

    /// Install the immutable subscription baseline prefix (max-merged). Called
    /// only at subscription; later observation never extends it.
    pub(crate) fn install_baseline(&mut self, id: &RowId, ordinal: Ordinal) {
        counters::LEDGER_STATE_UPDATES.bump();
        self.baselines
            .entry(id.clone())
            .and_modify(|existing| *existing = (*existing).max(ordinal))
            .or_insert(ordinal);
    }

    /// Record the highest admitted ordinal observed/folded on this surface.
    /// Observation is never baseline and never discharge.
    pub(crate) fn observe(&mut self, id: &RowId, ordinal: Ordinal) {
        counters::LEDGER_STATE_UPDATES.bump();
        self.observed
            .entry(id.clone())
            .and_modify(|existing| *existing = (*existing).max(ordinal))
            .or_insert(ordinal);
    }

    /// Record an exact answer/count-scoped-deny receipt (lossless union, capped).
    pub(crate) fn record_answer(
        &mut self,
        id: &RowId,
        ranges: &[OrdRange],
        op: Option<OpGen>,
        scope: AllowanceScope,
        kind: AnswerKind,
        destination: Option<Allowance>,
    ) {
        counters::LEDGER_RECEIPTS.bump();
        counters::LEDGER_STATE_UPDATES.bump();
        let receipt = ColdIntervalReceipt {
            ranges: compact_ranges(ranges),
            op,
            kind: ColdReceiptKind::Answer {
                scope,
                answer: kind,
                destination,
            },
        };
        self.push_answered(id, receipt);
    }

    /// Record an exact completed-Post-ack receipt (lossless union, capped).
    pub(crate) fn record_post_acked(
        &mut self,
        id: &RowId,
        ranges: &[OrdRange],
        op: OpGen,
        seq: u64,
        kind: OpKind,
        banner_id: &str,
    ) {
        counters::LEDGER_RECEIPTS.bump();
        counters::LEDGER_STATE_UPDATES.bump();
        let receipt = ColdIntervalReceipt {
            ranges: compact_ranges(ranges),
            op: Some(op),
            kind: ColdReceiptKind::PostAcked {
                seq,
                kind,
                banner_id: banner_id.to_owned(),
            },
        };
        self.push_post_acked(id, receipt);
    }

    /// Record a Prompt-only withdrawal (lossless union, capped).
    pub(crate) fn record_withdrawn(&mut self, id: &RowId, ranges: &[OrdRange]) {
        counters::LEDGER_RECEIPTS.bump();
        counters::LEDGER_STATE_UPDATES.bump();
        let incoming = compact_ranges(ranges);
        let existing = self
            .rows
            .get(id)
            .map(|row| (row.withdrawn.clone(), row.total_intervals()));
        let (mut merged, total) = match existing {
            Some((ranges, total)) => (ranges, total),
            None => (Vec::new(), 0),
        };
        let old_len = merged.len();
        for range in &incoming {
            union_into(&mut merged, range.lo, range.hi);
        }
        let new_total = total - old_len + merged.len();
        if new_total > MAX_COLD_LEDGER_INTERVALS_PER_ROW {
            latch_overflow(&mut self.overflow);
            return;
        }
        let row = self.rows.entry(id.clone()).or_default();
        row.withdrawn = merged;
    }

    /// Record an exact Prompt decline receipt (lossless union, capped).
    pub(crate) fn record_declined(
        &mut self,
        id: &RowId,
        ranges: &[OrdRange],
        op: Option<OpGen>,
        reason: DeclinedReason,
    ) {
        counters::LEDGER_RECEIPTS.bump();
        counters::LEDGER_STATE_UPDATES.bump();
        let receipt = ColdIntervalReceipt {
            ranges: compact_ranges(ranges),
            op,
            kind: ColdReceiptKind::Declined { reason },
        };
        self.push_declined(id, receipt);
    }

    /// Record a deduped destination receipt (`never`/`AlreadyAnswered`/settling).
    pub(crate) fn record_destination(
        &mut self,
        kind: DestinationReceiptKind,
        destination: Allowance,
    ) {
        counters::LEDGER_RECEIPTS.bump();
        counters::LEDGER_STATE_UPDATES.bump();
        let receipt = ColdDestinationReceipt { kind, destination };
        // Dedup before the cap: repeating an existing destination is lossless
        // and must never latch overflow even when the table is full.
        if self.destinations.contains(&receipt) {
            return;
        }
        if self.destinations.len() >= MAX_COLD_LEDGER_DESTINATIONS {
            latch_overflow(&mut self.overflow);
            return;
        }
        self.destinations.push(receipt);
    }

    fn push_answered(&mut self, id: &RowId, receipt: ColdIntervalReceipt) {
        self.push_receipt(id, receipt, ReceiptList::Answered);
    }

    fn push_post_acked(&mut self, id: &RowId, receipt: ColdIntervalReceipt) {
        self.push_receipt(id, receipt, ReceiptList::PostAcked);
    }

    fn push_declined(&mut self, id: &RowId, receipt: ColdIntervalReceipt) {
        self.push_receipt(id, receipt, ReceiptList::Declined);
    }

    fn push_receipt(&mut self, id: &RowId, mut receipt: ColdIntervalReceipt, list: ReceiptList) {
        receipt.ranges = compact_ranges(&receipt.ranges);
        let existing = self.rows.get(id).map(|row| {
            let ranges = list.read(row).clone();
            (ranges, row.total_intervals())
        });
        let (old_ranges, total) = existing.unwrap_or((Vec::new(), 0));
        if let Some(existing_idx) = old_ranges
            .iter()
            .position(|existing| existing.kind == receipt.kind && existing.op == receipt.op)
        {
            let mut merged = old_ranges[existing_idx].ranges.clone();
            let old_receipt_len = merged.len();
            for range in &receipt.ranges {
                union_into(&mut merged, range.lo, range.hi);
            }
            let new_total = total - old_receipt_len + merged.len();
            if new_total > MAX_COLD_LEDGER_INTERVALS_PER_ROW {
                latch_overflow(&mut self.overflow);
                return;
            }
            let row = self.rows.entry(id.clone()).or_default();
            list.write(row)[existing_idx].ranges = merged;
            return;
        }
        if total + receipt.ranges.len() > MAX_COLD_LEDGER_INTERVALS_PER_ROW {
            latch_overflow(&mut self.overflow);
            return;
        }
        let row = self.rows.entry(id.clone()).or_default();
        list.write(row).push(receipt);
    }

    /// The receipts for one row, if any have been recorded.
    pub(crate) fn receipts(&self, id: &RowId) -> Option<&ColdRowReceipts> {
        self.rows.get(id)
    }
}

#[derive(Clone, Copy)]
enum ReceiptList {
    Answered,
    PostAcked,
    Declined,
}

impl ReceiptList {
    fn read(self, row: &ColdRowReceipts) -> &Vec<ColdIntervalReceipt> {
        match self {
            Self::Answered => &row.answered,
            Self::PostAcked => &row.post_acked,
            Self::Declined => &row.declined,
        }
    }

    fn write(self, row: &mut ColdRowReceipts) -> &mut Vec<ColdIntervalReceipt> {
        match self {
            Self::Answered => &mut row.answered,
            Self::PostAcked => &mut row.post_acked,
            Self::Declined => &mut row.declined,
        }
    }
}

/// Latch the typed cold-ledger overflow once; never approximate/evict.
fn latch_overflow(overflow: &mut Option<IncompleteReason>) {
    if overflow.is_none() {
        counters::LEDGER_OVERFLOW.bump();
        *overflow = Some(IncompleteReason::SomeRefusalsNotRetained);
    }
}

/// Compact a list of ranges into minimal sorted disjoint intervals, merging
/// overlapping/adjacent ones without filling holes ( lossless union).
fn compact_ranges(ranges: &[OrdRange]) -> Vec<OrdRange> {
    let mut coverage = LaneCoverage::default();
    for range in ranges {
        coverage.union_interval(range.lo, range.hi);
    }
    coverage.ranges
}

/// Merge one interval into a sorted disjoint interval list, never filling holes.
fn union_into(ranges: &mut Vec<OrdRange>, lo: Ordinal, hi: Ordinal) {
    if lo > hi {
        return;
    }
    let mut coverage = LaneCoverage {
        ranges: ranges.clone(),
    };
    coverage.union_interval(lo, hi);
    *ranges = coverage.ranges;
}

/// The selected owed set of a fixed-declaration affected row, derived without
/// entering `Book`: ignored/baseline attempts are excluded, receipt
/// settlements remove debt, only postable waits survive. `FIXED_DERIVATION` is
/// counted, never `projection_enter`/`selection_enter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FixedSelection {
    pub(crate) selected: Vec<Ordinal>,
    pub(crate) witness: Option<Ordinal>,
    pub(crate) quiet: QuietReason,
    pub(crate) incomplete: Option<IncompleteReason>,
}

pub(crate) fn fixed_selection(
    row: &AttemptHistoryRow,
    receipts: Option<&ColdRowReceipts>,
    baseline: Option<Ordinal>,
    row_has_ignore_floor: bool,
    wait_for: impl Fn(&AttemptRecord) -> Option<WaitDisposition>,
    now: Instant,
    backstop: Duration,
) -> FixedSelection {
    counters::FIXED_DERIVATION.bump();
    let mut selected = Vec::new();
    let mut any_settled = false;
    for record in &row.records {
        if record.ignored {
            continue;
        }
        if baseline.is_some_and(|b| record.ordinal <= b) {
            continue;
        }
        if receipts.is_some_and(|receipts| receipts.covers(record.ordinal)) {
            any_settled = true;
            continue;
        }
        // `None` means the surface's exact state does not owe this attempt
        // (queued/visible Prompt question, committed/staged/in-flight op, or
        // delivered context). `Some(wait)` selects it only when postable now.
        if wait_for(record).is_some_and(|wait| wait.postable(now, backstop)) {
            selected.push(record.ordinal);
        }
    }
    let witness = selected.last().copied();
    let row_has_retained_ignore = row_has_ignore_floor || row.records.iter().any(|r| r.ignored);
    let quiet = if selected.is_empty() {
        quiet_reason(false, row_has_retained_ignore, any_settled)
    } else {
        QuietReason::AllExcluded
    };
    let incomplete = if row.overflow {
        Some(IncompleteReason::AttemptHistoryOverflow)
    } else {
        None
    };
    FixedSelection {
        selected,
        witness,
        quiet,
        incomplete,
    }
}

// ---------------------------------------------------------------------------
// Hint phases, tickets and fence
// ---------------------------------------------------------------------------

/// The exact target of a pending hint ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HintTarget {
    pub(crate) row_id: Option<RowId>,
    pub(crate) row_ordinal: Option<Ordinal>,
    pub(crate) destination_text: Option<String>,
    pub(crate) canonical: Option<CanonicalHostname>,
    pub(crate) evidence: Option<AttemptEvidence>,
    pub(crate) eligibility: bool,
    pub(crate) source: HintSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HintSource {
    Admitted,
    Lost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HintTicket {
    pub(crate) generation: u64,
    pub(crate) epoch: Epoch,
    pub(crate) admission_rev: Revision,
    pub(crate) admission_pub_seq: PubSeq,
    pub(crate) target: HintTarget,
    pub(crate) covered_through: Ordinal,
    pub(crate) surface: Surface,
}

/// The facts one announced attempt supplies to the hint fence, before the fence
/// assigns the ticket's generation and ordering stamps. Built in
/// `ingest_refusal` from the decoded record and the committed (or rejected) row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HintAttempt {
    pub(crate) target: HintTarget,
    /// Exact covered row position (row-local); `Ordinal(0)` for a lost attempt
    /// with no admitted row.
    pub(crate) covered_through: Ordinal,
}

impl HintTarget {
    /// The canonical hostname this attempt's own facts are grantable to, if any
    /// (`Name` lane). `None` for `Other`-lane attempts (plain HTTP, platform
    /// layer, invalid spelling, address/credential destinations). Derived from
    /// the closed facts only, never the raw aggregate row.
    pub(crate) fn canonical_hostname(
        destination: &Destination,
        layer: &str,
        site: &str,
        name: Option<&GuestName>,
    ) -> Option<CanonicalHostname> {
        let attempt = GrantableAttempt {
            layer,
            kind: Kind::NetworkDenial,
            destination,
            site,
            evidence: name,
        };
        match grantable_attempt(&attempt) {
            Grantable::Allowance(Allowance::Hostname(hostname)) => {
                Some(hostname.into_request_parts().0)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // one hint phase per session; boxing the ticket would allocate on re-arm
pub(crate) enum HintPhase {
    /// No pending ticket; NOT spent.
    Available,
    /// One pending candidate.
    Owed(HintTicket),
    /// Ticket generation whose bytes were committed.
    Committed(u64),
    /// The Prompt question claimed the hint.
    Claimed,
}

impl HintPhase {
    /// Whether this phase has a pending ticket that `matches` excludes.
    pub(crate) fn targeted_by(&self, matches: &impl Fn(&HintTicket) -> bool) -> bool {
        matches!(self, HintPhase::Owed(ticket) if matches(ticket))
    }
}

/// The hint fence state, latched under live lock → hint fence.
#[derive(Clone, Debug)]
pub(crate) struct HintGateState {
    pub(crate) phase: HintPhase,
    pub(crate) gap_seq: u64,
    pub(crate) gap_seq_at_ticket: Option<u64>,
    pub(crate) later_announced: bool,
    pub(crate) later_lost: bool,
    pub(crate) overflow: bool,
    pub(crate) notice_sent: bool,
    /// Active-only bounded ingest-ordered candidates; empty on the cold path.
    pub(crate) candidates: std::collections::VecDeque<HintTicket>,
    /// Monotone ticket generation (starts at 1).
    pub(crate) next_generation: u64,
}

impl HintGateState {
    pub(crate) fn new() -> Self {
        Self {
            phase: HintPhase::Available,
            gap_seq: 0,
            gap_seq_at_ticket: None,
            later_announced: false,
            later_lost: false,
            overflow: false,
            notice_sent: false,
            candidates: std::collections::VecDeque::new(),
            next_generation: 1,
        }
    }

    /// Mirror the session gap serial on every observation.
    pub(crate) fn observe_gap(&mut self, gap_seq: u64) {
        self.gap_seq = gap_seq;
    }

    /// Record one non-ignored attempt under live lock → hint fence.
    ///
    /// `ticket` is `Some` for every non-ignored attempt: an admitted attempt
    /// (`target.row_id = Some`) or a lost/rejected one (`target.row_id = None`).
    /// `active` selects the cold single-ticket path or the bounded active queue.
    pub(crate) fn note_attempt(&mut self, ticket: Option<HintTicket>, active: bool, gap_seq: u64) {
        self.gap_seq = gap_seq;
        if !active {
            match &self.phase {
                HintPhase::Available => {
                    if let Some(ticket) = ticket {
                        self.gap_seq_at_ticket = Some(gap_seq);
                        self.phase = HintPhase::Owed(ticket);
                    }
                }
                HintPhase::Owed(_) => {
                    // A later non-ignored attempt after the pending ticket.
                    match &ticket {
                        Some(ticket) if ticket.target.row_id.is_some() => {
                            self.later_announced = true;
                        }
                        _ => self.later_lost = true,
                    }
                }
                HintPhase::Committed(_) | HintPhase::Claimed => {}
            }
        } else if let Some(ticket) = ticket {
            if self.candidates.len() >= MAX_PENDING_HINT_CANDIDATES {
                // The 65th candidate overflows: latch typed incomplete + notice,
                // never evicting older or silently skipping.
                self.overflow = true;
                self.notice_sent = true;
            } else {
                self.candidates.push_back(ticket.clone());
                if matches!(self.phase, HintPhase::Available) && !self.overflow {
                    // Once overflow (or an activation gap/suffix) latched an
                    // unknown earlier survivor, a later candidate is retained but
                    // never armed ahead of it.
                    self.phase = HintPhase::Owed(ticket);
                }
            }
        }
    }

    /// Apply the activation outcome table on the first mutable mark/cut.
    ///
    /// `targeted` is true when the activating mark/cut excludes the pending
    /// ticket's own row/ordinal.
    #[allow(dead_code)]
    pub(crate) fn activate(&mut self, targeted: bool) -> ActivationOutcome {
        match &self.phase {
            HintPhase::Available => {
                if self.gap_seq > 0 {
                    self.overflow = true;
                    self.notice_sent = true;
                    ActivationOutcome {
                        phase: HintPhase::Available,
                        incomplete: Some(IncompleteReason::SomeRefusalsNotRetained),
                        notice: true,
                    }
                } else {
                    ActivationOutcome {
                        phase: HintPhase::Available,
                        incomplete: None,
                        notice: false,
                    }
                }
            }
            HintPhase::Owed(ticket) => {
                let suffix_or_gap = self.later_announced || self.later_lost || self.gap_seq > 0;
                if !suffix_or_gap {
                    if targeted {
                        // The activating cut excludes `t`: cancel it, unspent.
                        ActivationOutcome {
                            phase: HintPhase::Available,
                            incomplete: None,
                            notice: false,
                        }
                    } else {
                        // Transfer the exact pending ticket as the armed candidate.
                        self.candidates.clear();
                        self.candidates.push_back(ticket.clone());
                        ActivationOutcome {
                            phase: HintPhase::Owed(ticket.clone()),
                            incomplete: None,
                            notice: false,
                        }
                    }
                } else {
                    // Any later announced/lost or any observed gap: report typed
                    // incomplete + once notice.
                    self.overflow = true;
                    self.notice_sent = true;
                    if targeted {
                        ActivationOutcome {
                            phase: HintPhase::Available,
                            incomplete: Some(IncompleteReason::SomeRefusalsNotRetained),
                            notice: true,
                        }
                    } else {
                        self.candidates.clear();
                        self.candidates.push_back(ticket.clone());
                        ActivationOutcome {
                            phase: HintPhase::Owed(ticket.clone()),
                            incomplete: Some(IncompleteReason::SomeRefusalsNotRetained),
                            notice: true,
                        }
                    }
                }
            }
            HintPhase::Committed(_) | HintPhase::Claimed => ActivationOutcome {
                phase: self.phase.clone(),
                incomplete: None,
                notice: false,
            },
        }
    }

    /// Commit a ticket generation's bytes. Terminal for that generation.
    pub(crate) fn commit(&mut self, generation: u64) {
        self.phase = HintPhase::Committed(generation);
    }

    /// The Prompt question claimed the hint. Terminal and spent.
    pub(crate) fn claim(&mut self) {
        self.phase = HintPhase::Claimed;
    }

    /// Invalidate candidates matched by `matches` (a cut). Re-arms the earliest
    /// surviving retained candidate; if none survive and overflow was latched an
    /// unknown earlier survivor may exist, so leave unarmed rather than guess.
    pub(crate) fn cut_matching(&mut self, matches: impl Fn(&HintTicket) -> bool) {
        self.candidates.retain(|ticket| !matches(ticket));
        if let HintPhase::Owed(armed) = &self.phase
            && matches(armed)
        {
            self.phase = match self.candidates.front() {
                Some(next) => HintPhase::Owed(next.clone()),
                None => HintPhase::Available,
            };
        }
    }

    /// The currently armed candidate generation, if any.
    pub(crate) fn armed_generation(&self) -> Option<u64> {
        match &self.phase {
            HintPhase::Owed(ticket) => Some(ticket.generation),
            _ => None,
        }
    }

    /// Whether `generation` is still the armed candidate (not committed, claimed,
    /// cut or cancelled). Used to reject stale permit/fire at writer handoff.
    pub(crate) fn is_armed_generation(&self, generation: u64) -> bool {
        matches!(&self.phase, HintPhase::Owed(ticket) if ticket.generation == generation)
    }

    /// Build the full ticket for one announced attempt (assigning generation and
    /// ordering stamps under the fence), note it, and return it.
    ///
    /// `active` selects the cold single-ticket path or the bounded active queue;
    /// the generation is drawn regardless, so a stale later fire is rejectable.
    pub(crate) fn note_announced(
        &mut self,
        attempt: HintAttempt,
        active: bool,
        gap_seq: u64,
        epoch: Epoch,
        admission_rev: Revision,
        admission_pub_seq: PubSeq,
    ) -> HintTicket {
        let generation = self.next_generation();
        let ticket = HintTicket {
            generation,
            epoch,
            admission_rev,
            admission_pub_seq,
            target: attempt.target,
            covered_through: attempt.covered_through,
            surface: Surface::Hint,
        };
        self.note_attempt(Some(ticket.clone()), active, gap_seq);
        ticket
    }

    /// Cancel an armed generation before its bytes were committed: return to
    /// `Available`, or re-arm the earliest surviving candidate. Returns the newly
    /// armed generation (if any). A committed/claimed generation is terminal and
    /// cannot be cancelled.
    #[allow(dead_code)]
    pub(crate) fn cancel(&mut self, generation: u64) -> Option<u64> {
        if let HintPhase::Owed(ticket) = &self.phase
            && ticket.generation == generation
        {
            self.candidates
                .retain(|ticket| ticket.generation != generation);
            self.phase = match self.candidates.front() {
                Some(next) => HintPhase::Owed(next.clone()),
                None => HintPhase::Available,
            };
        }
        self.armed_generation()
    }

    /// Draw the next ticket generation.
    pub(crate) fn next_generation(&mut self) -> u64 {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        generation
    }
}

impl Default for HintGateState {
    fn default() -> Self {
        Self::new()
    }
}

/// The result of applying the activation outcome table.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct ActivationOutcome {
    pub(crate) phase: HintPhase,
    pub(crate) incomplete: Option<IncompleteReason>,
    pub(crate) notice: bool,
}

/// Whether the first mutable mark/cut targets the pending hint ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum ActivationTarget {
    Targeted,
    Untargeted,
}

impl ActivationTarget {
    #[allow(dead_code)]
    pub(crate) fn is_targeted(self) -> bool {
        matches!(self, Self::Targeted)
    }
}

/// The hint fence: the state above behind its own lock, owned by `LiveRefusals`
/// and shared with the relay. Lock order is live lock → hint fence; dispatch
/// takes only the hint fence.
pub(crate) struct HintGate {
    state: std::sync::Mutex<HintGateState>,
    /// Woken on every phase change (arm/commit/claim/cut/cancel), so a parked
    /// `HintRelay::fired` waiter re-reads the armed generation without a new
    /// ingest ( generation wake).
    notify: tokio::sync::Notify,
}

impl HintGate {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(HintGateState::new()),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Run `f` under the hint fence, then wake every parked waiter. `f` is a
    /// pure state transition; no I/O/await/rendering happens under the fence.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut HintGateState) -> R) -> R {
        let result = {
            let mut state = self.lock();
            f(&mut state)
        };
        self.notify.notify_waiters();
        result
    }

    /// The currently armed generation, read under the fence (no wake).
    pub(crate) fn armed_generation(&self) -> Option<u64> {
        self.lock().armed_generation()
    }

    /// Whether `generation` is still armed (stale-permit rejection).
    pub(crate) fn is_armed_generation(&self, generation: u64) -> bool {
        self.lock().is_armed_generation(generation)
    }

    /// Cancel-safe wait for the next fence transition.
    pub(crate) async fn changed(&self) {
        self.notify.notified().await;
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, HintGateState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// At most this many retained pending hint candidates while active.
pub(crate) const MAX_PENDING_HINT_CANDIDATES: usize = 64;

/// At most this many cold-ledger intervals/destinations.
pub(crate) const MAX_COLD_LEDGER_INTERVALS_PER_ROW: usize = 64;
pub(crate) const MAX_COLD_LEDGER_DESTINATIONS: usize = 64;
pub(crate) const MAX_FINAL_JOURNAL_ENTRIES: usize = 64;

// ---------------------------------------------------------------------------
// Measured counters — compiled away in production
// ---------------------------------------------------------------------------

/// Serializes tests that assert absolute values of the `#[cfg(test)]` counters so
/// parallel test execution cannot perturb a reset/read window (T10-style checks).
#[cfg(test)]
pub(crate) static COUNTER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Guard for a serialized counter test window. Dropping it disables counter
/// recording before releasing [`COUNTER_TEST_LOCK`].
#[cfg(test)]
pub(crate) struct CounterTestWindow {
    _lock: std::sync::MutexGuard<'static, ()>,
    previous_window: bool,
}

#[cfg(test)]
impl Drop for CounterTestWindow {
    fn drop(&mut self) {
        counters::end_window(self.previous_window);
    }
}

/// Enters a serialized counter test window with recording enabled and counters
/// reset. Every test that resets or asserts counter values must hold the
/// returned guard for its whole counter window.
#[cfg(test)]
pub(crate) fn counter_test_window() -> CounterTestWindow {
    let lock = COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let previous_window = counters::begin_window();
    counters::reset();
    CounterTestWindow {
        _lock: lock,
        previous_window,
    }
}

macro_rules! for_each_counter {
    ($callback:ident) => {
        $callback!(
            PROJECTION_ENTER,
            SELECTION_ENTER,
            SNAPSHOT_CARRIER_ENTER,
            SNAPSHOT_ROW_PASS,
            AUTHORITY_DERIVATION,
            AUTHORITY_LOOKUP_SCAN,
            FIXED_DERIVATION,
            ATTEMPT_HISTORY_WRITES,
            ATTEMPT_HISTORY_ALLOCATIONS,
            ATTEMPT_HISTORY_RETAINED_BYTES,
            BY_ID_WRITES,
            PRESENTATION_ALLOCATIONS,
            LEDGER_RECEIPTS,
            LEDGER_OVERFLOW,
            LEDGER_STATE_UPDATES,
            COLD_IMPORT_ATTEMPTS,
            COLD_IMPORT_QUESTIONS,
            ENCODER_GUARD_CALLS,
            ADMISSION_MUTABLE_PROBES,
        );
    };
}

#[cfg(test)]
pub(crate) mod counters {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};

    thread_local! {
        /// Recording is enabled only on the thread that holds the serialized
        /// `CounterTestWindow`; instrumentation from unrelated parallel tests
        /// on other threads is ignored.
        static IN_WINDOW: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn begin_window() -> bool {
        IN_WINDOW.with(|in_window| {
            let previous = in_window.get();
            in_window.set(true);
            previous
        })
    }

    pub(crate) fn end_window(previous: bool) {
        IN_WINDOW.with(|in_window| in_window.set(previous));
    }

    /// One test-only process-global counter. `bump`/`add` are the measurement
    /// seams; `get` is for assertions. Increments outside a `CounterTestWindow`
    /// are ignored, and production builds compile this to no-ops.
    #[derive(Debug)]
    pub(crate) struct Counter {
        value: AtomicU64,
    }

    impl Counter {
        const fn new() -> Self {
            Self {
                value: AtomicU64::new(0),
            }
        }
        pub(crate) fn bump(&self) {
            self.add(1);
        }
        pub(crate) fn add(&self, n: u64) {
            if !IN_WINDOW.with(|in_window| in_window.get()) {
                return;
            }
            let _ = self
                .value
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                    Some(value.saturating_add(n))
                });
        }
        pub(crate) fn get(&self) -> u64 {
            self.value.load(Ordering::Relaxed)
        }
        fn reset(&self) {
            self.value.store(0, Ordering::Relaxed);
        }
    }

    macro_rules! counters {
 ($( $name:ident),* $(,)?) => {
 $( pub(crate) static $name: Counter = Counter::new();)*
 pub(crate) fn reset() {
 $( $name.reset();)*
 }
 };
 }

    for_each_counter!(counters);
}

#[cfg(not(test))]
pub(crate) mod counters {
    /// Production no-op stand-ins so measurement seams compile away.
    #[derive(Debug)]
    pub(crate) struct Counter;

    impl Counter {
        pub(crate) fn bump(&self) {}
        pub(crate) fn add(&self, _n: u64) {}
    }

    macro_rules! counters {
 ($( $name:ident),* $(,)?) => {
 $( #[allow(dead_code)] pub(crate) static $name: Counter = Counter;)*
 };
 }

    for_each_counter!(counters);
}

// ---------------------------------------------------------------------------
// Recovery scope: controlled replacement, capture token and final journal
// ---------------------------------------------------------------------------

/// A once-per-session typed incomplete-notice sink. The first incomplete
/// reason latches one formatted line; delivery to a supplied sink happens once.
/// No production terminal route is wired in #915: tests supply the sink.
#[derive(Clone, Debug)]
pub(crate) struct NoticeSink {
    state: std::sync::Arc<std::sync::Mutex<NoticeSinkState>>,
}

#[derive(Debug, Default)]
struct NoticeSinkState {
    queued: Option<String>,
    delivered: bool,
}

impl NoticeSink {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(NoticeSinkState::default())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, NoticeSinkState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queue the fixed notice for `reason` once per session. Later incomplete
    /// reasons never replace or repeat the first one.
    pub(crate) fn queue(&self, sid: &SessionId, reason: IncompleteReason) -> bool {
        let mut state = self.lock();
        if state.queued.is_some() || state.delivered {
            return false;
        }
        state.queued = Some(incomplete_notice_text(sid, reason));
        true
    }

    /// Deliver the queued notice exactly once to `sink`. Returns false when
    /// nothing is queued or it was already delivered.
    #[allow(dead_code)]
    pub(crate) fn deliver_once(&self, sink: &mut impl FnMut(&str)) -> bool {
        let text = {
            let mut state = self.lock();
            if state.delivered {
                return false;
            }
            let Some(text) = state.queued.take() else {
                return false;
            };
            state.delivered = true;
            text
        };
        sink(&text);
        true
    }

    /// The queued notice, if any, for test observation.
    #[allow(dead_code)]
    pub(crate) fn queued(&self) -> Option<String> {
        self.lock().queued.clone()
    }

    pub(crate) fn is_latched(&self) -> bool {
        let state = self.lock();
        state.queued.is_some() || state.delivered
    }
}

impl Default for NoticeSink {
    fn default() -> Self {
        Self::new()
    }
}

/// The recovery notice held by a [`RecoveryOutcome`]. It carries the formatted
/// line until delivered once to a supplied requester sink.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct RecoveryNotice {
    text: String,
    delivered: bool,
}

impl RecoveryNotice {
    #[allow(dead_code)]
    pub(crate) fn new(sid: &SessionId, reason: IncompleteReason) -> Self {
        Self {
            text: incomplete_notice_text(sid, reason),
            delivered: false,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    pub(crate) fn deliver_once(&mut self, sink: &mut impl FnMut(&str)) -> bool {
        if self.delivered {
            return false;
        }
        self.delivered = true;
        sink(&self.text);
        true
    }
}

/// Typed recovery outcome. `Complete` carries the live owner's snapshot;
/// `Incomplete` carries the typed reason and the once-deliverable notice line.
#[derive(Clone, Debug)]
#[allow(dead_code)]
#[allow(clippy::large_enum_variant)] // one recovery result per request
pub(crate) enum RecoveryOutcome {
    Complete {
        snapshot: TypedSnapshot,
    },
    Incomplete {
        reason: IncompleteReason,
        notice: RecoveryNotice,
    },
}

impl RecoveryOutcome {
    #[allow(dead_code)]
    pub(crate) fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }

    #[allow(dead_code)]
    pub(crate) fn reason(&self) -> Option<IncompleteReason> {
        match self {
            Self::Complete { .. } => None,
            Self::Incomplete { reason, .. } => Some(*reason),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn notice_text(&self) -> Option<&str> {
        match self {
            Self::Complete { .. } => None,
            Self::Incomplete { notice, .. } => Some(notice.text()),
        }
    }

    /// Deliver the incomplete notice exactly once to `sink`.
    pub(crate) fn deliver_notice(&mut self, sink: &mut impl FnMut(&str)) -> bool {
        match self {
            Self::Complete { .. } => false,
            Self::Incomplete { notice, .. } => notice.deliver_once(sink),
        }
    }
}

/// Log-only recovery request. The requested SID is validated by its type
/// and stays independent of any optional display snapshot; the log is
/// display-only and has no live checkpoint, so every log-only request returns
/// `Incomplete(NoLiveCheckpoint)` and never replays the log as debt.
#[allow(dead_code)]
pub(crate) fn request_log_recovery(
    requested_sid: &SessionId,
    _display_snapshot: Option<&SessionSnapshot>,
) -> RecoveryOutcome {
    let reason = IncompleteReason::NoLiveCheckpoint;
    RecoveryOutcome::Incomplete {
        reason,
        notice: RecoveryNotice::new(requested_sid, reason),
    }
}

/// [`request_log_recovery`] delivering its notice exactly once to a supplied
/// requester sink.
#[allow(dead_code)]
pub(crate) fn request_log_recovery_to(
    requested_sid: &SessionId,
    display_snapshot: Option<&SessionSnapshot>,
    requester: &mut impl FnMut(&str),
) -> RecoveryOutcome {
    let mut outcome = request_log_recovery(requested_sid, display_snapshot);
    let _ = outcome.deliver_notice(requester);
    outcome
}

/// A published-position checkpoint for controlled receiver replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReaderCheckpoint {
    pub(crate) rev: Revision,
    pub(crate) pub_seq: PubSeq,
}

/// Where a subscription starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Start {
    First,
    #[allow(dead_code)]
    Resume(ReaderCheckpoint),
    #[allow(dead_code)]
    Missing,
}

/// A subscriber's ordered typed events.
///
/// A controlled replacement installs a reader with three ordered stages: the
/// drained unread items (one per `next`), one `Reconcile(TypedSnapshot)` cutoff
/// item at its `rev`/`epoch`/`pub_seq`, then live events published strictly after
/// that cutoff. `try_next` never consumes staged replay/reconcile items, so a
/// consumer's normal loop handles them one at a time through its biased
/// arbitration instead of bulk-draining them.
pub(crate) struct Reader {
    #[allow(dead_code)]
    pub(crate) surface: Surface,
    rx: Option<tokio::sync::broadcast::Receiver<PublishedEvent>>,
    replay: VecDeque<PublishedEvent>,
    reconcile: Option<TypedSnapshot>,
    cutoff: Option<PubSeq>,
}

impl Default for Reader {
    fn default() -> Self {
        Self {
            surface: Surface::Hint,
            rx: None,
            replay: VecDeque::new(),
            reconcile: None,
            cutoff: None,
        }
    }
}

impl Reader {
    pub(crate) fn new(
        surface: Surface,
        rx: tokio::sync::broadcast::Receiver<PublishedEvent>,
    ) -> Self {
        Self {
            surface,
            rx: Some(rx),
            replay: VecDeque::new(),
            reconcile: None,
            cutoff: None,
        }
    }

    /// A complete replacement reader: drained items in `pub_seq` order, then the
    /// snapshot reconciliation cutoff, then live events strictly after `cutoff`.
    #[allow(dead_code)]
    pub(crate) fn from_replay(
        surface: Surface,
        rx: tokio::sync::broadcast::Receiver<PublishedEvent>,
        mut drained: Vec<PublishedEvent>,
        reconcile: TypedSnapshot,
        cutoff: PubSeq,
    ) -> Self {
        drained.sort_by_key(|event| event.pub_seq);
        Self {
            surface,
            rx: Some(rx),
            replay: VecDeque::from(drained),
            reconcile: Some(reconcile),
            cutoff: Some(cutoff),
        }
    }

    /// Drain the unread ordered items of a receiver being replaced under the live
    /// lock: staged replay first, then the channel's `try_recv` queue. Returns
    /// `Err(skipped)` when the channel reports `Lagged`, never truncating as
    /// complete.
    #[allow(dead_code)]
    pub(crate) fn drain_for_replacement(
        &mut self,
        out: &mut Vec<PublishedEvent>,
    ) -> Result<(), u64> {
        while let Some(event) = self.replay.pop_front() {
            out.push(event);
        }
        self.reconcile = None;
        if let Some(rx) = &mut self.rx {
            loop {
                match rx.try_recv() {
                    Ok(event) => out.push(event),
                    Err(tokio::sync::broadcast::error::TryRecvError::Lagged(skipped)) => {
                        return Err(skipped);
                    }
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty)
                    | Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn next(&mut self) -> ReaderNext {
        if let Some(event) = self.replay.pop_front() {
            return ReaderNext::Event(event);
        }
        if let Some(snapshot) = self.reconcile.take() {
            return ReaderNext::Reconcile(snapshot);
        }
        let Some(rx) = &mut self.rx else {
            return ReaderNext::Closed;
        };
        loop {
            match rx.recv().await {
                Ok(event) => {
                    if self.cutoff.is_some_and(|cutoff| event.pub_seq <= cutoff) {
                        continue;
                    }
                    return ReaderNext::Event(event);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    return ReaderNext::Lagged(skipped);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    return ReaderNext::Closed;
                }
            }
        }
    }

    /// Synchronous try-receive for ordered draining under the driver's normal
    /// intake arbitration. Drained replay items are already queued ordered events
    /// (like live queued events); the one `Reconcile` cutoff item is returned
    /// only by `next` so it keeps its own turn in the biased select.
    pub(crate) fn try_next(
        &mut self,
    ) -> Result<PublishedEvent, tokio::sync::broadcast::error::TryRecvError> {
        if let Some(event) = self.replay.pop_front() {
            return Ok(event);
        }
        if self.reconcile.is_some() {
            return Err(tokio::sync::broadcast::error::TryRecvError::Empty);
        }
        let Some(rx) = &mut self.rx else {
            return Err(tokio::sync::broadcast::error::TryRecvError::Closed);
        };
        loop {
            let event = rx.try_recv()?;
            if self.cutoff.is_some_and(|cutoff| event.pub_seq <= cutoff) {
                continue;
            }
            return Ok(event);
        }
    }
}

/// One received typed event, or a reconcile/lag/close signal.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // one result per read; boxing would allocate per event
pub(crate) enum ReaderNext {
    Event(PublishedEvent),
    /// Replacement snapshot reconciliation cutoff at its `rev`/`epoch`/`pub_seq`.
    Reconcile(TypedSnapshot),
    Lagged(u64),
    Closed,
}

/// The consumer-facing outcome of a controlled receiver replacement after the
/// new reader has been installed in the consumer.
#[derive(Clone, Debug)]
pub(crate) enum ConsumerReplacement {
    #[allow(dead_code)]
    Complete { snapshot: TypedSnapshot },
    #[allow(dead_code)]
    Incomplete {
        snapshot: TypedSnapshot,
        reason: IncompleteReason,
    },
}

/// The snapshot + start position handed back by `subscribe_announcements`.
#[derive(Clone, Debug)]
pub(crate) struct Read {
    pub(crate) snapshot: TypedSnapshot,
    #[allow(dead_code)]
    pub(crate) start: Start,
}

/// The outcome of a controlled receiver replacement.
#[allow(dead_code)]
pub(crate) enum ReplacementOutcome {
    Complete {
        snapshot: TypedSnapshot,
        reader: Reader,
    },
    Incomplete {
        snapshot: TypedSnapshot,
        reader: Reader,
        reason: IncompleteReason,
    },
}

/// Move-only consumer progress, bound to owner identity at replacement time.
///
/// Scaffolding: the exact baselines/seen/handled coverage and dispositions are
/// the cold-ledger work; this slice carries the ordering checkpoint and the
/// per-row watermarks the replacement replay uses.
#[derive(Debug)]
pub(crate) struct ReaderProgress {
    #[allow(dead_code)]
    pub(crate) checkpoint: ReaderCheckpoint,
    #[allow(dead_code)]
    pub(crate) surface: Surface,
    pub(crate) baselines: HashMap<RowId, Ordinal>,
    pub(crate) observed: HashMap<RowId, Ordinal>,
    /// Owner identity (a per-owner nonce); `None` is missing progress.
    pub(crate) owner: Option<u64>,
    /// Owner identity address (`Arc::ptr_eq` equivalent); `None` is missing.
    pub(crate) owner_ptr: Option<usize>,
    /// Explicit ambiguous abandoned handoff marker.
    pub(crate) ambiguous_handoff: bool,
}

impl ReaderProgress {
    #[allow(dead_code)]
    pub(crate) fn new(surface: Surface, checkpoint: ReaderCheckpoint) -> Self {
        Self {
            checkpoint,
            surface,
            baselines: HashMap::new(),
            observed: HashMap::new(),
            owner: None,
            owner_ptr: None,
            ambiguous_handoff: false,
        }
    }

    pub(crate) fn owned(
        surface: Surface,
        checkpoint: ReaderCheckpoint,
        owner: u64,
        owner_ptr: usize,
    ) -> Self {
        let mut progress = Self::new(surface, checkpoint);
        progress.owner = Some(owner);
        progress.owner_ptr = Some(owner_ptr);
        progress
    }

    #[allow(dead_code)]
    pub(crate) fn mark_ambiguous_handoff(&mut self) {
        self.ambiguous_handoff = true;
    }
}

/// The frozen identity of one session at `ended`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CaptureToken {
    pub(crate) session: SessionId,
    pub(crate) revision: Revision,
    pub(crate) epoch: Epoch,
    pub(crate) pub_seq: PubSeq,
}

/// The operation kind of a helper operation, restated here for the final
/// carrier (the notifier's own `OpKind` is private to that module).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpKind {
    Post,
    #[allow(dead_code)]
    Remove,
}

/// The frozen per-attempt state at capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FrozenState {
    Owed,
    Staged {
        op: OpGen,
        frame: FrameTag,
    },
    InFlight(OpGen),
    Delivered(OpGen),
    Answered {
        op: Option<OpGen>,
        scope: AllowanceScope,
        kind: AnswerKind,
    },
    Declined(DeclinedReason),
    Excluded,
    Withdrawn(OpGen),
}

/// One frozen attempt's exact identity for final recomposition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrozenAttempt {
    pub(crate) ordinal: Ordinal,
    pub(crate) lane: LaneKey,
    pub(crate) facts: AttemptEvidence,
    pub(crate) state: FrozenState,
    pub(crate) wait: WaitDisposition,
}

/// One affected `(surface, row)` at freeze, with explicit cut and ignore floors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FinalRow {
    pub(crate) id: RowId,
    pub(crate) surface: Surface,
    pub(crate) attempts: Vec<FrozenAttempt>,
    pub(crate) overflow: bool,
    pub(crate) cut_floors: RowLaneFloors,
    pub(crate) ignore_floors: RowLaneFloors,
}

/// The desktop op/banner in flight at freeze.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrozenOp {
    pub(crate) op: OpGen,
    pub(crate) seq: u64,
    pub(crate) kind: OpKind,
    pub(crate) banner_id: String,
    pub(crate) coverage: Vec<RowCoverage>,
    pub(crate) included_ids: Vec<String>,
}

/// The frozen carrier returned by `ended`, plus the capture token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FinalCarrier {
    pub(crate) capture: CaptureToken,
    pub(crate) rows: Vec<FinalRow>,
    pub(crate) pending_op: Option<FrozenOp>,
    pub(crate) complete: Completeness,
}

/// How a post delivery ended without a matching ack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnknownDeliveryOutcome {
    WriteError,
    #[allow(dead_code)]
    Eof,
    Timeout,
    ChildLost,
    BadSeqOrId,
    AuthNotDetermined,
    Denied,
}

/// Why a pending op was released without settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseReason {
    AuthNotDetermined,
    Denied,
    ChildLost,
    #[allow(dead_code)]
    Cut,
    SpawnFailed,
}

/// One affected transition recorded from capture through `Finish`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FinalTransition {
    Post {
        coverage: Vec<RowCoverage>,
        op: OpGen,
        seq: u64,
        kind: OpKind,
        banner_id: String,
    },
    Ack {
        seq: u64,
        kind: OpKind,
        banner_id: String,
        coverage: Vec<RowCoverage>,
    },
    Failure {
        coverage: Vec<RowCoverage>,
        outcome: UnknownDeliveryOutcome,
    },
    Release {
        coverage: Vec<RowCoverage>,
        reason: ReleaseReason,
        outcome: Option<UnknownDeliveryOutcome>,
    },
    Answer {
        coverage: Vec<RowCoverage>,
        scope: AllowanceScope,
        kind: AnswerKind,
        op: Option<OpGen>,
        destination: Option<Allowance>,
    },
    #[allow(dead_code)]
    Withdraw {
        surface: Surface,
        coverage: Vec<RowCoverage>,
    },
    Suppress {
        destination: Allowance,
    },
    Disposition {
        surface: Surface,
        coverage: Vec<RowCoverage>,
        wait: WaitDisposition,
    },
}

/// One ordered journal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FinalJournalEntry {
    pub(crate) seq: u64,
    pub(crate) op: Option<OpGen>,
    pub(crate) transition: FinalTransition,
}

/// The bounded ordered journal of affected transitions after capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FinalJournal {
    pub(crate) capture: CaptureToken,
    pub(crate) entries: Vec<FinalJournalEntry>,
    pub(crate) overflow: bool,
}

impl FinalJournal {
    pub(crate) fn new(capture: CaptureToken) -> Self {
        Self {
            capture,
            entries: Vec::new(),
            overflow: false,
        }
    }

    /// Append one entry in `seq` order. Returns `false` and sets `overflow` when
    /// the 65th entry arrives; growth stops, never truncated/approximated.
    pub(crate) fn push(&mut self, entry: FinalJournalEntry) -> bool {
        if self.overflow {
            return false;
        }
        if self.entries.len() >= MAX_FINAL_JOURNAL_ENTRIES {
            self.overflow = true;
            return false;
        }
        self.entries.push(entry);
        true
    }
}

impl TypedSnapshot {
    /// O(1) sparse overlay lookup for one surface/row; `None` means the raw row
    /// is `Legacy` and consumers read it from `raw` exactly as today.
    pub(crate) fn presentation(&self, surface: Surface, id: &RowId) -> Option<&PresentedEntry> {
        self.surfaces[surface.index()].rows.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ord(n: u64) -> Ordinal {
        Ordinal(n)
    }

    #[test]
    fn union_merges_overlapping_and_adjacent_without_filling_holes() {
        let mut c = LaneCoverage::default();
        c.union_interval(ord(1), ord(2));
        c.union_interval(ord(3), ord(4)); // adjacent to [1,2] -> merges to [1,4]
        assert_eq!(c.ranges, vec![OrdRange::new(ord(1), ord(4))]);
        c.union_interval(ord(10), ord(11)); // hole between 4 and 10 is kept
        assert_eq!(
            c.ranges,
            vec![
                OrdRange::new(ord(1), ord(4)),
                OrdRange::new(ord(10), ord(11))
            ]
        );
        c.union_interval(ord(4), ord(5)); // overlaps [1,4] and is not adjacent to [10,11]
        assert_eq!(
            c.ranges,
            vec![
                OrdRange::new(ord(1), ord(5)),
                OrdRange::new(ord(10), ord(11))
            ]
        );
        c.union_interval(ord(6), ord(9)); // bridges the hole to [10,11]
        assert_eq!(c.ranges, vec![OrdRange::new(ord(1), ord(11))]);
    }

    #[test]
    fn coverage_contains_is_inclusive_and_never_fills() {
        let mut c = LaneCoverage::default();
        c.union_interval(ord(2), ord(2));
        c.union_interval(ord(5), ord(6));
        assert!(!c.contains(ord(1)));
        assert!(c.contains(ord(2)));
        assert!(!c.contains(ord(3)));
        assert!(!c.contains(ord(4)));
        assert!(c.contains(ord(5)));
        assert!(c.contains(ord(6)));
        assert!(!c.contains(ord(7)));
    }

    #[test]
    fn attempt_history_store_is_bounded_and_never_evicts() {
        let mut store = AttemptHistoryStore::new();
        for i in 1..=65 {
            let record = AttemptRecord {
                ordinal: Ordinal(i),
                at_ms: i as i64,
                layer: "tenant".to_owned(),
                site: "tls-sni".to_owned(),
                destination_kind: AttemptDestinationKind::Host,
                protocol: "tcp".to_owned(),
                port: Some(443),
                evidence: AttemptEvidence {
                    name: None,
                    site: "tls-sni".to_owned(),
                    ip: None,
                    observed_ms: i as i64,
                    policy_revision: 0,
                },
                ignored: false,
            };
            store.append(&"row".to_owned(), record);
        }
        let row = store.get(&"row".to_owned()).unwrap();
        assert!(row.overflow);
        assert_eq!(row.records.len(), MAX_RETAINED_ATTEMPTS_PER_ROW);
        assert_eq!(row.records.last().unwrap().ordinal, Ordinal(64));
    }

    fn canonical(name: &str) -> CanonicalHostname {
        match Allowance::parse(name).expect("a hostname allowance") {
            Allowance::Hostname(hostname) => hostname.into_request_parts().0,
            Allowance::Address(_) => panic!("expected a hostname allowance"),
        }
    }

    fn snip_record(ordinal: u64, name: &str) -> AttemptRecord {
        AttemptRecord {
            ordinal: Ordinal(ordinal),
            at_ms: ordinal as i64,
            layer: "tenant".to_owned(),
            site: "tls-sni".to_owned(),
            destination_kind: AttemptDestinationKind::Host,
            protocol: "tcp".to_owned(),
            port: Some(443),
            evidence: AttemptEvidence {
                name: Some(GuestName {
                    name: name.to_owned(),
                    source: "sni".to_owned(),
                    truncated: false,
                }),
                site: "tls-sni".to_owned(),
                ip: None,
                observed_ms: ordinal as i64,
                policy_revision: 0,
            },
            ignored: false,
        }
    }

    fn http_record(ordinal: u64, name: &str) -> AttemptRecord {
        AttemptRecord {
            ordinal: Ordinal(ordinal),
            at_ms: ordinal as i64,
            layer: "tenant".to_owned(),
            site: "tcp-hostname".to_owned(),
            destination_kind: AttemptDestinationKind::Host,
            protocol: "tcp".to_owned(),
            port: Some(443),
            evidence: AttemptEvidence {
                name: Some(GuestName {
                    name: name.to_owned(),
                    source: "http-host".to_owned(),
                    truncated: false,
                }),
                site: "tcp-hostname".to_owned(),
                ip: None,
                observed_ms: ordinal as i64,
                policy_revision: 0,
            },
            ignored: false,
        }
    }

    fn ticket(generation: u64, row: Option<&str>) -> HintTicket {
        HintTicket {
            generation,
            epoch: Epoch(0),
            admission_rev: Revision(generation),
            admission_pub_seq: PubSeq(generation),
            target: HintTarget {
                row_id: row.map(str::to_owned),
                row_ordinal: None,
                destination_text: None,
                canonical: None,
                evidence: None,
                eligibility: true,
                source: HintSource::Admitted,
            },
            covered_through: Ordinal(1),
            surface: Surface::Hint,
        }
    }

    #[test]
    fn lane_key_classifies_name_and_other() {
        assert_eq!(
            snip_record(1, "api.example.com").lane_key(),
            LaneKey::Name(canonical("api.example.com"))
        );
        assert_eq!(http_record(1, "api.example.com").lane_key(), LaneKey::Other);
    }

    #[test]
    fn book_cut_is_inclusive_and_never_moves_back() {
        let mut book = Book::new();
        let mut row = AttemptHistoryRow::default();
        row.records.push(snip_record(1, "api.example.com"));
        row.records.push(snip_record(2, "api.example.com"));
        row.records.push(snip_record(3, "api.example.com"));
        book.seed(Surface::Desktop, &[("row".to_owned(), &row)]);

        let mut floors = HashMap::new();
        floors.insert("row".to_owned(), Ordinal(2));
        let changes = book.cut(Surface::Desktop, &floors);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].floor, Ordinal(2));
        assert_eq!(changes[0].view_gen, ViewGen(1));

        let key = |o: u64| (Surface::Desktop, "row".to_owned(), Ordinal(o));
        assert!(matches!(
            book.states.get(&key(1)),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            book.states.get(&key(2)),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            book.states.get(&key(3)),
            Some(AttemptState::Owed { .. })
        ));

        // Repeat cut with the same floor: `max`, never back.
        let mut floors2 = HashMap::new();
        floors2.insert("row".to_owned(), Ordinal(2));
        book.cut(Surface::Desktop, &floors2);
        assert_eq!(
            book.cut_floors
                .get(&(Surface::Desktop, "row".to_owned()))
                .unwrap()
                .name,
            Some(Ordinal(2))
        );
    }

    #[test]
    fn book_cut_partitions_mixed_lanes() {
        // H N N: ordinal 1 is HTTP (Other), 2 and 3 are SNI (Name).
        let mut book = Book::new();
        let mut row = AttemptHistoryRow::default();
        row.records.push(http_record(1, "api.example.com"));
        row.records.push(snip_record(2, "api.example.com"));
        row.records.push(snip_record(3, "api.example.com"));
        book.seed(Surface::Prompt, &[("row".to_owned(), &row)]);

        let mut floors = HashMap::new();
        floors.insert("row".to_owned(), Ordinal(3));
        book.cut(Surface::Prompt, &floors);

        let key = |o: u64| (Surface::Prompt, "row".to_owned(), Ordinal(o));
        assert!(matches!(
            book.states.get(&key(1)),
            Some(AttemptState::Owed { .. })
        ));
        assert!(matches!(
            book.states.get(&key(2)),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            book.states.get(&key(3)),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
    }

    #[test]
    fn hint_activation_outcome_table() {
        // Available, no gap -> remain Available, no notice.
        let mut g = HintGateState::new();
        let out = g.activate(false);
        assert_eq!(out.phase, HintPhase::Available);
        assert!(out.incomplete.is_none());
        assert!(!out.notice);

        // Available, gap observed -> incomplete + notice, unspent.
        let mut g = HintGateState::new();
        g.observe_gap(1);
        let out = g.activate(false);
        assert_eq!(out.phase, HintPhase::Available);
        assert_eq!(
            out.incomplete,
            Some(IncompleteReason::SomeRefusalsNotRetained)
        );
        assert!(out.notice);
        assert!(g.overflow);

        // Owed(t), exact, untargeted -> transfer the exact ticket.
        let mut g = HintGateState::new();
        let t = ticket(1, Some("row"));
        g.note_attempt(Some(t.clone()), false, 0);
        let out = g.activate(false);
        assert_eq!(out.phase, HintPhase::Owed(t));
        assert!(out.incomplete.is_none());
        assert!(!out.notice);

        // Owed(t), exact, targeted -> cancel t, unspent.
        let mut g = HintGateState::new();
        g.note_attempt(Some(ticket(1, Some("row"))), false, 0);
        let out = g.activate(true);
        assert_eq!(out.phase, HintPhase::Available);
        assert!(out.incomplete.is_none());
        assert!(!out.notice);

        // Owed(t), later announced suffix, untargeted -> transfer + incomplete.
        let mut g = HintGateState::new();
        let t = ticket(1, Some("row"));
        g.note_attempt(Some(t.clone()), false, 0);
        g.note_attempt(Some(ticket(2, Some("row2"))), false, 0);
        assert!(g.later_announced);
        let out = g.activate(false);
        assert_eq!(out.phase, HintPhase::Owed(t));
        assert_eq!(
            out.incomplete,
            Some(IncompleteReason::SomeRefusalsNotRetained)
        );
        assert!(out.notice);

        // Owed(t), later suffix, targeted -> clear pending, unarmed incomplete.
        let mut g = HintGateState::new();
        g.note_attempt(Some(ticket(1, Some("row"))), false, 0);
        g.note_attempt(Some(ticket(2, Some("row2"))), false, 0);
        let out = g.activate(true);
        assert_eq!(out.phase, HintPhase::Available);
        assert_eq!(
            out.incomplete,
            Some(IncompleteReason::SomeRefusalsNotRetained)
        );
        assert!(out.notice);

        // Committed/Claimed -> terminal, no suffix notice.
        let mut g = HintGateState::new();
        g.commit(7);
        let out = g.activate(false);
        assert_eq!(out.phase, HintPhase::Committed(7));
        assert!(!out.notice);
        let mut g = HintGateState::new();
        g.claim();
        let out = g.activate(false);
        assert_eq!(out.phase, HintPhase::Claimed);
        assert!(!out.notice);
    }

    #[test]
    fn hint_candidate_queue_overflows_at_65() {
        let mut g = HintGateState::new();
        for i in 1..=64 {
            g.note_attempt(Some(ticket(i, Some("row"))), true, 0);
        }
        assert_eq!(g.candidates.len(), MAX_PENDING_HINT_CANDIDATES);
        assert!(!g.overflow);
        g.note_attempt(Some(ticket(65, Some("row"))), true, 0);
        assert!(g.overflow);
        assert!(g.notice_sent);
        assert_eq!(g.candidates.len(), MAX_PENDING_HINT_CANDIDATES);
        assert_eq!(g.candidates.front().unwrap().generation, 1);
    }

    #[test]
    fn hint_cut_rearms_earliest_survivor() {
        let mut g = HintGateState::new();
        g.note_attempt(Some(ticket(1, Some("a"))), true, 0);
        g.note_attempt(Some(ticket(2, Some("b"))), true, 0);
        assert_eq!(g.armed_generation(), Some(1));
        // Cut A: B is armed immediately with no further ingest.
        g.cut_matching(|t| t.target.row_id.as_deref() == Some("a"));
        assert_eq!(g.armed_generation(), Some(2));
        assert_eq!(g.candidates.len(), 1);
    }

    #[test]
    fn final_journal_is_bounded_at_64() {
        let capture = CaptureToken {
            session: SessionId::parse("3f9a12c4").unwrap(),
            revision: Revision(1),
            epoch: Epoch(0),
            pub_seq: PubSeq(1),
        };
        let destination = Allowance::parse("api.example.com").unwrap();
        let mut journal = FinalJournal::new(capture);
        for i in 0..MAX_FINAL_JOURNAL_ENTRIES {
            assert!(journal.push(FinalJournalEntry {
                seq: i as u64,
                op: None,
                transition: FinalTransition::Suppress {
                    destination: destination.clone(),
                },
            }));
        }
        assert!(!journal.overflow);
        assert!(!journal.push(FinalJournalEntry {
            seq: 64,
            op: None,
            transition: FinalTransition::Suppress { destination },
        }));
        assert!(journal.overflow);
        assert_eq!(journal.entries.len(), MAX_FINAL_JOURNAL_ENTRIES);
    }

    #[test]
    fn wait_disposition_postable_matches_promotion_rule() {
        let now = std::time::Instant::now();
        let backstop = Duration::from_secs(1);
        assert!(WaitDisposition::Immediate.postable(now, backstop));
        assert!(!WaitDisposition::PromptQueued.postable(now, backstop));
        assert!(!WaitDisposition::AwaitingSignal { since: now }.postable(now, backstop));
        assert!(
            !WaitDisposition::Cutting {
                deadline: now + Duration::from_secs(10)
            }
            .postable(now, backstop)
        );
        assert!(WaitDisposition::Cutting { deadline: now }.postable(now, backstop));
    }

    fn seeded_book(surface: Surface, records: &[AttemptRecord]) -> Book {
        let mut book = Book::new();
        let row = AttemptHistoryRow {
            records: records.to_vec(),
            ..Default::default()
        };
        book.seed(surface, &[("row".to_owned(), &row)]);
        book
    }

    fn lane_set(lo: u64, hi: u64) -> LaneSet {
        let mut set = LaneSet::default();
        set.name.union_interval(ord(lo), ord(hi));
        set
    }

    fn state(book: &Book, surface: Surface, ordinal: u64) -> Option<&AttemptState> {
        book.states.get(&(surface, "row".to_owned(), ord(ordinal)))
    }

    #[test]
    fn book_stage_frame_written_handoff_lifecycle() {
        let records = vec![
            snip_record(1, "api.example.com"),
            snip_record(2, "api.example.com"),
        ];
        let mut book = seeded_book(Surface::Prompt, &records);
        let op = book.next_op_gen(Surface::Prompt);
        let fg = book.next_frame_gen(Surface::Prompt);
        let coverage = lane_set(1, 2);
        assert_eq!(
            book.stage(
                Surface::Prompt,
                &"row".to_owned(),
                op,
                &coverage,
                FrameTag::Reserved(fg)
            ),
            StageOutcome::Staged
        );
        // A Reserved frame is not yet visible, so the handoff cannot commit.
        assert_eq!(
            book.try_begin_handoff(Surface::Prompt, &"row".to_owned(), op, &coverage),
            HandoffOutcome::NotStaged
        );
        book.frame_written(Surface::Prompt, op, fg);
        assert_eq!(
            book.try_begin_handoff(Surface::Prompt, &"row".to_owned(), op, &coverage),
            HandoffOutcome::Committed {
                op,
                coverage: coverage.clone()
            }
        );
        // Single-use: a second call is already committed.
        assert_eq!(
            book.try_begin_handoff(Surface::Prompt, &"row".to_owned(), op, &coverage),
            HandoffOutcome::AlreadyCommitted
        );
        assert!(matches!(
            state(&book, Surface::Prompt, 1),
            Some(AttemptState::InFlight { .. })
        ));
        assert!(matches!(
            state(&book, Surface::Prompt, 2),
            Some(AttemptState::InFlight { .. })
        ));
    }

    #[test]
    fn book_stage_returns_not_owed_when_covered_not_owed() {
        let records = vec![snip_record(1, "api.example.com")];
        let mut book = seeded_book(Surface::Prompt, &records);
        let op = book.next_op_gen(Surface::Prompt);
        let coverage = lane_set(1, 1);
        assert_eq!(
            book.stage(
                Surface::Prompt,
                &"row".to_owned(),
                op,
                &coverage,
                FrameTag::Visible
            ),
            StageOutcome::Staged
        );
        // Restaging an already-staged attempt fails and changes nothing.
        let op2 = book.next_op_gen(Surface::Prompt);
        assert_eq!(
            book.stage(
                Surface::Prompt,
                &"row".to_owned(),
                op2,
                &coverage,
                FrameTag::Visible
            ),
            StageOutcome::NotOwed
        );
        assert!(
            matches!(state(&book, Surface::Prompt, 1), Some(AttemptState::Staged { op: o,.. }) if *o == op)
        );
    }

    #[test]
    fn book_release_frame_restores_retained_wait() {
        let records = vec![snip_record(1, "api.example.com")];
        let mut book = seeded_book(Surface::Desktop, &records);
        let wait = WaitDisposition::AwaitingSignal {
            since: Instant::now(),
        };
        book.set_disposition(Surface::Desktop, &"row".to_owned(), &[ord(1)], wait);
        let op = book.next_op_gen(Surface::Desktop);
        let fg = book.next_frame_gen(Surface::Desktop);
        let coverage = lane_set(1, 1);
        book.stage(
            Surface::Desktop,
            &"row".to_owned(),
            op,
            &coverage,
            FrameTag::Reserved(fg),
        );
        book.release_frame(Surface::Desktop, op, fg);
        assert_eq!(
            state(&book, Surface::Desktop, 1),
            Some(&AttemptState::Owed { wait })
        );
    }

    #[test]
    fn book_release_op_releases_staged_survivors_to_owed() {
        let records = vec![
            snip_record(1, "a.example.com"),
            snip_record(2, "a.example.com"),
            snip_record(3, "a.example.com"),
        ];
        let mut book = seeded_book(Surface::Prompt, &records);
        let op = book.next_op_gen(Surface::Prompt);
        let coverage = lane_set(1, 3);
        book.stage(
            Surface::Prompt,
            &"row".to_owned(),
            op,
            &coverage,
            FrameTag::Visible,
        );
        let mut floors = HashMap::new();
        floors.insert("row".to_owned(), ord(1));
        book.cut(Surface::Prompt, &floors);
        assert!(matches!(
            state(&book, Surface::Prompt, 1),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            state(&book, Surface::Prompt, 2),
            Some(AttemptState::Owed { .. })
        ));
        assert!(matches!(
            state(&book, Surface::Prompt, 3),
            Some(AttemptState::Owed { .. })
        ));
    }

    #[test]
    fn book_commit_answer_commits_visible_and_stale_releases() {
        let records = vec![snip_record(1, "api.example.com")];
        let mut book = seeded_book(Surface::Prompt, &records);
        let op = book.next_op_gen(Surface::Prompt);
        let fg = book.next_frame_gen(Surface::Prompt);
        let coverage = lane_set(1, 1);
        book.stage(
            Surface::Prompt,
            &"row".to_owned(),
            op,
            &coverage,
            FrameTag::Reserved(fg),
        );
        book.frame_written(Surface::Prompt, op, fg);
        assert_eq!(
            book.commit_answer(
                Surface::Prompt,
                &"row".to_owned(),
                op,
                &coverage,
                AllowanceScope::Session,
                AnswerKind::CountScoped,
            ),
            AnswerCommitOutcome::Committed
        );
        assert!(matches!(
            state(&book, Surface::Prompt, 1),
            Some(AttemptState::Answered {
                op: Some(_),
                scope: AllowanceScope::Session,
                kind: AnswerKind::CountScoped
            })
        ));

        // Stale: a cut after staging makes the handoff impossible; release_op
        // returns the non-cut survivor to Owed.
        let records = vec![
            snip_record(1, "a.example.com"),
            snip_record(2, "a.example.com"),
        ];
        let mut book = seeded_book(Surface::Prompt, &records);
        let op = book.next_op_gen(Surface::Prompt);
        let coverage = lane_set(1, 2);
        book.stage(
            Surface::Prompt,
            &"row".to_owned(),
            op,
            &coverage,
            FrameTag::Visible,
        );
        let mut floors = HashMap::new();
        floors.insert("row".to_owned(), ord(1));
        book.cut(Surface::Prompt, &floors);
        assert_eq!(
            book.commit_answer(
                Surface::Prompt,
                &"row".to_owned(),
                op,
                &coverage,
                AllowanceScope::Session,
                AnswerKind::CountScoped,
            ),
            AnswerCommitOutcome::Stale
        );
        assert!(matches!(
            state(&book, Surface::Prompt, 2),
            Some(AttemptState::Owed { .. })
        ));
    }

    #[test]
    fn book_settle_post_ack_only_inflight_covered() {
        let records = vec![
            snip_record(1, "api.example.com"),
            snip_record(2, "api.example.com"),
        ];
        let mut book = seeded_book(Surface::Desktop, &records);
        let op = book.next_op_gen(Surface::Desktop);
        let coverage = lane_set(1, 1);
        book.stage(
            Surface::Desktop,
            &"row".to_owned(),
            op,
            &coverage,
            FrameTag::Visible,
        );
        assert_eq!(
            book.try_begin_handoff(Surface::Desktop, &"row".to_owned(), op, &coverage),
            HandoffOutcome::Committed {
                op,
                coverage: coverage.clone()
            }
        );
        // The ack settles only the covered InFlight ordinal; ordinal 2 stays Owed.
        book.settle_post_ack(Surface::Desktop, &"row".to_owned(), op, &coverage);
        assert!(matches!(
            state(&book, Surface::Desktop, 1),
            Some(AttemptState::Delivered {
                cut_pending: false,
                ..
            })
        ));
        assert!(matches!(
            state(&book, Surface::Desktop, 2),
            Some(AttemptState::Owed { .. })
        ));
    }

    #[test]
    fn book_release_post_failure_excludes_cut_or_reowes() {
        let records = vec![
            snip_record(1, "api.example.com"),
            snip_record(2, "api.example.com"),
        ];
        let mut book = seeded_book(Surface::Desktop, &records);
        let op = book.next_op_gen(Surface::Desktop);
        let coverage = lane_set(1, 2);
        book.stage(
            Surface::Desktop,
            &"row".to_owned(),
            op,
            &coverage,
            FrameTag::Visible,
        );
        book.try_begin_handoff(Surface::Desktop, &"row".to_owned(), op, &coverage);
        let mut floors = HashMap::new();
        floors.insert("row".to_owned(), ord(1));
        book.cut(Surface::Desktop, &floors);
        book.release_post_failure(Surface::Desktop, &"row".to_owned(), op, &coverage);
        assert!(matches!(
            state(&book, Surface::Desktop, 1),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            state(&book, Surface::Desktop, 2),
            Some(AttemptState::Owed { .. })
        ));
    }

    #[test]
    fn book_withdraw_prompt_promotes_desktop_covered_wait_to_immediate() {
        let records = vec![snip_record(1, "api.example.com")];
        let mut book = Book::new();
        let row = AttemptHistoryRow {
            records: records.clone(),
            ..Default::default()
        };
        book.seed(Surface::Prompt, &[("row".to_owned(), &row)]);
        book.seed(Surface::Desktop, &[("row".to_owned(), &row)]);
        let wait = WaitDisposition::AwaitingSignal {
            since: Instant::now(),
        };
        book.set_disposition(Surface::Desktop, &"row".to_owned(), &[ord(1)], wait);
        let op = book.next_op_gen(Surface::Prompt);
        let coverage = lane_set(1, 1);
        book.stage(
            Surface::Prompt,
            &"row".to_owned(),
            op,
            &coverage,
            FrameTag::Visible,
        );
        book.withdraw_prompt(&"row".to_owned(), op, &coverage);
        assert!(matches!(
            state(&book, Surface::Prompt, 1),
            Some(AttemptState::Withdrawn { .. })
        ));
        assert_eq!(
            state(&book, Surface::Desktop, 1),
            Some(&AttemptState::Owed {
                wait: WaitDisposition::Immediate
            })
        );
    }

    #[test]
    fn book_stage_redraw_only_adds_new_coverage() {
        let records = vec![
            snip_record(1, "a.example.com"),
            snip_record(2, "a.example.com"),
        ];
        let mut book = seeded_book(Surface::Prompt, &records);
        let op = book.next_op_gen(Surface::Prompt);
        let fg1 = book.next_frame_gen(Surface::Prompt);
        let cov1 = lane_set(1, 1);
        book.stage(
            Surface::Prompt,
            &"row".to_owned(),
            op,
            &cov1,
            FrameTag::Reserved(fg1),
        );
        book.frame_written(Surface::Prompt, op, fg1);
        let fg2 = book.next_frame_gen(Surface::Prompt);
        book.stage_redraw(Surface::Prompt, &"row".to_owned(), op, fg2, &lane_set(1, 2));
        assert!(matches!(
            state(&book, Surface::Prompt, 1),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
        assert!(matches!(
            state(&book, Surface::Prompt, 2),
            Some(AttemptState::Staged {
                frame: FrameTag::Reserved(_),
                ..
            })
        ));
        // Releasing the redraw reservation returns only the reserved attempt.
        book.release_frame(Surface::Prompt, op, fg2);
        assert!(matches!(
            state(&book, Surface::Prompt, 1),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
        assert!(matches!(
            state(&book, Surface::Prompt, 2),
            Some(AttemptState::Owed { .. })
        ));
    }

    #[test]
    fn book_never_suppression_is_deduped() {
        let mut book = Book::new();
        let destination = Allowance::parse("api.example.com").unwrap();
        book.suppress_destination(destination.clone());
        book.suppress_destination(destination.clone());
        assert_eq!(book.never.len(), 1);
        assert_eq!(book.never[0], destination);
    }

    #[test]
    fn cold_ledger_receipts_union_losslessly_and_overflow() {
        let mut ledger = ColdLedger::new(Surface::Prompt);
        let id = "row".to_owned();
        ledger.record_answer(
            &id,
            &[OrdRange::singleton(ord(1))],
            Some(OpGen(1)),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
            None,
        );
        ledger.record_answer(
            &id,
            &[OrdRange::singleton(ord(2))],
            Some(OpGen(1)),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
            None,
        );
        let receipts = ledger.receipts(&id).unwrap();
        assert_eq!(receipts.answered.len(), 1);
        assert_eq!(
            receipts.answered[0].ranges,
            vec![OrdRange::new(ord(1), ord(2))]
        );
        // A different op is a distinct receipt.
        ledger.record_answer(
            &id,
            &[OrdRange::singleton(ord(3))],
            Some(OpGen(2)),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
            None,
        );
        assert_eq!(ledger.receipts(&id).unwrap().answered.len(), 2);

        // The 64-interval cap is lossless for 64 receipts and overflows on the 65th.
        let mut ledger = ColdLedger::new(Surface::Prompt);
        for i in 1..=64u64 {
            ledger.record_answer(
                &id,
                &[OrdRange::singleton(ord(i))],
                Some(OpGen(i)),
                AllowanceScope::Session,
                AnswerKind::CountScoped,
                None,
            );
        }
        assert!(ledger.overflow.is_none());
        assert_eq!(ledger.receipts(&id).unwrap().answered.len(), 64);
        ledger.record_answer(
            &id,
            &[OrdRange::singleton(ord(65))],
            Some(OpGen(65)),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
            None,
        );
        assert_eq!(
            ledger.overflow,
            Some(IncompleteReason::SomeRefusalsNotRetained)
        );
        assert_eq!(ledger.receipts(&id).unwrap().answered.len(), 64);
    }

    #[test]
    fn cold_ledger_import_baseline_excludes_observed_stays_debt() {
        let records = vec![
            snip_record(1, "api.example.com"),
            snip_record(2, "api.example.com"),
            snip_record(3, "api.example.com"),
        ];
        let mut book = Book::new();
        let row = AttemptHistoryRow {
            records: records.clone(),
            ..Default::default()
        };
        book.seed(Surface::Desktop, &[("row".to_owned(), &row)]);
        let mut ledger = ColdLedger::new(Surface::Desktop);
        ledger.install_baseline(&"row".to_owned(), ord(1));
        // Observed is a separate watermark; it never discharges above baseline.
        ledger.observe(&"row".to_owned(), ord(2));
        assert!(book.import_cold_ledger(Surface::Desktop, &ledger).is_none());
        assert!(matches!(
            state(&book, Surface::Desktop, 1),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Baseline
            })
        ));
        assert!(matches!(
            state(&book, Surface::Desktop, 2),
            Some(AttemptState::Owed { .. })
        ));
        assert!(matches!(
            state(&book, Surface::Desktop, 3),
            Some(AttemptState::Owed { .. })
        ));
    }

    #[test]
    fn cold_ledger_import_questions_pending_and_ack() {
        let records = vec![
            snip_record(1, "api.example.com"),
            snip_record(2, "api.example.com"),
        ];
        let mut book = Book::new();
        let row = AttemptHistoryRow {
            records: records.clone(),
            ..Default::default()
        };
        book.seed(Surface::Prompt, &[("row".to_owned(), &row)]);
        book.seed(Surface::Desktop, &[("row".to_owned(), &row)]);

        let mut prompt = ColdLedger::new(Surface::Prompt);
        prompt
            .prompt
            .as_mut()
            .unwrap()
            .questions
            .push(ColdQuestion {
                question_id: 1,
                op: OpGen(1),
                view_gen: ViewGen(0),
                row: "row".to_owned(),
                coverage: lane_set(1, 1),
                state: ColdQuestionState::Visible,
                enter_accepted: false,
                deadline: None,
            });
        assert!(book.import_cold_ledger(Surface::Prompt, &prompt).is_none());
        assert!(matches!(
            state(&book, Surface::Prompt, 1),
            Some(AttemptState::Staged {
                op: OpGen(1),
                frame: FrameTag::Visible
            })
        ));

        let mut desktop = ColdLedger::new(Surface::Desktop);
        let mut pending = ColdPendingRow::default();
        pending.attempts.insert(
            ord(2),
            ColdPendingAttempt {
                disposition: WaitDisposition::PromptQueued,
                lane: LaneKey::Other,
            },
        );
        desktop
            .desktop
            .as_mut()
            .unwrap()
            .pending
            .insert("row".to_owned(), pending);
        let notified = ColdNotifiedRow {
            delivered: lane_set(1, 1),
            ..Default::default()
        };
        desktop
            .desktop
            .as_mut()
            .unwrap()
            .notified
            .insert("row".to_owned(), notified);
        desktop.desktop.as_mut().unwrap().pending_op = Some(ColdPost {
            op: OpGen(2),
            seq: 1,
            kind: OpKind::Post,
            banner_id: "banner".to_owned(),
            coverage: vec![RowCoverage {
                id: "row".to_owned(),
                view_gen: ViewGen(0),
                cuts_epoch: Epoch(0),
                lanes: lane_set(2, 2),
            }],
        });
        assert!(
            book.import_cold_ledger(Surface::Desktop, &desktop)
                .is_none()
        );
        assert!(matches!(
            state(&book, Surface::Desktop, 1),
            Some(AttemptState::Delivered { .. })
        ));
        assert!(matches!(
            state(&book, Surface::Desktop, 2),
            Some(AttemptState::InFlight {
                op: OpGen(2),
                cut_pending: false
            })
        ));
    }

    #[test]
    fn fixed_selection_does_not_enter_projection_or_selection() {
        let _guard = super::counter_test_window();
        let mut row = AttemptHistoryRow::default();
        row.records.push(snip_record(1, "api.example.com"));
        row.records.push(http_record(2, "api.example.com"));
        let selection = fixed_selection(
            &row,
            None,
            None,
            false,
            |_| Some(WaitDisposition::Immediate),
            Instant::now(),
            Duration::from_secs(1),
        );
        assert_eq!(selection.selected, vec![ord(1), ord(2)]);
        assert_eq!(selection.witness, Some(ord(2)));
        assert_eq!(counters::PROJECTION_ENTER.get(), 0);
        assert_eq!(counters::SELECTION_ENTER.get(), 0);
        assert_eq!(counters::FIXED_DERIVATION.get(), 1);
    }
    #[test]
    fn incomplete_notice_format_and_reason_mapping_are_literal() {
        let sid = SessionId::parse("3f9a12c4").unwrap();
        let expected = [
            (
                IncompleteReason::NoLiveCheckpoint,
                "delivery history unavailable",
            ),
            (
                IncompleteReason::MissingAttemptEvidence,
                "attempt evidence unavailable",
            ),
            (
                IncompleteReason::AttemptHistoryOverflow,
                "attempt evidence exceeded retention bound",
            ),
            (
                IncompleteReason::SomeRefusalsNotRetained,
                "some refusals were not retained",
            ),
            (
                IncompleteReason::UnreadUpdatesLost,
                "some earlier refusal updates were not retained",
            ),
            (
                IncompleteReason::UnknownDeliveryOutcome,
                "delivery outcome unknown",
            ),
            (
                IncompleteReason::FinalJournalOverflow,
                "final delivery transitions exceeded retention bound",
            ),
        ];
        for (reason, text) in expected {
            assert_eq!(
                incomplete_notice_text(&sid, reason),
                format!(
                    "==> Session 3f9a12c4: refusal announcements incomplete: {text}; run `agent-vm access --session 3f9a12c4` to inspect retained refusals."
                )
            );
        }
        // A measured SID is validated text; one_line keeps the notice one line.
        let forged = SessionId::parse("3f9a12c4").unwrap();
        assert!(
            !incomplete_notice_text(&forged, IncompleteReason::NoLiveCheckpoint).contains('\n')
        );
    }

    #[test]
    fn recovery_problem_reasons_are_typed() {
        assert_eq!(
            RecoveryProblem::LogOnly.reason(),
            IncompleteReason::NoLiveCheckpoint
        );
        assert_eq!(
            RecoveryProblem::MissingProgress.reason(),
            IncompleteReason::MissingAttemptEvidence
        );
        assert_eq!(
            RecoveryProblem::WrongOwner.reason(),
            IncompleteReason::MissingAttemptEvidence
        );
        assert_eq!(
            RecoveryProblem::FutureCursor.reason(),
            IncompleteReason::MissingAttemptEvidence
        );
        assert_eq!(
            RecoveryProblem::ExhaustedPosition.reason(),
            IncompleteReason::SomeRefusalsNotRetained
        );
        assert_eq!(
            RecoveryProblem::SourceGap.reason(),
            IncompleteReason::SomeRefusalsNotRetained
        );
        assert_eq!(
            RecoveryProblem::AmbiguousHandoff.reason(),
            IncompleteReason::UnknownDeliveryOutcome
        );
    }

    #[test]
    fn notice_sink_queues_first_reason_and_delivers_once() {
        let sid = SessionId::parse("3f9a12c4").unwrap();
        let sink = NoticeSink::new();
        assert!(sink.queued().is_none());
        assert!(sink.queue(&sid, IncompleteReason::AttemptHistoryOverflow));
        assert!(!sink.queue(&sid, IncompleteReason::FinalJournalOverflow));
        assert_eq!(
            sink.queued().as_deref(),
            Some(
                "==> Session 3f9a12c4: refusal announcements incomplete: attempt evidence exceeded retention bound; run `agent-vm access --session 3f9a12c4` to inspect retained refusals."
            )
        );
        let mut lines = Vec::new();
        assert!(sink.deliver_once(&mut |line| lines.push(line.to_owned())));
        assert!(!sink.deliver_once(&mut |line| lines.push(line.to_owned())));
        assert_eq!(lines.len(), 1);
        assert!(sink.is_latched());
        assert!(!sink.queue(&sid, IncompleteReason::UnreadUpdatesLost));
    }

    #[test]
    fn log_only_recovery_returns_no_live_checkpoint_and_delivers_once() {
        let sid = SessionId::parse("3f9a12c4").unwrap();
        let other = SessionSnapshot::new(super::super::SessionInfo {
            id: SessionId::parse("00000001").unwrap(),
            pid: 1,
            started_ms: 0,
            socket: true,
        });
        let mut outcome = request_log_recovery(&sid, Some(&other));
        assert!(!outcome.is_complete());
        assert_eq!(outcome.reason(), Some(IncompleteReason::NoLiveCheckpoint));
        let expected = "==> Session 3f9a12c4: refusal announcements incomplete: delivery history unavailable; run `agent-vm access --session 3f9a12c4` to inspect retained refusals.";
        assert_eq!(outcome.notice_text(), Some(expected));
        let mut lines = Vec::new();
        assert!(outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
        assert!(!outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
        assert_eq!(lines, vec![expected.to_owned()]);
        // No snapshot still names the separately validated requested SID.
        let skipped = request_log_recovery_to(&sid, None, &mut |line| lines.push(line.to_owned()));
        assert!(!skipped.is_complete());
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1], expected);
    }
}

#[cfg(test)]
mod session_ignore_book_tests {
    use super::*;

    fn ord(n: u64) -> Ordinal {
        Ordinal(n)
    }

    fn canonical(name: &str) -> CanonicalHostname {
        match Allowance::parse(name).expect("a hostname allowance") {
            Allowance::Hostname(hostname) => hostname.into_request_parts().0,
            Allowance::Address(_) => panic!("expected a hostname allowance"),
        }
    }

    fn snip_record(ordinal: u64, name: &str) -> AttemptRecord {
        AttemptRecord {
            ordinal: Ordinal(ordinal),
            at_ms: ordinal as i64,
            layer: "tenant".to_owned(),
            site: "tls-sni".to_owned(),
            destination_kind: AttemptDestinationKind::Host,
            protocol: "tcp".to_owned(),
            port: Some(443),
            evidence: AttemptEvidence {
                name: Some(crate::refusal::GuestName {
                    name: name.to_owned(),
                    source: "sni".to_owned(),
                    truncated: false,
                }),
                site: "tls-sni".to_owned(),
                ip: None,
                observed_ms: ordinal as i64,
                policy_revision: 0,
            },
            ignored: false,
        }
    }

    #[test]
    fn a5_ignore_floors_are_surface_aware_and_mixed_ops_survive() {
        let x = canonical("x.example");
        let mut book = Book::new();
        let mut mixed = AttemptHistoryRow::default();
        mixed.records.push(snip_record(1, "x.example"));
        mixed.records.push(snip_record(2, "y.example"));
        let mut solely_prompt = AttemptHistoryRow::default();
        solely_prompt.records.push(snip_record(1, "x.example"));
        let mut solely_desktop = AttemptHistoryRow::default();
        solely_desktop.records.push(snip_record(1, "x.example"));
        let mut in_flight = AttemptHistoryRow::default();
        in_flight.records.push(snip_record(1, "x.example"));
        book.seed(Surface::Prompt, &[("mixed".to_owned(), &mixed)]);
        book.seed(Surface::Prompt, &[("solely".to_owned(), &solely_prompt)]);
        book.seed(Surface::Desktop, &[("desktop".to_owned(), &solely_desktop)]);
        book.seed(Surface::Desktop, &[("flight".to_owned(), &in_flight)]);

        let mut mixed_cov = LaneSet::default();
        mixed_cov.name.union_interval(ord(1), ord(2));
        let op1 = OpGen(1);
        assert_eq!(
            book.stage(
                Surface::Prompt,
                &"mixed".to_owned(),
                op1,
                &mixed_cov,
                FrameTag::Visible
            ),
            StageOutcome::Staged
        );
        let mut floor_x = HashMap::new();
        floor_x.insert("mixed".to_owned(), ord(1));
        book.apply_ignore_floors(Surface::Prompt, &floor_x, &x);
        assert!(matches!(
            book.states.get(&(Surface::Prompt, "mixed".to_owned(), ord(1))),
            Some(AttemptState::Staged { op: o, frame: FrameTag::Visible }) if *o == op1
        ));
        assert!(
            book.ignore_pending
                .contains(&(Surface::Prompt, "mixed".to_owned(), ord(1)))
        );
        assert!(!book.prompt_op_solely_ignored("mixed", op1));
        let remaining = book
            .prompt_op_remaining_coverage("mixed", op1)
            .expect("unnamed survivor");
        assert!(remaining.contains(ord(2)) && !remaining.contains(ord(1)));
        book.release_op(Surface::Prompt, op1);
        assert!(matches!(
            book.states
                .get(&(Surface::Prompt, "mixed".to_owned(), ord(1))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));
        assert!(matches!(
            book.states
                .get(&(Surface::Prompt, "mixed".to_owned(), ord(2))),
            Some(AttemptState::Owed { .. })
        ));

        let mut cov1 = LaneSet::default();
        cov1.name.union_interval(ord(1), ord(1));
        let op2 = OpGen(2);
        book.stage(
            Surface::Prompt,
            &"solely".to_owned(),
            op2,
            &cov1,
            FrameTag::Visible,
        );
        let mut floor_solely = HashMap::new();
        floor_solely.insert("solely".to_owned(), ord(1));
        book.apply_ignore_floors(Surface::Prompt, &floor_solely, &x);
        assert!(book.prompt_op_solely_ignored("solely", op2));
        book.release_ignored_prompt("solely", op2, &cov1);
        assert!(matches!(
            book.states
                .get(&(Surface::Prompt, "solely".to_owned(), ord(1))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));

        let op3 = OpGen(3);
        book.stage(
            Surface::Desktop,
            &"desktop".to_owned(),
            op3,
            &cov1,
            FrameTag::Visible,
        );
        let mut floor_desktop = HashMap::new();
        floor_desktop.insert("desktop".to_owned(), ord(1));
        book.apply_ignore_floors(Surface::Desktop, &floor_desktop, &x);
        assert!(matches!(
            book.states
                .get(&(Surface::Desktop, "desktop".to_owned(), ord(1))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));

        let op4 = OpGen(4);
        book.stage(
            Surface::Desktop,
            &"flight".to_owned(),
            op4,
            &cov1,
            FrameTag::Visible,
        );
        assert!(matches!(
            book.try_begin_handoff(Surface::Desktop, &"flight".to_owned(), op4, &cov1),
            HandoffOutcome::Committed { .. }
        ));
        let mut floor_flight = HashMap::new();
        floor_flight.insert("flight".to_owned(), ord(1));
        book.apply_ignore_floors(Surface::Desktop, &floor_flight, &x);
        assert!(matches!(
            book.states.get(&(Surface::Desktop, "flight".to_owned(), ord(1))),
            Some(AttemptState::InFlight { op, .. }) if *op == op4
        ));
        book.release_post_failure(Surface::Desktop, &"flight".to_owned(), op4, &cov1);
        assert!(matches!(
            book.states
                .get(&(Surface::Desktop, "flight".to_owned(), ord(1))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));

        let mut row = AttemptHistoryRow::default();
        row.records.push(snip_record(1, "y.example"));
        let selection = fixed_selection(
            &row,
            None,
            None,
            true,
            |_| None,
            Instant::now(),
            Duration::from_secs(1),
        );
        assert_eq!(selection.quiet, QuietReason::Ignored);
        let selection = fixed_selection(
            &row,
            None,
            None,
            false,
            |_| None,
            Instant::now(),
            Duration::from_secs(1),
        );
        assert_eq!(selection.quiet, QuietReason::AllExcluded);
        let mut receipts = ColdRowReceipts::default();
        receipts.withdrawn.push(OrdRange::new(ord(1), ord(1)));
        let selection = fixed_selection(
            &row,
            Some(&receipts),
            None,
            false,
            |_| None,
            Instant::now(),
            Duration::from_secs(1),
        );
        assert_eq!(selection.quiet, QuietReason::Settled);
        let selection = fixed_selection(
            &row,
            Some(&receipts),
            None,
            true,
            |_| None,
            Instant::now(),
            Duration::from_secs(1),
        );
        assert_eq!(selection.quiet, QuietReason::Ignored);
    }
}
