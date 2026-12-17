//! What one session's banner says, and when it may be replaced.
//!
//! Every rule here is a pure function of the refusals it is told about, the
//! prompt signals it receives and the `Instant` the caller passes in, so the
//! timing rules a reader argues about — the 5 s grace, the 5 s cut backstop, the
//! 3 s flood interval — are testable without a helper process, a socket or
//! Tokio. The driver that owns those channels is Phase 3/4's; this module owns
//! what is shown.

// Phase 4's driver is this module's first caller: that is when this goes.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::egress_policy::Allowance;
use crate::refusal::announcement::{
    AttemptEvidence, ColdNotifiedRow, ColdPendingAttempt, ColdPendingRow, Epoch, LaneKey, LaneSet,
    OpGen, OpKind, Ordinal, QuietReason, RowCoverage, ViewGen, WaitDisposition,
};
use crate::refusal::{Kind, MAX_ENTRIES_PER_SESSION, RefusalEntry, SessionId};

/// #494's grace: how long a visible question has before the banner posts.
pub(crate) const PROMPT_GRACE: Duration = Duration::from_secs(5);
/// The bound on how long an attempt may sit in `Cutting` before its banner
/// posts, so a stalled writer cannot hold a refusal back forever.
pub(crate) const CUT_BACKSTOP: Duration = Duration::from_secs(5);
/// The flood interval: at most one banner post, active or passive, per window.
pub(crate) const MIN_POST_INTERVAL: Duration = Duration::from_secs(3);

/// Longest single-line label a banner carries: a destination cell, a project
/// name or a hash. One bound for every one of them.
const MAX_LABEL_CHARS: usize = 80;

/// How many destinations the multi-refusal summary names.
const TOP_DESTINATIONS: usize = 3;

/// How many buffered signals one entry may hold.
///
/// One attempt contributes at most three (`Queued`, `Cutting`, `Shown`) plus one
/// terminal signal, and a signal above the entry's count is superseded by the
/// attempt that follows it, so the newest few are all a replay can use. Keeping
/// the tail bounds a hostile guest's retry storm instead of growing the vector
/// for as long as the entry is unreported.
const MAX_EARLY_SIGNALS_PER_ENTRY: usize = 8;

/// The three durations the rules run on, injected so a test can move the clock
/// past a deadline without waiting. [`Coalescer`] never reads the constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Timings {
    pub(crate) prompt_grace: Duration,
    pub(crate) cut_backstop: Duration,
    pub(crate) min_post_interval: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            prompt_grace: PROMPT_GRACE,
            cut_backstop: CUT_BACKSTOP,
            min_post_interval: MIN_POST_INTERVAL,
        }
    }
}

/// The session a banner speaks for. [`SessionMeta::project_name`] is display text
/// only — it never names a directory or a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionMeta {
    pub(crate) project_hash: String,
    pub(crate) project_name: String,
    pub(crate) session_id: SessionId,
}

/// Whether an attempt waits for the prompt at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PromptMode {
    /// No in-terminal prompt: a refusal posts on first sight.
    Immediate,
    /// An in-terminal prompt will ask: an attempt waits for its signal, bounded
    /// by [`CUT_BACKSTOP`] and [`PROMPT_GRACE`].
    AfterPromptGrace,
}

/// Truthful grantability/offerability, computed by the launcher from
/// `LiveAllowances`. The coalescer only chooses wording from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryOffer {
    SessionOrProject,
    ProjectNextLaunch,
    NotGrantableOrUnofferable,
}

/// Internal projected-signal identity (#915): exact presentation view
/// generation, operation generation and covered ordinals. Legacy signals carry
/// `None` and keep the count-based matching unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignalProjection {
    pub(crate) view_gen: ViewGen,
    pub(crate) op: OpGen,
    pub(crate) coverage: LaneSet,
}

/// One sequenced prompt lifecycle signal: attempt identity, count, and the
/// monotonic instant the relay observed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PromptSignal {
    /// The entry already existed in `Prompt::start`'s baseline snapshot, so the
    /// prompt will never ask for `<= count`.
    Baselined {
        entry_id: String,
        count: u64,
        observed_at: Instant,
        projection: Option<SignalProjection>,
    },
    /// The prompt accepted the attempt into its waiting queue. It starts no
    /// timer, so it cannot age into a visible question across a release gap.
    Queued {
        entry_id: String,
        count: u64,
        observed_at: Instant,
        projection: Option<SignalProjection>,
    },
    /// The head of the queue began `Cutting`/`Entering`/`Confirming`: the
    /// backstop starts here.
    Cutting {
        entry_id: String,
        count: u64,
        observed_at: Instant,
        projection: Option<SignalProjection>,
    },
    /// `Relay::become_visible` (the cursor-position reply, or the 1 s fallback):
    /// the full grace starts here unless the backstop already posted. The
    /// 500 ms settle window is inside it.
    Shown {
        entry_id: String,
        count: u64,
        observed_at: Instant,
        projection: Option<SignalProjection>,
    },
    /// The prompt cannot show this attempt: unofferable/host proxy, overflow,
    /// settling, VT unknown, too small (below 40×19, at the cut, on resize or on
    /// the `allowing...` redraw), input closed.
    Declined {
        entry_id: String,
        count: u64,
        observed_at: Instant,
        projection: Option<SignalProjection>,
    },
    /// Already answered in `LiveAllowances`. Never a `Declined`: it is a real
    /// answer, so it must not read as "the prompt could not ask".
    AlreadyAnswered {
        entry_id: String,
        count: u64,
        destination: Allowance,
        observed_at: Instant,
        projection: Option<SignalProjection>,
    },
    /// The operator submitted an answer: a line (`s`/`session`, `p`/`project`,
    /// `d`/`deny`, empty), Esc or Ctrl-C, or `n`/`never`. Typing, Backspace, an
    /// unrecognised line and anything inside the settle window are not answers
    /// and emit nothing.
    ///
    /// `suppress_destination` is `true` only for `n`/`never`: the operator is
    /// done with that destination for the rest of the session.
    Answered {
        entry_id: String,
        count: u64,
        destination: Allowance,
        suppress_destination: bool,
        observed_at: Instant,
        projection: Option<SignalProjection>,
    },
    /// Host terminal input ended (`relay::input_ended`): promote the interrupted
    /// and queued attempts, and switch future attempts to [`PromptMode::Immediate`].
    InputEnded { observed_at: Instant },
}

impl PromptSignal {
    pub(crate) fn projection(&self) -> Option<&SignalProjection> {
        match self {
            Self::Baselined { projection, .. }
            | Self::Queued { projection, .. }
            | Self::Cutting { projection, .. }
            | Self::Shown { projection, .. }
            | Self::Declined { projection, .. }
            | Self::AlreadyAnswered { projection, .. }
            | Self::Answered { projection, .. } => projection.as_ref(),
            Self::InputEnded { .. } => None,
        }
    }

    /// The attempt this signal is about, for the signals that name one.
    pub(crate) fn identity(&self) -> Option<(&str, u64)> {
        match self {
            Self::Baselined {
                entry_id, count, ..
            }
            | Self::Queued {
                entry_id, count, ..
            }
            | Self::Cutting {
                entry_id, count, ..
            }
            | Self::Shown {
                entry_id, count, ..
            }
            | Self::Declined {
                entry_id, count, ..
            }
            | Self::AlreadyAnswered {
                entry_id, count, ..
            }
            | Self::Answered {
                entry_id, count, ..
            } => Some((entry_id, *count)),
            Self::InputEnded { .. } => None,
        }
    }
}

/// How one attempt stands with the prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptDisposition {
    /// Before the relay has classified it: bounded by [`CUT_BACKSTOP`] so a lost
    /// signal cannot hold a refusal forever.
    AwaitingSignal {
        since: Instant,
    },
    /// In the waiting queue. No timer: a queued item never ages into a visible
    /// one, whatever the release gap.
    Queued,
    Cutting {
        deadline: Instant,
    },
    Visible {
        deadline: Instant,
    },
}

impl AttemptDisposition {
    /// The instant this attempt stops waiting, if it has one. `Queued` is the
    /// arm with no deadline on purpose.
    fn deadline(self, timings: &Timings) -> Option<Instant> {
        match self {
            Self::AwaitingSignal { since } => Some(since + timings.cut_backstop),
            Self::Queued => None,
            Self::Cutting { deadline } | Self::Visible { deadline } => Some(deadline),
        }
    }
}

fn wait_deadline(wait: WaitDisposition, timings: &Timings) -> Option<Instant> {
    match wait {
        WaitDisposition::Immediate | WaitDisposition::PromptQueued => None,
        WaitDisposition::AwaitingSignal { since } => Some(since + timings.cut_backstop),
        WaitDisposition::Cutting { deadline } | WaitDisposition::Visible { deadline } => {
            Some(deadline)
        }
    }
}

fn wait_from_disposition(disposition: AttemptDisposition) -> WaitDisposition {
    match disposition {
        AttemptDisposition::AwaitingSignal { since } => WaitDisposition::AwaitingSignal { since },
        AttemptDisposition::Queued => WaitDisposition::PromptQueued,
        AttemptDisposition::Cutting { deadline } => WaitDisposition::Cutting { deadline },
        AttemptDisposition::Visible { deadline } => WaitDisposition::Visible { deadline },
    }
}

fn disposition_from_wait(wait: WaitDisposition) -> AttemptDisposition {
    match wait {
        WaitDisposition::Immediate => AttemptDisposition::AwaitingSignal {
            since: Instant::now(),
        },
        WaitDisposition::PromptQueued => AttemptDisposition::Queued,
        WaitDisposition::AwaitingSignal { since } => AttemptDisposition::AwaitingSignal { since },
        WaitDisposition::Cutting { deadline } => AttemptDisposition::Cutting { deadline },
        WaitDisposition::Visible { deadline } => AttemptDisposition::Visible { deadline },
    }
}

/// Enumerate the concrete admitted ordinals in a lane set with their lane.
fn coverage_attempts(
    coverage: &LaneSet,
    wait: WaitDisposition,
    canonical: Option<&crate::egress_hostname::CanonicalHostname>,
) -> BTreeMap<Ordinal, AttemptDebt> {
    let mut attempts = BTreeMap::new();
    for range in &coverage.name.ranges {
        let mut n = range.lo.get();
        while n <= range.hi.get() {
            attempts.insert(
                Ordinal(n),
                AttemptDebt {
                    wait,
                    lane: match canonical {
                        Some(canonical) => LaneKey::Name(canonical.clone()),
                        None => LaneKey::Other,
                    },
                },
            );
            n += 1;
        }
    }
    for range in &coverage.other.ranges {
        let mut n = range.lo.get();
        while n <= range.hi.get() {
            attempts.insert(
                Ordinal(n),
                AttemptDebt {
                    wait,
                    lane: LaneKey::Other,
                },
            );
            n += 1;
        }
    }
    // Mark name ordinals with their actual lane classification (the canonical
    // hostname is not stored in the coalescer; LaneKey::Name requires one, so
    // callers that need exact lane names use the `attempts` map they already
    // hold. The coverage ranges carry the exact partition).
    attempts
}

fn canonical_for_destination(
    destination: &Option<Allowance>,
    witness: &Option<AttemptEvidence>,
) -> Option<crate::egress_hostname::CanonicalHostname> {
    let allowance = destination.clone().or_else(|| {
        witness
            .as_ref()
            .and_then(|witness| witness.name.as_ref())
            .and_then(|name| Allowance::parse(&name.name).ok())
    });
    match allowance {
        Some(Allowance::Hostname(hostname)) => Some(hostname.into_request_parts().0),
        _ => None,
    }
}

fn coverage_ordinals(coverage: &LaneSet) -> Vec<Ordinal> {
    let mut out: Vec<Ordinal> = coverage
        .name
        .ranges
        .iter()
        .chain(coverage.other.ranges.iter())
        .flat_map(|range| {
            let mut v = Vec::new();
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                v.push(Ordinal(n));
                n += 1;
            }
            v
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn lane_set_from_ordinals(ordinals: &[Ordinal], lane: &LaneKey) -> LaneSet {
    let mut coverage = LaneSet::default();
    for ordinal in ordinals {
        match lane {
            LaneKey::Name(_) => coverage.name.union_interval(*ordinal, *ordinal),
            LaneKey::Other => coverage.other.union_interval(*ordinal, *ordinal),
        }
    }
    coverage
}

/// What the helper is asked to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NotificationPayload {
    /// `agent-vm.<project_hash>.<sid>`: one banner per session, replaced in place.
    pub(crate) id: String,
    /// `agent-vm.<project_hash>`: the group a project's sessions share.
    pub(crate) thread: String,
    pub(crate) title: String,
    pub(crate) subtitle: String,
    pub(crate) body: String,
    /// `true` for a banner update that must not re-pop in front of the operator.
    pub(crate) passive: bool,
}

/// What the driver should do next, if anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DesiredState {
    /// Take the banner away.
    None,
    Post {
        payload: NotificationPayload,
        /// The entries this payload speaks for, so their acknowledgement can mark
        /// exactly them `alerted`.
        included_ids: Vec<String>,
        /// The [`Coalescer`] revision this payload was built from: the token the
        /// helper's acknowledgement has to echo back for it to settle anything.
        revision: u64,
        /// Exact covered admitted ordinals this post speaks for (internal only).
        coverage: Vec<RowCoverage>,
        /// Operation generation for this post (internal only).
        op: OpGen,
    },
}

/// What the banner needs to know about one refusal, held identically whether the
/// entry is still waiting for the prompt or already shown.
#[derive(Clone, Debug)]
struct EntryFacts {
    count: u64,
    first_ms: i64,
    last_ms: i64,
    kind: Kind,
    /// `RefusalEntry::destination_cell`, sanitized and length-bounded.
    label: String,
    /// The canonical allowance this entry's destination names, when the launcher
    /// could derive one. `n`/`never` suppression and the authoritative answer
    /// check are keyed on it.
    destination: Option<Allowance>,
    offer: EntryOffer,
    affected: bool,
    witness_ordinal: Option<Ordinal>,
    witness: Option<AttemptEvidence>,
}

impl EntryFacts {
    fn new(entry: &RefusalEntry, destination: Option<Allowance>, offer: EntryOffer) -> Self {
        Self {
            count: entry.count,
            first_ms: entry.first_ms,
            last_ms: entry.last_ms,
            kind: entry.key.kind,
            label: sanitize(&entry.destination_cell(), MAX_LABEL_CHARS),
            destination,
            offer,
            affected: false,
            witness_ordinal: None,
            witness: None,
        }
    }

    fn presented(
        entry: &RefusalEntry,
        destination: Option<Allowance>,
        offer: EntryOffer,
        witness_ordinal: Option<Ordinal>,
        witness: Option<AttemptEvidence>,
    ) -> Self {
        Self {
            count: entry.count,
            first_ms: entry.first_ms,
            last_ms: entry.last_ms,
            kind: entry.key.kind,
            label: sanitize(&entry.destination_cell(), MAX_LABEL_CHARS),
            destination,
            offer,
            affected: true,
            witness_ordinal,
            witness,
        }
    }

    /// Adopt a later report of the same entry. Returns whether anything the
    /// banner shows moved, so an unchanged repeat does not count as news.
    ///
    /// `kind` and `first_ms` are identity on the legacy path: a coalesced entry's
    /// kind and its first sighting cannot change. Affected rows carry an explicit
    /// selected `first_ms` and adopt their selected supplier even when the
    /// visible bytes match.
    fn update(&mut self, other: Self) -> bool {
        if self.affected || other.affected {
            let changed = self.count != other.count
                || self.first_ms != other.first_ms
                || self.last_ms != other.last_ms
                || self.kind != other.kind
                || self.label != other.label
                || self.offer != other.offer
                || self.destination != other.destination
                || self.witness_ordinal != other.witness_ordinal
                || self.witness != other.witness;
            *self = other;
            return changed;
        }
        let changed = self.count != other.count
            || self.last_ms != other.last_ms
            || self.label != other.label
            || self.offer != other.offer
            || self.destination != other.destination;
        self.count = other.count;
        self.last_ms = other.last_ms;
        self.label = other.label;
        self.offer = other.offer;
        self.destination = other.destination;
        changed
    }
}

/// One exact per-attempt debt entry shared by the affected coalescer structures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptDebt {
    pub(crate) wait: WaitDisposition,
    pub(crate) lane: LaneKey,
}

#[derive(Clone, Debug)]
struct NotifiedEntry {
    id: String,
    facts: EntryFacts,
    /// Historical visible banner context kept after an ignore. Excluded from
    /// ordered()/notified_ids()/payload/next post/ack settlement; cleared by a
    /// new Presented presentation so a later refusal posts normally.
    retained_context: bool,
    /// Whether a helper acknowledgement has covered this entry: an entry no
    /// banner has carried yet makes the next post active.
    alerted: bool,
    /// Exact attempts this outstanding notification speaks for (affected rows).
    coverage: LaneSet,
    /// Exact attempts settled by a matched Post ack (passive context).
    delivered: LaneSet,
    /// Operation generation that last carried this entry's coverage.
    op: Option<OpGen>,
    /// Exact per-ordinal waits/lanes for the remaining owed attempts.
    attempts: BTreeMap<Ordinal, AttemptDebt>,
    view_gen: ViewGen,
    cuts_epoch: Epoch,
}

#[derive(Clone, Debug)]
struct PendingEntry {
    facts: EntryFacts,
    disposition: AttemptDisposition,
    /// Exact covered debt and per-attempt wait (affected rows; empty/legacy otherwise).
    coverage: LaneSet,
    attempts: BTreeMap<Ordinal, AttemptDebt>,
    view_gen: ViewGen,
    cuts_epoch: Epoch,
}

/// One session's coalescer.
#[derive(Debug)]
pub(crate) struct Coalescer {
    meta: SessionMeta,
    mode: PromptMode,
    timings: Timings,
    /// Entries the banner must speak for.
    notified: HashMap<String, NotifiedEntry>,
    /// Entries whose attempt is still waiting for the prompt to decide.
    pending: HashMap<String, PendingEntry>,
    /// Signals that arrived before the entry they name (B2). A slower refusal
    /// feed must not turn a `Declined` into 5 s of waiting, nor lose an answer.
    early_signals: HashMap<String, Vec<PromptSignal>>,
    /// Highest answered count per entry. A retry carries a higher count and
    /// re-arms; the same or a lower one stays answered.
    handled_count: HashMap<String, u64>,
    /// Destinations the operator is done with (`n`/`never`), keyed on the
    /// canonical allowance the relay keys on.
    suppressed_destinations: HashSet<Allowance>,
    /// When a post was last acknowledged, for the flood interval.
    last_post_at: Option<Instant>,
    /// Bumped by every change to what the payload shows.
    ///
    /// A banner is replaced in place by ID, so an ID set cannot tell one payload
    /// from another: this counter travels with every `Post` and comes back in its
    /// acknowledgement, which is the only thing that can tell which payload was
    /// actually shown.
    revision: u64,
    /// Whether the desired payload differs from the acknowledged one.
    ///
    /// Only `notified` changes move it: a pending attempt is not in the payload,
    /// so it must not owe a post. `has_new_destination` is deliberately *not*
    /// stored beside it — it is derived from the surviving entries on every use,
    /// so an entry removed before a flush cannot leave a stale answer behind.
    dirty: bool,
    /// Monotone operation generation for affected Desktop posts (internal only;
    /// never serialized).
    next_post_op: u64,
    /// The op allocated for the current revision while it waits to be committed,
    /// so polling the same payload again returns the identical `DesiredState`.
    pending_post_op: Option<(u64, OpGen)>,
}

impl Coalescer {
    pub(crate) fn new(meta: SessionMeta, mode: PromptMode, timings: Timings) -> Self {
        Self {
            meta,
            mode,
            timings,
            notified: HashMap::new(),
            pending: HashMap::new(),
            early_signals: HashMap::new(),
            handled_count: HashMap::new(),
            suppressed_destinations: HashSet::new(),
            last_post_at: None,
            revision: 0,
            dirty: false,
            next_post_op: 1,
            pending_post_op: None,
        }
    }

    /// One refusal, as the refusal feed last reported it.
    ///
    /// `destination` is the canonical allowance a grant would name, when the
    /// launcher could derive one, and `offer` is what `LiveAllowances` says a
    /// grant could do.
    pub(crate) fn on_entry(
        &mut self,
        entry: &RefusalEntry,
        destination: Option<Allowance>,
        offer: EntryOffer,
        now: Instant,
    ) {
        if let Some(destination) = &destination
            && self.suppressed_destinations.contains(destination)
        {
            self.pending.remove(&entry.id);
            self.discard_through(&entry.id, entry.count);
            return;
        }
        if self
            .handled_count
            .get(&entry.id)
            .is_some_and(|handled| *handled >= entry.count)
        {
            self.pending.remove(&entry.id);
            self.discard_through(&entry.id, entry.count);
            return;
        }
        let facts = EntryFacts::new(entry, destination, offer);

        if let Some(notified) = self.notified.get_mut(&entry.id) {
            if notified.facts.update(facts) {
                self.payload_changed();
            }
            return;
        }
        if let Some(pending) = self.pending.get_mut(&entry.id) {
            // Not a payload change: the attempt has not been shown, so nothing
            // is owed for it yet. The count still has to be current, because it
            // is what decides which signals apply.
            pending.facts.update(facts);
            self.replay(&entry.id, entry.count);
            return;
        }
        if self.mode == PromptMode::Immediate || offer == EntryOffer::NotGrantableOrUnofferable {
            self.insert_notified(entry.id.clone(), facts);
            return;
        }
        self.pending.insert(
            entry.id.clone(),
            PendingEntry {
                facts,
                disposition: AttemptDisposition::AwaitingSignal { since: now },
                coverage: LaneSet::default(),
                attempts: BTreeMap::new(),
                view_gen: ViewGen(0),
                cuts_epoch: Epoch(0),
            },
        );
        self.replay(&entry.id, entry.count);
    }

    /// Fold one exact affected presentation. Replaces facts,
    /// count, witness and coverage from the selected postable owed set rather
    /// than accumulating an announced count. Internal only; the legacy path
    /// (`on_entry`) is untouched.
    #[allow(clippy::too_many_arguments)] // exact presentation fields from the owner
    pub(crate) fn on_affected_presented(
        &mut self,
        entry: &RefusalEntry,
        destination: Option<Allowance>,
        offer: EntryOffer,
        coverage: LaneSet,
        witness_ordinal: Option<Ordinal>,
        witness: Option<AttemptEvidence>,
        view_gen: ViewGen,
        cuts_epoch: Epoch,
        now: Instant,
    ) {
        if let Some(destination) = &destination
            && self.suppressed_destinations.contains(destination)
        {
            self.on_affected_quiet(&entry.id, QuietReason::AllExcluded, now);
            return;
        }
        let canonical = canonical_for_destination(&destination, &witness);
        let facts = EntryFacts::presented(entry, destination, offer, witness_ordinal, witness);
        let fresh_attempts = |coverage: &LaneSet, wait: WaitDisposition| {
            coverage_attempts(coverage, wait, canonical.as_ref())
        };
        if let Some(notified) = self.notified.get_mut(&entry.id) {
            let was_retained = notified.retained_context;
            if was_retained {
                notified.retained_context = false;
            }
            let coverage_changed = was_retained || notified.coverage != coverage;
            let changed = notified.facts.update(facts);
            if coverage_changed {
                notified.coverage = coverage.clone();
                notified.attempts = fresh_attempts(&coverage, WaitDisposition::Immediate);
                notified.delivered = LaneSet::default();
                notified.op = None;
            }
            notified.view_gen = view_gen;
            notified.cuts_epoch = cuts_epoch;
            if changed || coverage_changed {
                self.payload_changed();
            }
            return;
        }
        if let Some(pending) = self.pending.get_mut(&entry.id) {
            let coverage_changed = pending.coverage != coverage;
            let changed = pending.facts.update(facts);
            if coverage_changed {
                let default_wait = wait_from_disposition(pending.disposition);
                let mut attempts = fresh_attempts(&coverage, default_wait);
                for (ordinal, debt) in attempts.iter_mut() {
                    if let Some(old) = pending.attempts.get(ordinal) {
                        debt.wait = old.wait;
                    }
                }
                pending.attempts = attempts;
                pending.coverage = coverage;
            }
            pending.view_gen = view_gen;
            pending.cuts_epoch = cuts_epoch;
            let count = self.pending.get(&entry.id).map_or(0, |p| p.facts.count);
            let _ = changed;
            self.replay(&entry.id, count);
            return;
        }
        if self.mode == PromptMode::Immediate || offer == EntryOffer::NotGrantableOrUnofferable {
            let attempts = fresh_attempts(&coverage, WaitDisposition::Immediate);
            let mut entry = NotifiedEntry {
                id: entry.id.clone(),
                facts,
                retained_context: false,
                alerted: false,
                coverage: coverage.clone(),
                delivered: LaneSet::default(),
                op: None,
                attempts,
                view_gen,
                cuts_epoch,
            };
            // A fresh notification always changes the payload.
            let id = entry.id.clone();
            entry.id = id;
            self.notified.insert(entry.id.clone(), entry);
            self.payload_changed();
            return;
        }
        let wait = WaitDisposition::AwaitingSignal { since: now };
        let id = entry.id.clone();
        let attempts = fresh_attempts(&coverage, wait);
        self.pending.insert(
            id.clone(),
            PendingEntry {
                facts,
                disposition: AttemptDisposition::AwaitingSignal { since: now },
                coverage,
                attempts,
                view_gen,
                cuts_epoch,
            },
        );
        let count = self.pending.get(&id).map_or(0, |p| p.facts.count);
        self.replay(&id, count);
    }

    /// Final reconciliation composition seam: the caller already selected only
    /// reconciled postable `Owed` attempts (`wait.postable(finish_now)`), so the
    /// row is placed/updated in `notified` ready for the one final post.
    #[allow(clippy::too_many_arguments)] // exact final presentation fields from the owner
    pub(crate) fn on_affected_final(
        &mut self,
        entry: &RefusalEntry,
        destination: Option<Allowance>,
        offer: EntryOffer,
        coverage: LaneSet,
        witness_ordinal: Option<Ordinal>,
        witness: Option<AttemptEvidence>,
        view_gen: ViewGen,
        cuts_epoch: Epoch,
        now: Instant,
    ) {
        let facts = EntryFacts::presented(entry, destination, offer, witness_ordinal, witness);
        let attempts = coverage_attempts(&coverage, WaitDisposition::Immediate, None);
        if let Some(notified) = self.notified.get_mut(&entry.id) {
            notified.facts.update(facts);
            notified.retained_context = false;
            notified.delivered = LaneSet::default();
            notified.op = None;
            notified.coverage = coverage;
            notified.attempts = attempts;
            notified.view_gen = view_gen;
            notified.cuts_epoch = cuts_epoch;
            self.payload_changed();
            return;
        }
        self.pending.remove(&entry.id);
        self.notified.insert(
            entry.id.clone(),
            NotifiedEntry {
                id: entry.id.clone(),
                facts,
                retained_context: false,
                alerted: false,
                coverage,
                delivered: LaneSet::default(),
                op: None,
                attempts,
                view_gen,
                cuts_epoch,
            },
        );
        self.payload_changed();
        let _ = now;
    }

    /// Settle only the exact affected coverage (admitted ordinals) from an
    /// owner-recorded answer receipt; newer/stale incarnations are untouched.
    pub(crate) fn on_answered_affected_exact(
        &mut self,
        entry_id: &str,
        coverage: &LaneSet,
        destination: &Allowance,
        suppress_destination: bool,
    ) {
        if suppress_destination {
            self.suppressed_destinations.insert(destination.clone());
            let _ = self.drop_destination(destination);
            self.early_signals.remove(entry_id);
        }
        let mut changed = false;
        if let Some(pending) = self.pending.get_mut(entry_id) {
            subtract_coverage(&mut pending.coverage, coverage, &mut pending.attempts);
            if pending.coverage.is_empty() {
                self.pending.remove(entry_id);
            }
        }
        if let Some(entry) = self.notified.get_mut(entry_id) {
            subtract_coverage(&mut entry.coverage, coverage, &mut entry.attempts);
            if entry.coverage.is_empty() {
                changed = self.notified.remove(entry_id).is_some();
            } else {
                changed = true;
            }
        }
        if changed {
            self.payload_changed();
        }
    }

    /// AlreadyAnswered exact coverage: settle covered Name-lane ordinals only.
    pub(crate) fn on_already_answered_affected_exact(
        &mut self,
        entry_id: &str,
        coverage: &LaneSet,
    ) {
        let name_only = LaneSet {
            name: coverage.name.clone(),
            ..Default::default()
        };
        let mut changed = false;
        if let Some(pending) = self.pending.get_mut(entry_id) {
            subtract_coverage(&mut pending.coverage, &name_only, &mut pending.attempts);
            if pending.coverage.is_empty() {
                self.pending.remove(entry_id);
            }
        }
        if let Some(entry) = self.notified.get_mut(entry_id) {
            subtract_coverage(&mut entry.coverage, &name_only, &mut entry.attempts);
            if entry.coverage.is_empty() {
                changed = self.notified.remove(entry_id).is_some();
            } else {
                changed = true;
            }
        }
        if changed {
            self.payload_changed();
        }
    }

    /// Retire an affected row with no selected debt (Quiet/Withdraw). Preserves
    /// answers/never; Settled keeps only an already-acknowledged passive banner
    /// context and never creates new debt.
    pub(crate) fn on_affected_quiet(&mut self, entry_id: &str, reason: QuietReason, now: Instant) {
        if reason == QuietReason::Ignored {
            self.on_affected_quiet_ignored(entry_id, false, now);
            return;
        }
        self.early_signals.remove(entry_id);
        self.pending.remove(entry_id);
        match reason {
            QuietReason::Ignored => unreachable!(),
            QuietReason::Settled => {
                let remove = self
                    .notified
                    .get(entry_id)
                    .is_some_and(|entry| !entry.alerted);
                if remove {
                    self.notified.remove(entry_id);
                    self.payload_changed();
                } else if let Some(notified) = self.notified.get_mut(entry_id) {
                    // Preserve the acknowledged passive banner context; debt
                    // selection is retired without allocating a new post.
                    notified.coverage = LaneSet::default();
                    notified.attempts.clear();
                }
            }
            QuietReason::AllExcluded | QuietReason::Cut => {
                if self.notified.remove(entry_id).is_some() {
                    self.payload_changed();
                }
            }
        }
    }

    /// Quiet `Ignored` retirement: a handed-off/acknowledged banner keeps only
    /// retained context (never active debt, never a Remove); a pre-handoff or
    /// unalerted entry is removed so a pending post recomputes without it.
    pub(crate) fn on_affected_quiet_ignored(
        &mut self,
        entry_id: &str,
        keep_context: bool,
        _now: Instant,
    ) {
        self.early_signals.remove(entry_id);
        self.pending.remove(entry_id);
        if keep_context {
            if let Some(notified) = self.notified.get_mut(entry_id) {
                notified.retained_context = true;
                notified.coverage = LaneSet::default();
                notified.attempts.clear();
                notified.delivered = LaneSet::default();
                notified.op = None;
            }
        } else if self.notified.remove(entry_id).is_some() {
            self.pending_post_op = None;
            self.payload_changed();
        }
    }

    /// Whether this entry has an acknowledged banner context.
    pub(crate) fn entry_alerted(&self, entry_id: &str) -> bool {
        self.notified
            .get(entry_id)
            .is_some_and(|entry| entry.alerted)
    }

    /// Whether this entry is retained historical context.
    #[cfg(test)]
    pub(crate) fn is_retained(&self, entry_id: &str) -> bool {
        self.notified
            .get(entry_id)
            .is_some_and(|entry| entry.retained_context)
    }

    /// Incomplete presentation: no offer/post for new debt; preserve only
    /// existing acknowledged context, retire pending/early/timers.
    pub(crate) fn on_affected_incomplete(&mut self, entry_id: &str) {
        self.early_signals.remove(entry_id);
        self.pending.remove(entry_id);
        let remove = self
            .notified
            .get(entry_id)
            .is_some_and(|entry| !entry.alerted);
        if remove {
            self.notified.remove(entry_id);
            self.payload_changed();
        } else if let Some(notified) = self.notified.get_mut(entry_id) {
            notified.coverage = LaneSet::default();
            notified.attempts.clear();
        }
    }

    /// Commit a post's operation/coverage under the coalescer (called after the
    /// spawn recheck/handoff fence and before `seq += 1`/send).
    pub(crate) fn on_post_committed(&mut self, op: OpGen, coverage: &[RowCoverage]) {
        if self.pending_post_op.is_some_and(|(_, o)| o == op) {
            self.pending_post_op = None;
        }
        for row in coverage {
            if let Some(entry) = self.notified.get_mut(&row.id)
                && entry.facts.affected
            {
                entry.op = Some(op);
                entry.coverage = row.lanes.clone();
                entry.view_gen = row.view_gen;
                entry.cuts_epoch = row.cuts_epoch;
            }
        }
    }

    /// Exact matching Post acknowledgement: settles only the covered
    /// still-`InFlight(op)` attempts to `Delivered` and removes them from owed
    /// selection. Presence/ID alone never settles. Legacy rows keep the existing
    /// `on_post_acked` semantics when no exact op/coverage is supplied.
    #[allow(clippy::too_many_arguments)] // exact Post receipt identity and coverage
    pub(crate) fn on_post_acked_exact(
        &mut self,
        included_ids: &[String],
        revision: u64,
        acked_at: Instant,
        op: OpGen,
        seq: u64,
        kind: OpKind,
        banner_id: &str,
        coverage: &[RowCoverage],
    ) {
        let _ = (seq, kind, banner_id);
        for row in coverage {
            if let Some(entry) = self.notified.get_mut(&row.id) {
                if !entry.facts.affected || entry.retained_context {
                    continue;
                }
                if entry.op != Some(op) {
                    continue;
                }
                let covered = coverage_ordinals(&row.lanes);
                let mut settled = LaneSet::default();
                for ordinal in covered {
                    if let Some(debt) = entry.attempts.remove(&ordinal) {
                        match debt.lane {
                            LaneKey::Name(_) => settled.name.union_interval(ordinal, ordinal),
                            LaneKey::Other => settled.other.union_interval(ordinal, ordinal),
                        }
                    } else if entry.coverage.contains(ordinal) {
                        // Lane partition is carried in the coverage lanes; keep
                        // the settled ordinal in the matching lane.
                        if row.lanes.name.contains(ordinal) {
                            settled.name.union_interval(ordinal, ordinal);
                        } else {
                            settled.other.union_interval(ordinal, ordinal);
                        }
                    }
                }
                // Remove settled ordinals from remaining coverage.
                let mut remaining = LaneSet::default();
                for range in entry.coverage.name.ranges.clone() {
                    for ordinal in coverage_ordinals(&LaneSet {
                        name: crate::refusal::announcement::LaneCoverage {
                            ranges: vec![range],
                        },
                        ..Default::default()
                    }) {
                        if !settled.contains(ordinal) {
                            remaining.name.union_interval(ordinal, ordinal);
                        }
                    }
                }
                for range in entry.coverage.other.ranges.clone() {
                    for ordinal in coverage_ordinals(&LaneSet {
                        other: crate::refusal::announcement::LaneCoverage {
                            ranges: vec![range],
                        },
                        ..Default::default()
                    }) {
                        if !settled.contains(ordinal) {
                            remaining.other.union_interval(ordinal, ordinal);
                        }
                    }
                }
                entry.coverage = remaining;
                for range in settled.name.ranges {
                    entry.delivered.name.union_interval(range.lo, range.hi);
                }
                for range in settled.other.ranges {
                    entry.delivered.other.union_interval(range.lo, range.hi);
                }
            }
        }
        for id in included_ids {
            if let Some(entry) = self.notified.get_mut(id)
                && !entry.retained_context
            {
                entry.alerted = true;
            }
        }
        self.last_post_at = Some(acked_at);
        if revision == self.revision {
            self.dirty = false;
        }
    }

    /// A failed/unknown/abandoned Post releases its uncommitted or in-flight
    /// affected op back to owed selection without settling anything.
    pub(crate) fn on_post_failed(&mut self, op: OpGen, coverage: &[RowCoverage]) {
        if self.pending_post_op.is_some_and(|(_, o)| o == op) {
            self.pending_post_op = None;
        }
        for row in coverage {
            if let Some(entry) = self.notified.get_mut(&row.id)
                && entry.facts.affected
                && !entry.retained_context
                && entry.op == Some(op)
            {
                entry.op = None;
                // Owed debt stays in `coverage`/`attempts`; mark dirty so it
                // posts again once a helper is available.
                self.dirty = true;
            }
        }
    }

    /// Whether an affected row is currently represented in coalescer state.
    pub(crate) fn affected_coverage(&self, entry_id: &str) -> Option<(LaneSet, Option<OpGen>)> {
        if let Some(entry) = self.notified.get(entry_id) {
            if entry.facts.affected {
                return Some((entry.coverage.clone(), entry.op));
            }
            return Some((self.legacy_coverage(entry.facts.count), entry.op));
        }
        if let Some(pending) = self.pending.get(entry_id) {
            if pending.facts.affected {
                return Some((pending.coverage.clone(), None));
            }
            return Some((self.legacy_coverage(pending.facts.count), None));
        }
        None
    }

    fn legacy_coverage(&self, count: u64) -> LaneSet {
        let mut coverage = LaneSet::default();
        if count > 0 {
            coverage.other.union_interval(Ordinal(1), Ordinal(count));
        }
        coverage
    }

    /// Pending entry IDs whose disposition is postable at `now`, matching
    /// `promote_expired`'s exact predicate; used by the active driver to refresh
    /// their exact presentation at the promotion seam.
    pub(crate) fn due_pending_ids(&self, now: Instant) -> Vec<String> {
        self.pending
            .iter()
            .filter(|(_, pending)| {
                if pending.facts.affected && !pending.attempts.is_empty() {
                    pending
                        .attempts
                        .values()
                        .any(|attempt| attempt.wait.postable(now, self.timings.cut_backstop))
                } else {
                    pending
                        .disposition
                        .deadline(&self.timings)
                        .is_some_and(|deadline| deadline <= now)
                }
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Exact cold Desktop pending/notified/early-signal state for the owner's
    /// `ColdLedger`. Internal only; never serialized.
    pub(crate) fn cold_pending_map(&self) -> HashMap<String, ColdPendingRow> {
        self.cold_pending_map_with(&|_| None)
    }

    /// Cold Desktop pending rows with bounded legacy expansion: a legacy row
    /// only carries per-attempt dispositions for its retained attempt history
    /// (at most 64), never an unbounded `[1,count]` shadow obligation table and
    /// never per-attempt rows for non-history destinations.
    pub(crate) fn cold_pending_map_with(
        &self,
        history_len: &impl Fn(&str) -> Option<usize>,
    ) -> HashMap<String, ColdPendingRow> {
        let mut out = HashMap::new();
        for (id, pending) in &self.pending {
            let mut row = ColdPendingRow::default();
            if pending.facts.affected || !pending.attempts.is_empty() {
                row.coverage = pending.coverage.clone();
                for (ordinal, debt) in &pending.attempts {
                    row.attempts.insert(
                        *ordinal,
                        ColdPendingAttempt {
                            disposition: debt.wait,
                            lane: debt.lane.clone(),
                        },
                    );
                }
            } else {
                row.coverage = self.legacy_coverage(pending.facts.count);
                let wait = wait_from_disposition(pending.disposition);
                if let Some(retained) = history_len(id) {
                    let capped =
                        pending.facts.count.min(retained as u64).min(
                            crate::refusal::announcement::MAX_RETAINED_ATTEMPTS_PER_ROW as u64,
                        );
                    for ordinal in 1..=capped {
                        row.attempts.insert(
                            Ordinal(ordinal),
                            ColdPendingAttempt {
                                disposition: wait,
                                lane: LaneKey::Other,
                            },
                        );
                    }
                }
            }
            out.insert(id.clone(), row);
        }
        out
    }

    pub(crate) fn cold_notified_map(&self) -> HashMap<String, ColdNotifiedRow> {
        let mut out = HashMap::new();
        for (id, entry) in &self.notified {
            let coverage = if entry.facts.affected {
                entry.coverage.clone()
            } else {
                self.legacy_coverage(entry.facts.count)
            };
            out.insert(
                id.clone(),
                ColdNotifiedRow {
                    coverage,
                    delivered: entry.delivered.clone(),
                    alerted: entry.alerted,
                    op: entry.op,
                },
            );
        }
        out
    }

    pub(crate) fn cold_early_signals(&self) -> HashMap<String, Vec<PromptSignal>> {
        self.early_signals.clone()
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn dirty(&self) -> bool {
        self.dirty
    }

    pub(crate) fn last_post_at(&self) -> Option<Instant> {
        self.last_post_at
    }

    pub(crate) fn destination_snapshot(&self) -> HashMap<String, Allowance> {
        let mut out = HashMap::new();
        for (id, entry) in &self.notified {
            if let Some(destination) = &entry.facts.destination {
                out.insert(id.clone(), destination.clone());
            }
        }
        for (id, entry) in &self.pending {
            if let Some(destination) = &entry.facts.destination {
                out.insert(id.clone(), destination.clone());
            }
        }
        out
    }

    /// Whether an affected row's pending entry still has a non-postable wait
    /// (unexpired Cutting/Visible/AwaitingSignal, or PromptQueued). Used by the
    /// fixed-declaration overlay refresh so a zero-selected presentation during an
    /// unexpired wait does not retire the consumer's pending debt.
    pub(crate) fn pending_waiting(&self, entry_id: &str, now: Instant, timings: &Timings) -> bool {
        let Some(pending) = self.pending.get(entry_id) else {
            return false;
        };
        if !pending.attempts.is_empty() {
            pending
                .attempts
                .values()
                .any(|attempt| !attempt.wait.postable(now, timings.cut_backstop))
        } else {
            pending
                .disposition
                .deadline(timings)
                .is_some_and(|deadline| deadline > now)
        }
    }

    /// Exact coverage currently spoken for by an affected row (for receipts).
    pub(crate) fn row_coverage(&self, entry_id: &str) -> Option<LaneSet> {
        self.affected_coverage(entry_id)
            .map(|(coverage, _)| coverage)
    }

    pub(crate) fn entry_destination(&self, entry_id: &str) -> Option<Allowance> {
        self.notified
            .get(entry_id)
            .and_then(|entry| entry.facts.destination.clone())
            .or_else(|| {
                self.pending
                    .get(entry_id)
                    .and_then(|entry| entry.facts.destination.clone())
            })
    }

    pub(crate) fn entry_is_affected(&self, entry_id: &str) -> bool {
        self.notified
            .get(entry_id)
            .is_some_and(|entry| entry.facts.affected)
            || self
                .pending
                .get(entry_id)
                .is_some_and(|entry| entry.facts.affected)
    }

    /// One prompt lifecycle signal.
    ///
    /// A signal naming an attempt newer than the entry last reported is kept
    /// until [`Self::on_entry`] catches up, exactly like a signal that arrives
    /// before its entry: a retry the refusal feed has not reported yet is still a
    /// retry. A signal naming an attempt the entry has already retried past is
    /// dropped, because its timing belongs to that attempt and not this one.
    ///
    /// An answer is not buffered or dropped: it disposes of the attempt it names
    /// and is applied whenever it arrives.
    /// Current presentation view generation for an affected row, if held.
    pub(crate) fn affected_view_gen(&self, entry_id: &str) -> Option<ViewGen> {
        if let Some(entry) = self.notified.get(entry_id) {
            if entry.facts.affected {
                return Some(entry.view_gen);
            }
            return None;
        }
        if let Some(entry) = self.pending.get(entry_id)
            && entry.facts.affected
        {
            return Some(entry.view_gen);
        }
        None
    }

    pub(crate) fn on_prompt_signal(&mut self, signal: PromptSignal) {
        if let Some(projection) = signal.projection() {
            match self.current_view_gen_for_signal(&signal) {
                Some(current) if current != projection.view_gen => return,
                None => {
                    self.buffer(signal);
                    return;
                }
                Some(_) => {}
            }
        }
        match signal {
            PromptSignal::InputEnded { .. } => {
                self.mode = PromptMode::Immediate;
                let waiting: Vec<String> = self.pending.keys().cloned().collect();
                for id in waiting {
                    self.promote(&id);
                }
            }
            PromptSignal::Answered {
                entry_id,
                count,
                destination,
                suppress_destination,
                ..
            } => {
                self.on_answered(&entry_id, count, &destination, suppress_destination);
            }
            PromptSignal::AlreadyAnswered {
                entry_id,
                count,
                destination,
                ..
            } => {
                self.on_already_answered(&entry_id, count, &destination);
            }
            other => {
                let Some((entry_id, count)) = other.identity().map(|(id, n)| (id.to_owned(), n))
                else {
                    return;
                };
                match self.known_count(&entry_id) {
                    // The entry has not been reported yet.
                    None => self.buffer(other),
                    // A retry the refusal feed has not reported yet.
                    Some(known) if count > known => self.buffer(other),
                    // A superseded attempt: its disposition would move the
                    // current attempt's timing (a stale `Shown` would restart the
                    // grace, a stale `Declined` would post with none).
                    Some(known) if count < known => {}
                    Some(_) => self.apply(other),
                }
            }
        }
    }

    /// The authoritative answer: `LiveAllowances::answered` holds this
    /// destination, so no banner may keep speaking for it.
    ///
    /// Returns whether an entry was showing, so a driver knows a `Remove` may now
    /// be due. Deliberately *not* a `suppressed_destination`: only the operator's
    /// `n`/`never` is a suppression, and `answered()` is also true when the answer
    /// set is full.
    pub(crate) fn on_answered_destination(&mut self, destination: &Allowance) -> bool {
        let dropped = self.drop_destination(destination);
        if dropped {
            self.payload_changed();
        }
        dropped
    }

    /// The helper acknowledged the post that carried `revision`.
    ///
    /// The plan's signature is `on_post_acked(included_ids, acked_at)`; the
    /// revision is added here (recorded deviation) because banner state may
    /// advance only for the payload the helper actually acknowledged (B6), and an
    /// ID set cannot identify a payload — one banner per session is replaced in
    /// place, so two different payloads carry the same IDs. A driver that only
    /// reported the IDs had to rely on an unstated rule that nothing else was in
    /// flight; a token states the contract in the signature instead.
    ///
    /// Still only reachable after a real `Posted { ok: true }`: nothing here may
    /// run on a request that was merely written.
    pub(crate) fn on_post_acked(
        &mut self,
        included_ids: &[String],
        revision: u64,
        acked_at: Instant,
    ) {
        for id in included_ids {
            if let Some(entry) = self.notified.get_mut(id) {
                entry.alerted = true;
            }
        }
        self.last_post_at = Some(acked_at);
        // An acknowledgement for an older payload settles nothing: whatever moved
        // since then is still owed.
        if revision == self.revision {
            self.dirty = false;
        }
    }

    /// The helper acknowledged taking the banner away.
    ///
    /// A remove means no banner exists, so an entry that arrived while the remove
    /// was in flight has never been in one: it must post, and it must post
    /// actively. The flood anchor goes with the banner — the next post opens one
    /// rather than updating one.
    pub(crate) fn on_remove_acked(&mut self) {
        self.last_post_at = None;
        let mut removed_any = false;
        // Affected delivered-only entries are passive context: clearing banner
        // presence must not re-post them or create new debt. Keep only
        // entries that still carry owed coverage, and re-post those actively.
        let ids: Vec<String> = self.notified.keys().cloned().collect();
        for id in ids {
            let keep = self.notified.get(&id).is_some_and(|entry| {
                if entry.retained_context {
                    false
                } else if entry.facts.affected {
                    !entry.coverage.is_empty()
                } else {
                    true
                }
            });
            if !keep {
                self.notified.remove(&id);
                removed_any = true;
            }
        }
        for entry in self.notified.values_mut() {
            entry.alerted = false;
        }
        self.dirty = !self.notified.is_empty();
        if removed_any && self.dirty {
            self.payload_changed();
        }
    }

    /// The earliest instant at which [`Self::poll_desired`] could have something
    /// new to say, for the driver's timer.
    ///
    /// A deadline that has already passed returns `now`, not `None`: a driver that
    /// recomputes its timer before polling would otherwise wait for an unrelated
    /// event to notice work it already has.
    pub(crate) fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let deadlines = |pending: &PendingEntry| -> Vec<Instant> {
            if pending.facts.affected && !pending.attempts.is_empty() {
                pending
                    .attempts
                    .values()
                    .filter_map(|attempt| wait_deadline(attempt.wait, &self.timings))
                    .collect()
            } else {
                pending
                    .disposition
                    .deadline(&self.timings)
                    .into_iter()
                    .collect()
            }
        };
        let due = self
            .pending
            .values()
            .any(|pending| deadlines(pending).iter().any(|d| *d <= now));
        if due {
            return Some(now);
        }
        let waiting = self
            .pending
            .values()
            .flat_map(deadlines)
            .filter(|deadline| *deadline > now)
            .min();
        let flood = self
            .last_post_at
            .map(|posted| posted + self.timings.min_post_interval)
            .filter(|ready| *ready > now)
            .filter(|_| self.dirty && !self.notified.is_empty());
        match (waiting, flood) {
            (Some(waiting), Some(flood)) => Some(waiting.min(flood)),
            (waiting, flood) => waiting.or(flood),
        }
    }

    /// The next state the helper should be in, when it changes.
    ///
    /// `banner_acked_present` is the acknowledgement state the driver holds:
    /// `false` means the helper has not confirmed a banner, so nothing may be
    /// taken away and the next post must be active.
    pub(crate) fn poll_desired(
        &mut self,
        now: Instant,
        banner_acked_present: bool,
        ended: bool,
    ) -> Option<DesiredState> {
        self.promote_expired(now);
        if self.notified.is_empty() {
            if banner_acked_present {
                return Some(DesiredState::None);
            }
            // Nothing shown, nothing owed: a post would carry no entry at all.
            self.dirty = false;
            return Option::None;
        }
        if !self.has_active_notified() {
            // Only retained historical context: never post, never remove.
            return Option::None;
        }
        if !self.dirty {
            return Option::None;
        }
        let ready = !banner_acked_present
            || self
                .last_post_at
                .is_none_or(|posted| now >= posted + self.timings.min_post_interval)
            || ended;
        if !ready {
            return Option::None;
        }
        Some(self.post(ended, banner_acked_present))
    }

    /// The session is ending.
    ///
    /// One documented exception to flood control: an owed banner is flushed
    /// immediately, because a short-lived run would otherwise lose its last
    /// refusals. An attempt still waiting for a *live* question is not promoted —
    /// a normal exit must not turn an unexpired question into a teardown banner —
    /// and a teardown never removes a banner.
    pub(crate) fn on_session_end(
        &mut self,
        now: Instant,
        banner_acked_present: bool,
    ) -> Option<DesiredState> {
        self.promote_expired(now);
        if !self.dirty || !self.has_active_notified() {
            return Option::None;
        }
        Some(self.post(true, banner_acked_present))
    }

    /// The payload for the entries held now, carrying the revision it speaks for
    /// so [`Self::on_post_acked`] can tell whether it is still current.
    fn post(&mut self, ended: bool, banner_acked_present: bool) -> DesiredState {
        let passive = banner_acked_present && !self.has_new_destination();
        let op = match self.pending_post_op {
            Some((revision, op)) if revision == self.revision => op,
            _ => {
                let op = OpGen(self.next_post_op);
                self.next_post_op = self.next_post_op.saturating_add(1);
                self.pending_post_op = Some((self.revision, op));
                op
            }
        };
        let ordered = self.ordered();
        let project_name = sanitize(&self.meta.project_name, MAX_LABEL_CHARS);
        let project_hash = sanitize(&self.meta.project_hash, MAX_LABEL_CHARS);
        let session = self.meta.session_id.as_str();
        let (title, body) = match ordered.as_slice() {
            [only] => (single_title(only), single_body(only, ended)),
            many => (multi_title(many.len(), &project_name), multi_body(many)),
        };
        let mut coverage: Vec<RowCoverage> = Vec::new();
        for entry in ordered {
            let lanes = if entry.facts.affected {
                entry.coverage.clone()
            } else {
                self.legacy_coverage(entry.facts.count)
            };
            coverage.push(RowCoverage {
                id: entry.id.clone(),
                view_gen: entry.view_gen,
                cuts_epoch: entry.cuts_epoch,
                lanes,
            });
        }
        DesiredState::Post {
            payload: NotificationPayload {
                id: format!("agent-vm.{project_hash}.{session}"),
                thread: format!("agent-vm.{project_hash}"),
                title,
                subtitle: format!("{project_name} · session {session}"),
                body,
                passive,
            },
            included_ids: self.notified_ids(),
            revision: self.revision,
            coverage,
            op,
        }
    }

    /// Record a change to what the banner shows. The one place `dirty` and
    /// [`Self::revision`] move.
    fn payload_changed(&mut self) {
        self.revision += 1;
        self.dirty = true;
    }

    fn has_active_notified(&self) -> bool {
        self.notified.values().any(|entry| !entry.retained_context)
    }

    /// Whether a surviving entry has never been in an acknowledged banner. Derived
    /// on every call so a removed entry cannot leave a stale answer behind.
    fn has_new_destination(&self) -> bool {
        self.notified
            .values()
            .filter(|entry| !entry.retained_context)
            .any(|entry| !entry.alerted)
    }

    /// The entries in the order the wording uses: most repeated first, then first
    /// seen, then ID so a tie is stable.
    fn ordered(&self) -> Vec<&NotifiedEntry> {
        let mut ordered: Vec<&NotifiedEntry> = self
            .notified
            .values()
            .filter(|entry| !entry.retained_context)
            .collect();
        ordered.sort_by(|left, right| {
            right
                .facts
                .count
                .cmp(&left.facts.count)
                .then(left.facts.first_ms.cmp(&right.facts.first_ms))
                .then(left.id.cmp(&right.id))
        });
        ordered
    }

    fn notified_ids(&self) -> Vec<String> {
        sorted(
            self.notified
                .iter()
                .filter(|(_, entry)| !entry.retained_context)
                .map(|(id, _)| id.as_str()),
        )
    }

    fn insert_notified(&mut self, id: String, facts: EntryFacts) {
        self.notified.insert(
            id.clone(),
            NotifiedEntry {
                id,
                facts,
                retained_context: false,
                alerted: false,
                coverage: LaneSet::default(),
                delivered: LaneSet::default(),
                op: None,
                attempts: BTreeMap::new(),
                view_gen: ViewGen(0),
                cuts_epoch: Epoch(0),
            },
        );
        self.payload_changed();
    }

    /// Promote every waiting attempt whose deadline has passed. `Queued` has no
    /// deadline and so never promotes.
    fn promote_expired(&mut self, now: Instant) {
        let expired: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                if pending.facts.affected && !pending.attempts.is_empty() {
                    pending
                        .attempts
                        .values()
                        .any(|attempt| attempt.wait.postable(now, self.timings.cut_backstop))
                } else {
                    pending
                        .disposition
                        .deadline(&self.timings)
                        .is_some_and(|deadline| deadline <= now)
                }
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.promote(&id);
        }
    }

    fn promote(&mut self, entry_id: &str) -> bool {
        let Some(pending) = self.pending.remove(entry_id) else {
            return false;
        };
        let facts = pending.facts;
        // A promoted affected attempt is postable now; keep its exact coverage.
        if facts.affected {
            // leave facts intact
        }
        let id = entry_id.to_owned();
        let existed = self.notified.contains_key(&id);
        if existed {
            if let Some(existing) = self.notified.get_mut(&id) {
                let changed = existing.facts.update(facts);
                if existing.coverage != pending.coverage {
                    existing.coverage = pending.coverage.clone();
                    existing.attempts = pending.attempts.clone();
                    existing.view_gen = pending.view_gen;
                    existing.cuts_epoch = pending.cuts_epoch;
                    self.payload_changed();
                } else if changed {
                    self.payload_changed();
                }
            }
        } else {
            self.notified.insert(
                id.clone(),
                NotifiedEntry {
                    id,
                    facts,
                    retained_context: false,
                    alerted: false,
                    coverage: pending.coverage,
                    delivered: LaneSet::default(),
                    op: None,
                    attempts: pending.attempts,
                    view_gen: pending.view_gen,
                    cuts_epoch: pending.cuts_epoch,
                },
            );
            self.payload_changed();
        }
        true
    }

    /// `LiveAllowances` already holds this destination, so the attempt was
    /// answered elsewhere: it is dropped, never posted. Unlike [`Self::on_answered`]
    /// there is no deadline to compare — the answer is older than the signal — so
    /// nothing of this attempt stays owed.
    fn on_already_answered(&mut self, entry_id: &str, count: u64, destination: &Allowance) {
        self.note_handled(entry_id, count);
        let affected = self.entry_is_affected(entry_id);
        if affected {
            let mut changed = false;
            if let Some(pending) = self.pending.get_mut(entry_id)
                && count >= pending.facts.count
            {
                remove_destination_attempts(
                    &mut pending.coverage,
                    &mut pending.attempts,
                    destination,
                    pending.facts.destination.as_ref(),
                );
                if pending.coverage.is_empty() {
                    self.pending.remove(entry_id);
                }
            }
            if let Some(entry) = self.notified.get_mut(entry_id)
                && count >= entry.facts.count
            {
                remove_destination_attempts(
                    &mut entry.coverage,
                    &mut entry.attempts,
                    destination,
                    entry.facts.destination.as_ref(),
                );
                if entry.coverage.is_empty() {
                    changed = self.notified.remove(entry_id).is_some();
                } else {
                    changed = true;
                }
            }
            changed |= self.drop_destination(destination);
            if changed {
                self.payload_changed();
            }
            return;
        }
        self.pending.remove(entry_id);
        let mut changed = self.notified.remove(entry_id).is_some();
        changed |= self.drop_destination(destination);
        if changed {
            self.payload_changed();
        }
    }

    /// Record the highest answered count for an entry.
    fn note_handled(&mut self, entry_id: &str, count: u64) {
        let full = self.handled_count.len() >= MAX_ENTRIES_PER_SESSION;
        match self.handled_count.get_mut(entry_id) {
            Some(handled) => *handled = (*handled).max(count),
            None if !full => {
                self.handled_count.insert(entry_id.to_owned(), count);
            }
            // The same bound the refusal table keeps: a session past it has
            // already lost entries, so a count that cannot be recorded protects
            // no entry that exists.
            None => {}
        }
    }

    /// The operator answered this attempt: a submitted line, Esc, Ctrl-C or
    /// `n`/`never`.
    ///
    /// The answer's instant deliberately decides nothing (a deviation from the
    /// plan's `deadline >= observed_at` tie rule, recorded because that rule made
    /// the outcome depend on whether the driver drained the signal before or after
    /// the poll that posted): the banner exists only because nobody answered, so an
    /// answer observed at any time disposes of the attempt it names. An entry the
    /// guest has already retried past this count keeps its newer attempt intact —
    /// the count is what scopes it, not the clock.
    fn on_answered(
        &mut self,
        entry_id: &str,
        count: u64,
        destination: &Allowance,
        suppress_destination: bool,
    ) {
        self.note_handled(entry_id, count);
        let affected = self.entry_is_affected(entry_id);
        let mut changed = false;
        if suppress_destination {
            self.suppressed_destinations.insert(destination.clone());
            changed |= self.drop_destination(destination);
            self.early_signals.remove(entry_id);
        }
        if affected && suppress_destination {
            if changed {
                self.payload_changed();
            }
            return;
        }
        if affected && !suppress_destination {
            // Affected count-scoped answer settles only the exact covered
            // admitted ordinals of this incarnation, never a neighboring attempt.
            let mut settled_any = false;
            if let Some(pending) = self.pending.get_mut(entry_id)
                && count >= pending.facts.count
            {
                pending.coverage = LaneSet::default();
                pending.attempts.clear();
                settled_any = true;
            }
            if settled_any {
                self.pending.remove(entry_id);
            }
            if let Some(entry) = self.notified.get_mut(entry_id)
                && count >= entry.facts.count
            {
                entry.coverage = LaneSet::default();
                entry.attempts.clear();
                settled_any = true;
            }
            if settled_any && self.notified.remove(entry_id).is_some() {
                changed = true;
            }
            if suppress_destination {
                // Already handled above.
            }
            if changed {
                self.payload_changed();
            }
            return;
        }
        let waiting_this_attempt = self
            .pending
            .get(entry_id)
            .is_some_and(|pending| pending.facts.count <= count);
        // A waiting attempt owes no post once it is answered, so removing it moves
        // nothing the banner shows (`changed` stays as it is).
        if waiting_this_attempt {
            self.pending.remove(entry_id);
        }
        // A banner already posted for this attempt comes down: the banner is the
        // fallback route and the operator has now answered it.
        let showing_this_attempt = self
            .notified
            .get(entry_id)
            .is_some_and(|notified| notified.facts.count <= count);
        if showing_this_attempt && self.notified.remove(entry_id).is_some() {
            changed = true;
        }
        if changed {
            self.payload_changed();
        }
    }

    /// Apply a signal whose attempt the entry is currently on.
    ///
    /// The caller has already established that the signal's count equals the
    /// entry's: a signal for another attempt must not move this one.
    fn current_view_gen_for_signal(&self, signal: &PromptSignal) -> Option<ViewGen> {
        let (entry_id, _) = signal.identity()?;
        if let Some(notified) = self.notified.get(entry_id) {
            if notified.facts.affected {
                return Some(notified.view_gen);
            }
            return None;
        }
        if let Some(pending) = self.pending.get(entry_id) {
            if pending.facts.affected {
                return Some(pending.view_gen);
            }
            return None;
        }
        None
    }

    fn apply(&mut self, signal: PromptSignal) {
        let Some((entry_id, _)) = signal.identity().map(|(id, n)| (id.to_owned(), n)) else {
            return;
        };
        if self.entry_is_affected(&entry_id) {
            match signal {
                PromptSignal::Baselined { .. } | PromptSignal::Declined { .. } => {
                    self.promote(&entry_id);
                }
                PromptSignal::Queued { .. } => {
                    if let Some(pending) = self.pending.get_mut(&entry_id) {
                        pending.disposition = AttemptDisposition::Queued;
                        for debt in pending.attempts.values_mut() {
                            debt.wait = WaitDisposition::PromptQueued;
                        }
                    }
                }
                PromptSignal::Cutting { observed_at, .. } => {
                    if let Some(pending) = self.pending.get_mut(&entry_id) {
                        pending.disposition = AttemptDisposition::Cutting {
                            deadline: observed_at + self.timings.cut_backstop,
                        };
                        for debt in pending.attempts.values_mut() {
                            debt.wait = WaitDisposition::Cutting {
                                deadline: observed_at + self.timings.cut_backstop,
                            };
                        }
                    }
                }
                PromptSignal::Shown { observed_at, .. } => {
                    if let Some(pending) = self.pending.get_mut(&entry_id) {
                        pending.disposition = AttemptDisposition::Visible {
                            deadline: observed_at + self.timings.prompt_grace,
                        };
                        for debt in pending.attempts.values_mut() {
                            debt.wait = WaitDisposition::Visible {
                                deadline: observed_at + self.timings.prompt_grace,
                            };
                        }
                    }
                }
                PromptSignal::Answered { .. }
                | PromptSignal::AlreadyAnswered { .. }
                | PromptSignal::InputEnded { .. } => {
                    debug_assert!(
                        false,
                        "an answer or the end of input is applied before `apply`"
                    );
                }
            }
            return;
        }
        match signal {
            PromptSignal::Baselined { .. } | PromptSignal::Declined { .. } => {
                self.promote(&entry_id);
            }
            PromptSignal::Queued { .. } => {
                if let Some(pending) = self.pending.get_mut(&entry_id) {
                    pending.disposition = AttemptDisposition::Queued;
                }
            }
            PromptSignal::Cutting { observed_at, .. } => {
                if let Some(pending) = self.pending.get_mut(&entry_id) {
                    pending.disposition = AttemptDisposition::Cutting {
                        deadline: observed_at + self.timings.cut_backstop,
                    };
                }
            }
            PromptSignal::Shown { observed_at, .. } => {
                if let Some(pending) = self.pending.get_mut(&entry_id) {
                    // The full grace runs from visibility (spec §2.1: "Once
                    // visible, a question gets a full 5 s grace"). The cut
                    // backstop is only the fallback for a relay that never reports
                    // visibility, and it needs no arbitration here: an attempt the
                    // backstop already promoted is no longer pending, so this does
                    // not reschedule it.
                    pending.disposition = AttemptDisposition::Visible {
                        deadline: observed_at + self.timings.prompt_grace,
                    };
                }
            }
            PromptSignal::Answered { .. }
            | PromptSignal::AlreadyAnswered { .. }
            | PromptSignal::InputEnded { .. } => {
                debug_assert!(
                    false,
                    "an answer or the end of input is applied before `apply`"
                );
            }
        }
    }

    /// Keep a signal until the entry it names is reported.
    fn buffer(&mut self, signal: PromptSignal) {
        let Some((entry_id, _)) = signal.identity().map(|(id, n)| (id.to_owned(), n)) else {
            return;
        };
        if !self.early_signals.contains_key(&entry_id)
            && self.early_signals.len() >= MAX_ENTRIES_PER_SESSION
        {
            return;
        }
        let buffered = self.early_signals.entry(entry_id).or_default();
        if buffered.len() >= MAX_EARLY_SIGNALS_PER_ENTRY {
            // Keep the newest: a signal above the entry's count is superseded by
            // the attempt that follows it, so the oldest is the least useful.
            buffered.remove(0);
        }
        buffered.push(signal);
    }

    /// Apply everything buffered for `entry_id` that names the attempt the entry
    /// is now on, and keep what names a later one.
    ///
    /// The plan replayed every buffered signal with `count <= entry.count`
    /// (recorded deviation: equality, not `<=`). Replaying a superseded attempt
    /// hands the current attempt that attempt's timing — a count-1 `Shown` would
    /// start attempt 2's grace at the instant attempt 1 became visible, and a
    /// count-1 `Declined` would post attempt 2 with no grace at all — so a signal
    /// for an older attempt is dropped exactly as a live one now is.
    fn replay(&mut self, entry_id: &str, count: u64) {
        let Some(buffered) = self.early_signals.remove(entry_id) else {
            return;
        };
        let current_view = self
            .notified
            .get(entry_id)
            .filter(|e| e.facts.affected)
            .map(|e| e.view_gen)
            .or_else(|| {
                self.pending
                    .get(entry_id)
                    .filter(|e| e.facts.affected)
                    .map(|e| e.view_gen)
            });
        let mut later = Vec::new();
        for signal in buffered {
            if let Some(projection) = signal.projection()
                && let Some(current) = current_view
                && projection.view_gen != current
            {
                continue;
            }
            match signal.identity() {
                Some((_, seen)) if seen == count => self.apply_buffered(signal),
                Some((_, seen)) if seen > count => later.push(signal),
                _ => {}
            }
        }
        if !later.is_empty() {
            self.early_signals.insert(entry_id.to_owned(), later);
        }
    }

    fn apply_buffered(&mut self, signal: PromptSignal) {
        match signal {
            PromptSignal::Answered {
                entry_id,
                count,
                destination,
                suppress_destination,
                projection,
                ..
            } => {
                if let Some(projection) = projection {
                    self.on_answered_affected_exact(
                        &entry_id,
                        &projection.coverage,
                        &destination,
                        suppress_destination,
                    );
                } else {
                    self.on_answered(&entry_id, count, &destination, suppress_destination);
                }
            }
            PromptSignal::AlreadyAnswered {
                entry_id,
                count,
                destination,
                projection,
                ..
            } => {
                if let Some(projection) = projection {
                    self.on_already_answered_affected_exact(&entry_id, &projection.coverage);
                } else {
                    self.on_already_answered(&entry_id, count, &destination);
                }
            }
            other => self.apply(other),
        }
    }

    /// Drop buffered signals for attempts this entry has already moved past, and
    /// keep the ones naming a retry it has not reported yet.
    fn discard_through(&mut self, entry_id: &str, count: u64) {
        let Some(buffered) = self.early_signals.remove(entry_id) else {
            return;
        };
        let later: Vec<PromptSignal> = buffered
            .into_iter()
            .filter(|signal| signal.identity().is_some_and(|(_, seen)| seen > count))
            .collect();
        if !later.is_empty() {
            self.early_signals.insert(entry_id.to_owned(), later);
        }
    }

    /// The count the entry is currently known at, if it is known at all.
    fn known_count(&self, entry_id: &str) -> Option<u64> {
        self.pending
            .get(entry_id)
            .map(|pending| pending.facts.count)
            .or_else(|| {
                self.notified
                    .get(entry_id)
                    .map(|notified| notified.facts.count)
            })
    }

    /// Remove every entry naming `destination`. Returns whether one was showing.
    /// For affected rows only attempts in the destination's lane are settled, so
    /// remaining HTTP/Other debt keeps its own witness.
    fn drop_destination(&mut self, destination: &Allowance) -> bool {
        let mut showing_changed = false;
        let ids: Vec<String> = self
            .notified
            .keys()
            .chain(self.pending.keys())
            .cloned()
            .collect();
        let mut seen = HashSet::new();
        for id in ids {
            if !seen.insert(id.clone()) {
                continue;
            }
            let affected = self.entry_is_affected(&id);
            if !affected {
                let matches = self
                    .notified
                    .get(&id)
                    .and_then(|e| e.facts.destination.as_ref())
                    .is_some_and(|d| d == destination)
                    || self
                        .pending
                        .get(&id)
                        .and_then(|e| e.facts.destination.as_ref())
                        .is_some_and(|d| d == destination);
                if matches {
                    if self.notified.remove(&id).is_some() {
                        showing_changed = true;
                    }
                    self.pending.remove(&id);
                    self.early_signals.remove(&id);
                }
                continue;
            }
            let mut removed_showing = false;
            if let Some(entry) = self.notified.get_mut(&id) {
                let facts_dest = entry.facts.destination.clone();
                remove_destination_attempts(
                    &mut entry.coverage,
                    &mut entry.attempts,
                    destination,
                    facts_dest.as_ref(),
                );
                if entry.coverage.is_empty() {
                    removed_showing = true;
                }
            }
            if removed_showing {
                self.notified.remove(&id);
                showing_changed = true;
            }
            if let Some(pending) = self.pending.get_mut(&id) {
                let facts_dest = pending.facts.destination.clone();
                remove_destination_attempts(
                    &mut pending.coverage,
                    &mut pending.attempts,
                    destination,
                    facts_dest.as_ref(),
                );
                if pending.coverage.is_empty() {
                    self.pending.remove(&id);
                    self.early_signals.remove(&id);
                }
            }
        }
        showing_changed
    }
}

fn subtract_coverage(
    remaining: &mut LaneSet,
    remove: &LaneSet,
    attempts: &mut BTreeMap<Ordinal, AttemptDebt>,
) {
    for lane_name in [true, false] {
        let (target, remove_ranges) = if lane_name {
            (&mut remaining.name, &remove.name.ranges)
        } else {
            (&mut remaining.other, &remove.other.ranges)
        };
        let mut ordinals = Vec::new();
        for range in remove_ranges {
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                ordinals.push(Ordinal(n));
                n += 1;
            }
        }
        if ordinals.is_empty() {
            continue;
        }
        let mut kept = crate::refusal::announcement::LaneCoverage::default();
        for range in &target.ranges {
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                let ordinal = Ordinal(n);
                if !ordinals.contains(&ordinal) {
                    kept.union_interval(ordinal, ordinal);
                }
                n += 1;
            }
        }
        *target = kept;
        for ordinal in ordinals {
            attempts.remove(&ordinal);
        }
    }
}

fn remove_destination_attempts(
    coverage: &mut LaneSet,
    attempts: &mut BTreeMap<Ordinal, AttemptDebt>,
    destination: &Allowance,
    row_destination: Option<&Allowance>,
) {
    // A destination receipt settles only its lane: Name for a hostname
    // allowance, Other for an address allowance. Never the opposite lane.
    let settle_name = matches!(destination, Allowance::Hostname(_));
    let settle_other = matches!(destination, Allowance::Address(_));
    let matched = row_destination.is_none_or(|d| d == destination);
    if !matched {
        return;
    }
    let mut remove_ordinals: Vec<Ordinal> = Vec::new();
    if settle_name {
        for range in &coverage.name.ranges {
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                remove_ordinals.push(Ordinal(n));
                n += 1;
            }
        }
    }
    if settle_other {
        for range in &coverage.other.ranges {
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                remove_ordinals.push(Ordinal(n));
                n += 1;
            }
        }
    }
    if remove_ordinals.is_empty() {
        // Row destination matched but lane partition unknown: settle covered
        // attempts whose stored lane matches the allowance kind.
        for (ordinal, debt) in attempts.iter() {
            let lane_matches = matches!(
                (&debt.lane, destination),
                (LaneKey::Name(_), Allowance::Hostname(_))
                    | (LaneKey::Other, Allowance::Address(_))
            );
            if lane_matches {
                remove_ordinals.push(*ordinal);
            }
        }
    }
    for ordinal in &remove_ordinals {
        attempts.remove(ordinal);
    }
    if settle_name {
        let mut kept = crate::refusal::announcement::LaneCoverage::default();
        for range in &coverage.name.ranges {
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                let o = Ordinal(n);
                if !remove_ordinals.contains(&o) {
                    kept.union_interval(o, o);
                }
                n += 1;
            }
        }
        coverage.name = kept;
    }
    if settle_other {
        let mut kept = crate::refusal::announcement::LaneCoverage::default();
        for range in &coverage.other.ranges {
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                let o = Ordinal(n);
                if !remove_ordinals.contains(&o) {
                    kept.union_interval(o, o);
                }
                n += 1;
            }
        }
        coverage.other = kept;
    }
}

fn sorted<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> Vec<String> {
    let mut sorted: Vec<String> = items
        .into_iter()
        .map(|item| item.as_ref().to_owned())
        .collect();
    sorted.sort();
    sorted
}

/// `<prefix>: <destination>`, plus the repeat count when the entry is a repeat.
fn single_title(entry: &NotifiedEntry) -> String {
    let prefix = match entry.facts.kind {
        Kind::NetworkDenial => "Blocked",
        Kind::PolicyLock => "Blocked by policy",
        Kind::CredentialRefusal => "Refused",
    };
    format!(
        "{prefix}: {}{}",
        entry.facts.label,
        count_suffix(entry.facts.count)
    )
}

/// The one sentence that says what a click could do about this entry.
fn single_body(entry: &NotifiedEntry, ended: bool) -> String {
    match entry.facts.kind {
        Kind::NetworkDenial => match (ended, entry.facts.offer) {
            (_, EntryOffer::NotGrantableOrUnofferable) => {
                "Network access denied. Click to review; it can't be allowed live from agent-vm."
            }
            (false, EntryOffer::SessionOrProject) => {
                "Network access denied. Click to review; you can allow it for this session or project."
            }
            _ => {
                "Network access denied. Click to review; you can allow it for future launches of this project."
            }
        },
        Kind::PolicyLock => "Administrator or platform policy. It can't be allowed from agent-vm.",
        Kind::CredentialRefusal => {
            "Credential or GitHub repository restriction, not a network block."
        }
    }
    .to_owned()
}

fn multi_title(count: usize, project_name: &str) -> String {
    format!("{count} blocked in {project_name}")
}

/// `<top 3 with counts> · +<more> more`, then how many of them a click could
/// allow.
///
/// The second line answers #316's question for the whole set, so it counts every
/// entry and not only the three the first line names. Each named destination is
/// bounded to a share of the label width, so the line stays readable and the
/// `+<n> more` tail always survives.
fn multi_body(entries: &[&NotifiedEntry]) -> String {
    let share = MAX_LABEL_CHARS / TOP_DESTINATIONS;
    let named: Vec<String> = entries
        .iter()
        .take(TOP_DESTINATIONS)
        .map(|entry| {
            format!(
                "{}{}",
                truncate(entry.facts.label.clone(), share),
                count_suffix(entry.facts.count)
            )
        })
        .collect();
    let mut body = named.join(" · ");
    if entries.len() > TOP_DESTINATIONS {
        body.push_str(&format!(" · +{} more", entries.len() - TOP_DESTINATIONS));
    }
    let approvable = entries
        .iter()
        .filter(|entry| entry.facts.offer != EntryOffer::NotGrantableOrUnofferable)
        .count();
    body.push('\n');
    if approvable == 0 {
        body.push_str("None can be allowed here. Click to review.");
    } else {
        body.push_str(&format!("{approvable} can be allowed. Click to review."));
    }
    body
}

/// ` (N×)` for a repeat, nothing for a first refusal.
fn count_suffix(count: u64) -> String {
    if count > 1 {
        format!(" ({count}×)")
    } else {
        String::new()
    }
}

/// A character a banner must not carry: C0/C1/DEL, the Unicode line and paragraph
/// separators, and the bidi controls that could reorder the rest of the line
/// around guest-supplied text. `U+061C` is included because it reorders in
/// practice even though it sits outside the block.
fn is_disallowed_notification_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}'
                | '\u{2028}' | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// One line of banner text: stripped of the disallowed characters, then bounded.
fn sanitize(text: &str, max_chars: usize) -> String {
    let kept: String = text
        .chars()
        .filter(|ch| !is_disallowed_notification_char(*ch))
        .collect();
    truncate(kept, max_chars)
}

/// Bound a string to `max_chars` characters, marking a cut with `…` so a
/// truncated label never reads as a complete one.
fn truncate(text: String, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text;
    }
    let mut bounded: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    bounded.push('…');
    bounded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refusal::{Destination, EntryKey};
    use proptest::prelude::*;

    /// The fixture session every test speaks for.
    const SID: &str = "3f9a12c4";
    /// Two entry IDs, both refused on `api.example.com` unless a test says
    /// otherwise.
    const E1: &str = "46d712fd";
    const E2: &str = "71aca03c";

    fn meta() -> SessionMeta {
        SessionMeta {
            project_hash: "9c1f00aa".to_owned(),
            project_name: "demo".to_owned(),
            session_id: SessionId::parse(SID).expect("the fixture is 8 lowercase hex"),
        }
    }

    fn coalescer(mode: PromptMode) -> Coalescer {
        Coalescer::new(meta(), mode, Timings::default())
    }

    fn destination(spelling: &str) -> Allowance {
        Allowance::parse(spelling).expect("the fixture is a valid allowance")
    }

    fn entry(id: &str, kind: Kind, name: &str, count: u64) -> RefusalEntry {
        RefusalEntry {
            id: id.to_owned(),
            key: EntryKey {
                kind,
                destination: Destination::Host {
                    protocol: "tcp".to_owned(),
                    name: name.to_owned(),
                    port: Some(443),
                },
                credential: None,
            },
            layer: "tenant".to_owned(),
            last_site: "tcp-syn".to_owned(),
            last_ip: None,
            name: None,
            last_location: None,
            last_reason: None,
            last_revision: 1,
            count,
            ignored: None,
            first_ms: 1_000,
            last_ms: 1_000 + count as i64,
        }
    }

    fn denial(id: &str, name: &str, count: u64) -> RefusalEntry {
        entry(id, Kind::NetworkDenial, name, count)
    }

    fn milliseconds(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// Post whatever is owed at `at` and acknowledge it with the revision that
    /// post carried, as the driver does after the helper answers `Posted { ok: true }`.
    fn ack(coalescer: &mut Coalescer, at: Instant) -> Vec<String> {
        let (_, ids, revision) = owed(coalescer.poll_desired(at, false, false));
        coalescer.on_post_acked(&ids, revision, at);
        ids
    }

    fn payload(state: Option<DesiredState>) -> NotificationPayload {
        match state {
            Some(DesiredState::Post { payload, .. }) => payload,
            other => panic!("expected a post, got {other:?}"),
        }
    }

    /// The payload, the entries it speaks for and the revision it carries, from a
    /// state that must be a post.
    fn owed(state: Option<DesiredState>) -> (NotificationPayload, Vec<String>, u64) {
        match state {
            Some(DesiredState::Post {
                payload,
                included_ids,
                revision,
                ..
            }) => (payload, included_ids, revision),
            other => panic!("expected a post, got {other:?}"),
        }
    }

    /// An entry whose first sighting is `first_ms`, for the ordering rules.
    fn seen_at(mut entry: RefusalEntry, first_ms: i64) -> RefusalEntry {
        entry.first_ms = first_ms;
        entry
    }

    fn posted(state: Option<DesiredState>) -> Vec<String> {
        match state {
            Some(DesiredState::Post { included_ids, .. }) => included_ids,
            other => panic!("expected a post, got {other:?}"),
        }
    }

    /// The payload of the post owed at `now`, if any, without an acknowledged
    /// banner: the fixture every wording test starts from.
    fn shown(entries: &[RefusalEntry], ended: bool) -> NotificationPayload {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        for entry in entries {
            coalescer.on_entry(entry, None, EntryOffer::SessionOrProject, t);
        }
        payload(coalescer.poll_desired(t, false, ended))
    }

    // ---- timing: when a banner may post -------------------------------------

    #[test]
    fn immediate_mode_posts_a_first_refusal_with_no_wait() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        assert_eq!(
            payload(coalescer.poll_desired(t, false, false)).title,
            "Blocked: tcp api.example.com:443"
        );
    }

    #[test]
    fn baselined_attempts_post_without_waiting_for_a_question() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Baselined {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });

        assert_eq!(posted(coalescer.poll_desired(t, false, false)), [E1]);
    }

    #[test]
    fn declined_attempts_post_without_waiting_for_a_question() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Declined {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });

        assert_eq!(posted(coalescer.poll_desired(t, false, false)), [E1]);
    }

    #[test]
    fn unofferable_entries_post_without_waiting_for_a_question() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 4),
            Some(destination("api.example.com")),
            EntryOffer::NotGrantableOrUnofferable,
            t,
        );

        assert_eq!(posted(coalescer.poll_desired(t, false, false)), [E1]);
    }

    #[test]
    fn queued_attempts_never_age_into_a_banner_across_a_release_gap() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Queued {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });

        assert_eq!(coalescer.next_deadline(t), None);
        assert_eq!(
            coalescer.poll_desired(t + Duration::from_secs(3_600), false, false),
            None
        );
    }

    #[test]
    fn cutting_posts_at_the_five_second_backstop() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Cutting {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });

        assert_eq!(coalescer.next_deadline(t), Some(t + CUT_BACKSTOP));
        assert_eq!(
            coalescer.poll_desired(t + milliseconds(4_999), false, false),
            None
        );
        assert_eq!(
            posted(coalescer.poll_desired(t + CUT_BACKSTOP, false, false)),
            [E1]
        );
    }

    #[test]
    fn shown_grants_the_full_grace_including_the_settle_window() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t + milliseconds(200),
            projection: None,
        });

        assert_eq!(
            coalescer.next_deadline(t),
            Some(t + milliseconds(200) + PROMPT_GRACE)
        );
        assert_eq!(coalescer.poll_desired(t + PROMPT_GRACE, false, false), None);
        assert_eq!(
            posted(coalescer.poll_desired(t + milliseconds(200) + PROMPT_GRACE, false, false)),
            [E1]
        );
    }

    #[test]
    fn visibility_grants_the_full_grace_even_when_the_question_appears_late() {
        // F1: an operator who only sees the question at t+3 s still gets 5 s to
        // answer it. The cut backstop decides nothing once visibility is known.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Cutting {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t + milliseconds(3_000),
            projection: None,
        });

        assert_eq!(
            coalescer.next_deadline(t),
            Some(t + milliseconds(3_000) + PROMPT_GRACE)
        );
        assert_eq!(
            coalescer.poll_desired(t + milliseconds(7_999), false, false),
            None
        );
        assert_eq!(
            posted(coalescer.poll_desired(t + milliseconds(8_000), false, false)),
            [E1]
        );
    }

    #[test]
    fn an_unanchored_attempt_is_bounded_by_the_backstop() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        // No signal ever arrives; the entry would otherwise wait forever.
        assert_eq!(coalescer.next_deadline(t), Some(t + CUT_BACKSTOP));
        assert_eq!(
            posted(coalescer.poll_desired(t + CUT_BACKSTOP, false, false)),
            [E1]
        );
    }

    #[test]
    fn an_answer_at_the_deadline_cancels_the_scheduled_post() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        let deadline = t + PROMPT_GRACE;
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        // The driver drains the answer first, then polls a moment late.
        coalescer.on_prompt_signal(PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            suppress_destination: false,
            observed_at: deadline,
            projection: None,
        });

        assert_eq!(
            coalescer.poll_desired(deadline + milliseconds(1), false, false),
            None
        );
    }

    #[test]
    fn an_answer_after_the_deadline_disposes_of_the_attempt() {
        // F5, a recorded deviation from the plan's tie rule: an answer observed at
        // any time disposes of the attempt it names. The tie rule made the outcome
        // depend on whether the driver drained the signal before or after the poll
        // that posted, so a 1 ms-late answer could post a banner nothing removed.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        let deadline = t + PROMPT_GRACE;
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        coalescer.on_prompt_signal(PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            suppress_destination: false,
            observed_at: deadline + milliseconds(1),
            projection: None,
        });

        assert_eq!(
            coalescer.poll_desired(deadline + milliseconds(1), false, false),
            None,
            "an answered attempt owes no banner, however late the answer was seen"
        );
        assert_eq!(
            coalescer.poll_desired(deadline + Duration::from_secs(3_600), false, false),
            None
        );
    }

    #[test]
    fn a_late_answer_has_one_outcome_whatever_order_it_arrives_in() {
        // The same scenario delivered answer-last and answer-first: the refusal
        // feed and the prompt are separate channels, so both orders are real.
        let t = Instant::now();
        let answer = |t: Instant| PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            suppress_destination: false,
            observed_at: t + PROMPT_GRACE + milliseconds(1),
            projection: None,
        };
        let entry = denial(E1, "api.example.com", 1);
        let shown = |t: Instant| PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        };

        // Answer last: the entry and its visibility are known first.
        let mut last = coalescer(PromptMode::AfterPromptGrace);
        last.on_entry(
            &entry,
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        last.on_prompt_signal(shown(t));
        last.on_prompt_signal(answer(t));

        // Answer first: the prompt reports before the refusal feed does.
        let mut first = coalescer(PromptMode::AfterPromptGrace);
        first.on_prompt_signal(answer(t));
        first.on_entry(
            &entry,
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        first.on_prompt_signal(shown(t));

        let late = t + Duration::from_secs(3_600);
        let answer_last = last.poll_desired(late, false, false);
        let answer_first = first.poll_desired(late, false, false);
        assert_eq!(answer_last, None);
        assert_eq!(answer_first, answer_last);
    }

    #[test]
    fn an_answer_after_the_banner_takes_it_down() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        let deadline = t + PROMPT_GRACE;
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        let state = coalescer.poll_desired(deadline, false, false);
        let (_, posted_ids, revision) = owed(state);
        coalescer.on_post_acked(&posted_ids, revision, deadline);
        coalescer.on_prompt_signal(PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            suppress_destination: false,
            observed_at: deadline + milliseconds(200),
            projection: None,
        });

        assert_eq!(
            coalescer.poll_desired(deadline + milliseconds(200), true, false),
            Some(DesiredState::None)
        );
    }

    #[test]
    fn a_retry_survives_a_refusing_answer_for_the_earlier_count() {
        // A `d`/deny at count 1 is count-scoped: the guest's retry is count 2.
        for answer_first in [true, false] {
            let t = Instant::now();
            let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
            let answer = PromptSignal::Answered {
                entry_id: E1.to_owned(),
                count: 1,
                destination: destination("api.example.com"),
                suppress_destination: false,
                observed_at: t,
                projection: None,
            };
            if answer_first {
                coalescer.on_prompt_signal(answer.clone());
            }
            coalescer.on_entry(
                &denial(E1, "api.example.com", 2),
                Some(destination("api.example.com")),
                EntryOffer::SessionOrProject,
                t,
            );
            if !answer_first {
                coalescer.on_prompt_signal(answer);
            }
            coalescer.on_prompt_signal(PromptSignal::Declined {
                entry_id: E1.to_owned(),
                count: 2,
                observed_at: t,
                projection: None,
            });

            assert_eq!(
                posted(coalescer.poll_desired(t, false, false)),
                [E1],
                "a retry at count 2 must not be marked answered by a refusal of count 1 \
                 (answer delivered first: {answer_first})"
            );
        }
    }

    #[test]
    fn an_early_declined_signal_applies_when_the_entry_arrives() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_prompt_signal(PromptSignal::Declined {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        assert_eq!(posted(coalescer.poll_desired(t, false, false)), [E1]);
    }

    #[test]
    fn an_early_shown_signal_applies_when_the_entry_arrives() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        assert_eq!(
            coalescer.poll_desired(t + milliseconds(4_999), false, false),
            None
        );
        assert_eq!(
            posted(coalescer.poll_desired(t + PROMPT_GRACE, false, false)),
            [E1]
        );
    }

    #[test]
    fn an_early_answer_skips_the_entry_it_names() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_prompt_signal(PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            suppress_destination: false,
            observed_at: t,
            projection: None,
        });
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        assert_eq!(coalescer.poll_desired(t, false, false), None);
    }

    #[test]
    fn an_already_answered_attempt_is_dropped_not_posted() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::AlreadyAnswered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            observed_at: t,
            projection: None,
        });

        assert_eq!(
            coalescer.poll_desired(t, false, false),
            None,
            "a destination `LiveAllowances` already holds must not be announced"
        );
        // A retry is a new attempt and does post.
        coalescer.on_prompt_signal(PromptSignal::Declined {
            entry_id: E1.to_owned(),
            count: 2,
            observed_at: t,
            projection: None,
        });
        coalescer.on_entry(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        assert_eq!(posted(coalescer.poll_desired(t, false, false)), [E1]);
    }

    #[test]
    fn an_already_answered_destination_takes_down_every_row_that_names_it() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        for (id, name) in [(E1, "api.example.com"), (E2, "api.example.com")] {
            coalescer.on_entry(
                &denial(id, name, 1),
                Some(destination(name)),
                EntryOffer::SessionOrProject,
                t,
            );
        }
        coalescer.on_prompt_signal(PromptSignal::AlreadyAnswered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            observed_at: t,
            projection: None,
        });

        assert_eq!(coalescer.poll_desired(t, false, false), None);
    }

    #[test]
    fn never_suppresses_the_canonical_destination_for_the_session() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_prompt_signal(PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("API.Example.com."),
            suppress_destination: true,
            observed_at: t,
            projection: None,
        });
        // A different spelling of the same destination, as the relay would
        // canonicalize it, and a different destination that must still post.
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_entry(
            &denial(E2, "other.example.com", 1),
            Some(destination("other.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        assert_eq!(
            coalescer.poll_desired(t, false, false),
            None,
            "a suppressed destination must never post again"
        );

        coalescer.on_prompt_signal(PromptSignal::Declined {
            entry_id: E2.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        assert_eq!(posted(coalescer.poll_desired(t, false, false)), [E2]);
    }

    #[test]
    fn input_ended_promotes_every_waiting_attempt() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_entry(
            &denial(E2, "other.example.com", 1),
            Some(destination("other.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Queued {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        coalescer.on_prompt_signal(PromptSignal::InputEnded { observed_at: t });

        let mut ids = posted(coalescer.poll_desired(t, false, false));
        ids.sort();
        assert_eq!(ids, [E1, E2]);
    }

    #[test]
    fn input_ended_switches_later_entries_to_immediate() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_prompt_signal(PromptSignal::InputEnded { observed_at: t });
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        assert_eq!(posted(coalescer.poll_desired(t, false, false)), [E1]);
    }

    #[test]
    fn session_end_does_not_promote_an_unexpired_question() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });

        assert_eq!(
            coalescer.on_session_end(t + milliseconds(1_000), false),
            None,
            "a normal exit must not turn a live question into a teardown banner"
        );
    }

    #[test]
    fn session_end_never_removes_a_banner() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);

        assert_eq!(coalescer.on_session_end(t, true), None);
    }

    #[test]
    fn session_end_flushes_an_owed_banner_with_ended_wording() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Declined {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        // A post a moment ago must not delay the final flush.
        let (_, first_ids, revision) = owed(coalescer.on_session_end(t, false));
        coalescer.on_post_acked(&first_ids, revision, t);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        let payload = payload(coalescer.on_session_end(t + milliseconds(500), true));
        assert_eq!(
            payload.body,
            "Network access denied. Click to review; you can allow it for future launches of this project."
        );
    }

    #[test]
    fn session_end_promotes_only_waits_whose_deadline_passed() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });

        assert_eq!(
            posted(coalescer.on_session_end(t + PROMPT_GRACE, false)),
            [E1]
        );
    }

    #[test]
    fn flood_control_replaces_a_banner_at_most_once_per_interval() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        ack(&mut coalescer, t);
        // The guest retries: news, but not yet allowed to replace the banner.
        coalescer.on_entry(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t + milliseconds(1_000),
        );

        assert_eq!(
            coalescer.next_deadline(t + milliseconds(1_000)),
            Some(t + MIN_POST_INTERVAL)
        );
        assert_eq!(
            coalescer.poll_desired(t + milliseconds(2_999), true, false),
            None
        );
        let payload = payload(coalescer.poll_desired(t + MIN_POST_INTERVAL, true, false));
        assert_eq!(payload.title, "Blocked: tcp api.example.com:443 (2×)");
        assert!(payload.passive, "a repeat count update must not re-pop");
    }

    #[test]
    fn the_first_banner_is_active_and_a_repeat_is_passive() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            t,
        );
        assert!(!payload(coalescer.poll_desired(t, false, false)).passive);

        ack(&mut coalescer, t);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 2),
            None,
            EntryOffer::SessionOrProject,
            t + MIN_POST_INTERVAL,
        );

        assert!(
            payload(coalescer.poll_desired(t + MIN_POST_INTERVAL, true, false)).passive,
            "a repeat count update on a banner already shown must not re-pop"
        );
    }

    #[test]
    fn a_new_destination_makes_the_next_update_active() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            t,
        );
        ack(&mut coalescer, t);
        coalescer.on_entry(
            &denial(E2, "other.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            t + MIN_POST_INTERVAL,
        );

        assert!(
            !payload(coalescer.poll_desired(t + MIN_POST_INTERVAL, true, false)).passive,
            "an entry no banner has carried makes the next post active"
        );
    }

    #[test]
    fn a_new_destination_flag_is_derived_from_the_entries_that_survive() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        ack(&mut coalescer, t);
        coalescer.on_entry(
            &denial(E2, "other.example.com", 1),
            Some(destination("other.example.com")),
            EntryOffer::SessionOrProject,
            t + MIN_POST_INTERVAL,
        );
        // The un-alerted entry is answered before any flush: nothing that no
        // banner has carried survives, so the next update is passive.
        coalescer.on_answered_destination(&destination("other.example.com"));

        let payload = payload(coalescer.poll_desired(t + MIN_POST_INTERVAL, true, false));
        assert!(payload.passive);
        assert_eq!(payload.title, "Blocked: tcp api.example.com:443");
    }

    #[test]
    fn polling_again_without_an_acknowledgement_owes_the_same_active_post() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            t,
        );
        let first = coalescer.poll_desired(t, false, false);

        assert_eq!(coalescer.poll_desired(t, false, false), first);
        assert!(!payload(first).passive);
    }

    #[test]
    fn removing_the_last_entry_owes_nothing() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );

        assert!(coalescer.on_answered_destination(&destination("api.example.com")));
        assert_eq!(coalescer.poll_desired(t, false, false), None);
        assert_eq!(coalescer.next_deadline(t), None);
    }

    #[test]
    fn a_refusal_that_arrives_while_the_remove_is_in_flight_posts_actively() {
        // F3: the remove was requested because nothing was left to show. A refusal
        // that arrives before the helper acknowledges it has never been in a
        // banner, so it must post — actively, and without waiting for an interval
        // that belongs to a banner that no longer exists.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        ack(&mut coalescer, t);
        coalescer.on_prompt_signal(PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 1,
            destination: destination("api.example.com"),
            suppress_destination: false,
            observed_at: t + milliseconds(1),
            projection: None,
        });
        assert_eq!(
            coalescer.poll_desired(t + milliseconds(1), true, false),
            Some(DesiredState::None),
            "the answered entry's banner comes down"
        );

        // The second refusal lands while the driver awaits the remove ack.
        coalescer.on_entry(
            &denial(E2, "other.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            t + milliseconds(2),
        );
        coalescer.on_remove_acked();

        assert_eq!(coalescer.next_deadline(t + milliseconds(2)), None);
        let payload = payload(coalescer.poll_desired(t + milliseconds(2), true, false));
        assert_eq!(payload.title, "Blocked: tcp other.example.com:443");
        assert!(
            !payload.passive,
            "an entry that arrived after the remove must open a banner of its own"
        );
    }

    #[test]
    fn an_update_that_races_the_acknowledgement_stays_owed() {
        // F2: a banner is replaced in place by ID, so the ID set cannot tell an
        // acknowledged payload from a newer one. The count-2 payload must still
        // post, or the banner shows count 1 for the rest of the session.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        let (_, first_post, first_revision) = owed(coalescer.poll_desired(t, false, false));
        coalescer.on_post_acked(&first_post, first_revision, t);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t + milliseconds(1),
        );
        // The acknowledgement of the *older* payload arrives after the update.
        coalescer.on_post_acked(&first_post, first_revision, t + milliseconds(1));

        // Past the flood interval measured from that acknowledgement.
        let after_interval = t + milliseconds(1) + MIN_POST_INTERVAL;
        assert_eq!(
            payload(coalescer.poll_desired(after_interval, true, false)).title,
            "Blocked: tcp api.example.com:443 (2×)"
        );
    }

    #[test]
    fn an_acknowledgement_for_an_earlier_emission_cannot_clear_a_later_one() {
        // The revision is the acknowledgement token. Two payloads with the same
        // ID and different revisions are two different payloads, so only the
        // second one's own acknowledgement settles the debt it created — the fix
        // for the single-slot record, which a second emission overwrote.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        let (first_payload, first_ids, first_revision) =
            owed(coalescer.poll_desired(t, false, false));
        assert_eq!(first_payload.title, "Blocked: tcp api.example.com:443");
        coalescer.on_entry(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t + milliseconds(1),
        );
        let (_, second_ids, second_revision) =
            owed(coalescer.poll_desired(t + milliseconds(1), false, false));
        assert_ne!(first_revision, second_revision);

        // The helper acknowledges the payload it actually showed: the first one.
        coalescer.on_post_acked(&first_ids, first_revision, t + milliseconds(2));

        assert!(
            coalescer.dirty,
            "an acknowledgement for an earlier emission cannot settle a later one"
        );
        let after_interval = t + milliseconds(2) + MIN_POST_INTERVAL;
        assert_eq!(
            payload(coalescer.poll_desired(after_interval, true, false)).title,
            "Blocked: tcp api.example.com:443 (2×)"
        );

        // The second payload's own acknowledgement settles it.
        coalescer.on_post_acked(&second_ids, second_revision, after_interval);
        assert!(!coalescer.dirty);
        assert_eq!(
            coalescer.poll_desired(after_interval + MIN_POST_INTERVAL, true, false),
            None
        );
    }

    #[test]
    fn an_identical_repeat_report_after_the_acknowledgement_owes_nothing() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        let entry = denial(E1, "api.example.com", 1);
        coalescer.on_entry(
            &entry,
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        ack(&mut coalescer, t);

        // The same refusal, reported again with nothing about it changed.
        coalescer.on_entry(
            &entry,
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t + MIN_POST_INTERVAL,
        );

        assert!(!coalescer.dirty, "an unchanged repeat is not news");
        assert_eq!(
            coalescer.poll_desired(t + MIN_POST_INTERVAL, true, false),
            None
        );
    }

    #[test]
    fn a_pending_attempts_update_owes_no_post() {
        // F8: a pending attempt is not in the payload, so its repeat must not make
        // an unrelated shown entry re-post.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Declined {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        ack(&mut coalescer, t);
        coalescer.on_entry(
            &denial(E2, "other.example.com", 1),
            Some(destination("other.example.com")),
            EntryOffer::SessionOrProject,
            t + milliseconds(1),
        );
        coalescer.on_entry(
            &denial(E2, "other.example.com", 2),
            Some(destination("other.example.com")),
            EntryOffer::SessionOrProject,
            t + milliseconds(2),
        );

        assert!(!coalescer.dirty, "a waiting attempt's update is not news");
        assert_eq!(
            coalescer.poll_desired(t + MIN_POST_INTERVAL, true, false),
            None
        );
    }

    #[test]
    fn a_signal_for_a_superseded_attempt_changes_nothing() {
        // F4: every disposition is count-scoped. A count-1 signal that arrives
        // after the entry has moved to attempt 2 must not promote it, restart its
        // grace or overwrite attempt 2's disposition.
        let t = Instant::now();
        let stale = [
            (
                "Baselined",
                PromptSignal::Baselined {
                    entry_id: E1.to_owned(),
                    count: 1,
                    observed_at: t,
                    projection: None,
                },
            ),
            (
                "Queued",
                PromptSignal::Queued {
                    entry_id: E1.to_owned(),
                    count: 1,
                    observed_at: t,
                    projection: None,
                },
            ),
            (
                "Cutting",
                PromptSignal::Cutting {
                    entry_id: E1.to_owned(),
                    count: 1,
                    observed_at: t,
                    projection: None,
                },
            ),
            (
                "Shown",
                PromptSignal::Shown {
                    entry_id: E1.to_owned(),
                    count: 1,
                    observed_at: t,
                    projection: None,
                },
            ),
            (
                "Declined",
                PromptSignal::Declined {
                    entry_id: E1.to_owned(),
                    count: 1,
                    observed_at: t,
                    projection: None,
                },
            ),
        ];
        for (name, signal) in stale {
            let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
            coalescer.on_entry(
                &denial(E1, "api.example.com", 1),
                Some(destination("api.example.com")),
                EntryOffer::SessionOrProject,
                t,
            );
            // The guest retries; the entry is now on attempt 2, still waiting.
            coalescer.on_entry(
                &denial(E1, "api.example.com", 2),
                Some(destination("api.example.com")),
                EntryOffer::SessionOrProject,
                t + milliseconds(100),
            );
            let before = coalescer.next_deadline(t + milliseconds(100));

            coalescer.on_prompt_signal(signal);

            assert_eq!(
                coalescer.next_deadline(t + milliseconds(100)),
                before,
                "{name} for a superseded attempt moved attempt 2's deadline"
            );
            assert_eq!(
                coalescer.poll_desired(t + milliseconds(100), false, false),
                None,
                "{name} for a superseded attempt posted attempt 2 early"
            );
        }
    }

    #[test]
    fn next_deadline_reports_work_that_is_already_due() {
        // F6: a driver that recomputes its timer before polling must be told to
        // poll now, not that there is nothing to wait for.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Cutting {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });

        assert_eq!(
            coalescer.next_deadline(t + milliseconds(6_000)),
            Some(t + milliseconds(6_000))
        );
        assert_eq!(
            posted(coalescer.poll_desired(t + milliseconds(6_000), false, false)),
            [E1]
        );
    }

    #[test]
    fn buffered_signals_are_capped_per_entry_and_still_replay() {
        // F7: a guest's retry storm must not grow one entry's buffer without
        // bound, and the newest attempt is the one that has to survive the cull.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        for count in 1..=64u64 {
            coalescer.on_prompt_signal(PromptSignal::Cutting {
                entry_id: E1.to_owned(),
                count,
                observed_at: t + milliseconds(count),
                projection: None,
            });
        }
        let buffered = coalescer
            .early_signals
            .get(E1)
            .map(Vec::len)
            .unwrap_or_default();

        assert!(
            buffered <= MAX_EARLY_SIGNALS_PER_ENTRY,
            "{buffered} buffered signals for one entry"
        );

        coalescer.on_entry(
            &denial(E1, "api.example.com", 64),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        assert_eq!(
            coalescer.next_deadline(t),
            Some(t + milliseconds(64) + CUT_BACKSTOP),
            "the newest attempt's `Cutting` must be the one that replays"
        );
    }

    #[test]
    fn session_end_does_not_promote_an_unexpired_queued_or_cutting_attempt() {
        let t = Instant::now();
        for name in ["queued", "cutting"] {
            let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
            coalescer.on_entry(
                &denial(E1, "api.example.com", 1),
                Some(destination("api.example.com")),
                EntryOffer::SessionOrProject,
                t,
            );
            coalescer.on_prompt_signal(if name == "queued" {
                PromptSignal::Queued {
                    entry_id: E1.to_owned(),
                    count: 1,
                    observed_at: t,
                    projection: None,
                }
            } else {
                PromptSignal::Cutting {
                    entry_id: E1.to_owned(),
                    count: 1,
                    observed_at: t,
                    projection: None,
                }
            });

            assert_eq!(
                coalescer.on_session_end(t + milliseconds(1_000), false),
                None,
                "an unexpired {name} attempt must not be flushed at exit"
            );
        }
    }

    // ---- wording -----------------------------------------------------------

    #[test]
    fn a_repeat_count_appears_in_the_title() {
        assert_eq!(
            shown(&[denial(E1, "api.example.com", 7)], false).title,
            "Blocked: tcp api.example.com:443 (7×)"
        );
    }

    #[test]
    fn a_policy_lock_has_its_own_title_and_body() {
        let payload = shown(&[entry(E1, Kind::PolicyLock, "api.example.com", 1)], false);
        assert_eq!(payload.title, "Blocked by policy: tcp api.example.com:443");
        assert_eq!(
            payload.body,
            "Administrator or platform policy. It can't be allowed from agent-vm."
        );
    }

    #[test]
    fn a_credential_refusal_has_its_own_title_and_body() {
        let payload = shown(
            &[entry(E1, Kind::CredentialRefusal, "api.example.com", 1)],
            false,
        );
        assert_eq!(payload.title, "Refused: tcp api.example.com:443");
        assert_eq!(
            payload.body,
            "Credential or GitHub repository restriction, not a network block."
        );
    }

    #[test]
    fn a_network_denial_names_what_a_click_can_offer() {
        let t = Instant::now();
        for (offer, ended, expected) in [
            (
                EntryOffer::SessionOrProject,
                false,
                "Network access denied. Click to review; you can allow it for this session or project.",
            ),
            (
                EntryOffer::SessionOrProject,
                true,
                "Network access denied. Click to review; you can allow it for future launches of this project.",
            ),
            (
                EntryOffer::ProjectNextLaunch,
                false,
                "Network access denied. Click to review; you can allow it for future launches of this project.",
            ),
            (
                EntryOffer::ProjectNextLaunch,
                true,
                "Network access denied. Click to review; you can allow it for future launches of this project.",
            ),
            (
                EntryOffer::NotGrantableOrUnofferable,
                false,
                "Network access denied. Click to review; it can't be allowed live from agent-vm.",
            ),
            (
                EntryOffer::NotGrantableOrUnofferable,
                true,
                "Network access denied. Click to review; it can't be allowed live from agent-vm.",
            ),
        ] {
            let mut coalescer = coalescer(PromptMode::Immediate);
            coalescer.on_entry(&denial(E1, "api.example.com", 1), None, offer, t);
            assert_eq!(
                payload(coalescer.poll_desired(t, false, ended)).body,
                expected,
                "offer {offer:?}, ended {ended}"
            );
        }
    }

    #[test]
    fn a_multi_refusal_names_three_and_counts_the_rest() {
        let entries = [
            denial(E1, "api.example.com", 9),
            denial("71aca03c", "b.example.com", 4),
            denial("88f5da9d", "c.example.com", 2),
            denial("a00b2078", "d.example.com", 1),
            denial("310ba275", "e.example.com", 1),
        ];
        let payload = shown(&entries, false);

        assert_eq!(payload.title, "5 blocked in demo");
        assert_eq!(
            payload.body,
            "tcp api.example.com:443 (9×) · tcp b.example.com:443 (4×) · tcp c.example.com:443 (2×) · +2 more\n5 can be allowed. Click to review."
        );
    }

    #[test]
    fn a_multi_refusal_counts_only_what_a_click_could_allow() {
        // The title counts what was blocked; the second line counts what a click
        // could actually do something about, which is not the same number.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        for (id, name, offer) in [
            (E1, "api.example.com", EntryOffer::SessionOrProject),
            (E2, "other.example.com", EntryOffer::ProjectNextLaunch),
            (
                "88f5da9d",
                "third.example.com",
                EntryOffer::NotGrantableOrUnofferable,
            ),
        ] {
            coalescer.on_entry(&denial(id, name, 1), None, offer, t);
        }

        let payload = payload(coalescer.poll_desired(t, false, false));
        assert_eq!(payload.title, "3 blocked in demo");
        assert!(
            payload
                .body
                .ends_with("\n2 can be allowed. Click to review."),
            "{:?}",
            payload.body
        );
    }

    #[test]
    fn a_multi_refusal_orders_by_count_then_first_seen_then_id() {
        // `(Reverse(count), first_ms, id)`: all counts equal here, so the first
        // sighting decides, and the ID breaks the tie between E1 and E2.
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        for (entry, seen) in [
            (denial(E2, "b.example.com", 1), 100),
            (denial(E1, "a.example.com", 1), 100),
            (denial("88f5da9d", "c.example.com", 1), 50),
        ] {
            coalescer.on_entry(&seen_at(entry, seen), None, EntryOffer::SessionOrProject, t);
        }

        let payload = payload(coalescer.poll_desired(t, false, false));
        let first_line = payload.body.lines().next().unwrap_or_default();
        assert_eq!(
            first_line,
            "tcp c.example.com:443 · tcp a.example.com:443 · tcp b.example.com:443"
        );
    }

    #[test]
    fn a_multi_refusal_bounds_each_label_and_keeps_the_more_tail() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        for index in 0..5u64 {
            let name = format!("{}.example.com", "a".repeat(200));
            coalescer.on_entry(
                &denial(&entry_id(index as usize), &name, 1),
                None,
                EntryOffer::SessionOrProject,
                t,
            );
        }

        let payload = payload(coalescer.poll_desired(t, false, false));
        let first_line = payload.body.lines().next().unwrap_or_default();
        assert!(
            first_line.ends_with("· +2 more"),
            "the `+N more` tail must survive truncation: {first_line:?}"
        );
        for named in first_line.split(" · ").take(TOP_DESTINATIONS) {
            assert!(
                named.chars().count() <= MAX_LABEL_CHARS / TOP_DESTINATIONS,
                "a named label was not bounded: {named:?}"
            );
            assert!(named.ends_with('…'), "a cut label must say so: {named:?}");
        }
    }

    #[test]
    fn a_multi_refusal_says_when_none_can_be_allowed() {
        let t = Instant::now();
        let mut coalescer = coalescer(PromptMode::Immediate);
        for (id, name) in [(E1, "api.example.com"), (E2, "other.example.com")] {
            coalescer.on_entry(
                &denial(id, name, 1),
                None,
                EntryOffer::NotGrantableOrUnofferable,
                t,
            );
        }

        let payload = payload(coalescer.poll_desired(t, false, false));
        assert_eq!(payload.title, "2 blocked in demo");
        assert!(
            payload
                .body
                .ends_with("\nNone can be allowed here. Click to review.")
        );
    }

    #[test]
    fn one_banner_per_session_grouped_by_project() {
        let payload = shown(&[denial(E1, "api.example.com", 1)], false);

        assert_eq!(payload.id, "agent-vm.9c1f00aa.3f9a12c4");
        assert_eq!(payload.thread, "agent-vm.9c1f00aa");
        assert_eq!(payload.subtitle, "demo · session 3f9a12c4");
    }

    #[test]
    fn guest_text_carries_no_control_separator_or_bidi_characters() {
        // The destination cell escapes guest bytes before it reaches a banner
        // (`config::escape_str`), so no guest character survives as itself. What
        // must hold is that nothing printable in the result can reorder or break
        // the line.
        let hostile = "api\u{202E}.example\u{2066}.com\u{2028}x\u{0007}tcp";
        let payload = shown(&[denial(E1, hostile, 1)], false);

        for text in [&payload.title, &payload.subtitle, &payload.body] {
            assert!(
                !text.chars().any(is_disallowed_notification_char),
                "sanitized text still carries a disallowed character: {text:?}"
            );
        }
        assert!(
            payload.title.contains("\\xe2\\x80\\xae"),
            "guest bytes reach the banner only in escaped form: {:?}",
            payload.title
        );
    }

    #[test]
    fn the_project_name_is_stripped_of_every_disallowed_character() {
        let t = Instant::now();
        let mut coalescer = Coalescer::new(
            SessionMeta {
                project_hash: "9c1f00aa".to_owned(),
                project_name: "de\u{202E}mo\u{2028}\u{0007}".to_owned(),
                session_id: SessionId::parse(SID).expect("the fixture is 8 lowercase hex"),
            },
            PromptMode::Immediate,
            Timings::default(),
        );
        coalescer.on_entry(
            &denial(E1, "api.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            t,
        );

        let payload = payload(coalescer.poll_desired(t, false, false));
        assert_eq!(payload.subtitle, "demo · session 3f9a12c4");
        for text in [&payload.title, &payload.subtitle, &payload.body] {
            assert!(!text.chars().any(is_disallowed_notification_char));
        }
    }

    #[test]
    fn a_long_label_is_bounded_and_marked() {
        let long = "a".repeat(200);
        let payload = shown(&[denial(E1, &long, 1)], false);

        assert_eq!(
            payload.title.chars().count(),
            "Blocked: ".len() + MAX_LABEL_CHARS
        );
        assert!(payload.title.ends_with('…'));
    }

    // ---- sanitization ------------------------------------------------------

    #[test]
    fn sanitize_keeps_ordinary_text() {
        assert_eq!(
            sanitize("tcp api.example.com:443", MAX_LABEL_CHARS),
            "tcp api.example.com:443"
        );
    }

    #[test]
    fn sanitize_strips_a_newline_and_keeps_the_intentional_one_out_of_it() {
        assert_eq!(sanitize("a\nb", MAX_LABEL_CHARS), "ab");
    }

    #[test]
    fn sanitize_strips_separators_bidi_and_controls() {
        assert_eq!(
            sanitize(
                "a\u{061C}b\u{200E}c\u{200F}d\u{2028}e\u{2029}f\u{202E}g\u{2069}h\u{0007}",
                MAX_LABEL_CHARS
            ),
            "abcdefgh"
        );
    }

    // ---- properties --------------------------------------------------------

    /// One prompt signal a property may deliver, with its observation offset in
    /// milliseconds from the property's base instant.
    #[derive(Clone, Debug)]
    enum Step {
        Baselined,
        Queued,
        Cutting(u64),
        Shown(u64),
        Declined,
        Answered { at: u64, suppress: bool },
    }

    /// One attempt's prompt lifecycle: `Queued`, then `Cutting`, then `Shown`, at
    /// most one terminal signal (`Baselined`/`Declined`, after which the prompt
    /// never asks), and at most one answer, last.
    ///
    /// A generator that emitted a `Shown` without a `Cutting`, or a `Queued` after
    /// one, would describe a relay that cannot exist, so a property about delivery
    /// order would be measuring a fiction.
    fn lifecycle() -> impl Strategy<Value = (u64, Vec<Step>)> {
        (
            1u64..4,
            any::<bool>(),
            proptest::option::of(0u64..8_000),
            proptest::option::of(0u64..8_000),
            0u8..3,
            proptest::option::of((0u64..20_000, any::<bool>())),
        )
            .prop_map(|(count, queued, cutting, shown, terminal, answer)| {
                let mut steps = Vec::new();
                if queued {
                    steps.push(Step::Queued);
                }
                if let Some(at) = cutting {
                    steps.push(Step::Cutting(at));
                }
                if let (Some(_), Some(at)) = (cutting, shown) {
                    steps.push(Step::Shown(at));
                }
                match terminal {
                    1 => steps.push(Step::Baselined),
                    2 => steps.push(Step::Declined),
                    _ => {
                        if let Some((at, suppress)) = answer {
                            steps.push(Step::Answered { at, suppress });
                        }
                    }
                }
                (count, steps)
            })
    }

    /// One plan item: an entry reported at `count` with `steps` delivered to it.
    type Plan = (u64, Vec<Step>);

    fn plan() -> impl Strategy<Value = Vec<Plan>> {
        proptest::collection::vec(lifecycle(), 1..4)
    }

    /// Deliver a plan's events in one of the three orders a real driver can
    /// produce: every entry first, every signal first, or a mixed order where
    /// odd entries report before their signals and even ones after. Signals
    /// within one entry keep the plan's order in all three.
    fn drive(plans: &[Plan], entries_first: bool, mixed: bool) -> Coalescer {
        let t = Instant::now();
        let mut events: Vec<(usize, Option<Step>)> = Vec::new();
        for (index, (_, steps)) in plans.iter().enumerate() {
            events.push((index, None));
            for step in steps {
                events.push((index, Some(step.clone())));
            }
        }
        if mixed {
            events.sort_by_key(|(index, step)| {
                let report_first = index % 2 == 0;
                (*index, step.is_some() == report_first)
            });
        } else if entries_first {
            events.sort_by_key(|(_, step)| step.is_some());
        } else {
            events.sort_by_key(|(_, step)| step.is_none());
        }

        let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
        for (index, step) in events {
            let id = entry_id(index);
            match step {
                Some(Step::Baselined) => coalescer.on_prompt_signal(PromptSignal::Baselined {
                    entry_id: id,
                    count: plans[index].0,
                    observed_at: t,
                    projection: None,
                }),
                Some(Step::Queued) => coalescer.on_prompt_signal(PromptSignal::Queued {
                    entry_id: id,
                    count: plans[index].0,
                    observed_at: t,
                    projection: None,
                }),
                Some(Step::Cutting(at)) => coalescer.on_prompt_signal(PromptSignal::Cutting {
                    entry_id: id,
                    count: plans[index].0,
                    observed_at: t + milliseconds(at),
                    projection: None,
                }),
                Some(Step::Shown(at)) => coalescer.on_prompt_signal(PromptSignal::Shown {
                    entry_id: id,
                    count: plans[index].0,
                    observed_at: t + milliseconds(at),
                    projection: None,
                }),
                Some(Step::Declined) => coalescer.on_prompt_signal(PromptSignal::Declined {
                    entry_id: id,
                    count: plans[index].0,
                    observed_at: t,
                    projection: None,
                }),
                Some(Step::Answered { at, suppress }) => {
                    coalescer.on_prompt_signal(PromptSignal::Answered {
                        entry_id: id,
                        count: plans[index].0,
                        destination: destination(&format!("host{index}.example.com")),
                        suppress_destination: suppress,
                        observed_at: t + milliseconds(at),
                        projection: None,
                    })
                }
                None => coalescer.on_entry(
                    &denial(&id, &format!("host{index}.example.com"), plans[index].0),
                    Some(destination(&format!("host{index}.example.com"))),
                    EntryOffer::SessionOrProject,
                    t,
                ),
            }
        }
        coalescer
    }

    fn entry_id(index: usize) -> String {
        format!("0000{index:04x}")
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        #[test]
        fn reordering_entries_and_signals_never_changes_the_final_banner(plans in plan()) {
            // Far enough past every deadline that promotion is not what is being
            // tested: the final notified set must not depend on delivery order.
            let now = Instant::now() + Duration::from_secs(3_600);
            let orders = [
                ("entries-first", true, false),
                ("signals-first", false, false),
                ("mixed", true, true),
            ];
            let mut settled: Vec<(&str, Option<DesiredState>)> = Vec::new();
            for (name, entries_first, mixed) in orders {
                let mut coalescer = drive(&plans, entries_first, mixed);
                settled.push((name, coalescer.poll_desired(now, false, false)));
            }
            for (name, state) in &settled[1..] {
                prop_assert_eq!(
                    state,
                    &settled[0].1,
                    "delivery order {} changed the final banner",
                    name
                );
            }
        }

        #[test]
        fn a_suppressed_destination_never_reaches_a_banner(
            at in 0u64..1_000,
            retries in 0u64..5,
        ) {
            let t = Instant::now();
            let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
            coalescer.on_prompt_signal(PromptSignal::Answered {
                entry_id: entry_id(0),
                count: 1,
                destination: destination("host0.example.com"),
                suppress_destination: true,
                observed_at: t + milliseconds(at),
    projection: None,
            });
            for count in 1..=retries + 1 {
                coalescer.on_entry(
                    &denial(&entry_id(0), "host0.example.com", count),
                    Some(destination("host0.example.com")),
                    EntryOffer::SessionOrProject,
                    t,
                );
                coalescer.on_prompt_signal(PromptSignal::Declined {
                    entry_id: entry_id(0),
                    count,
                    observed_at: t,
    projection: None,
                });
                let state = coalescer.poll_desired(t + Duration::from_secs(3_600), false, false);
                if let Some(DesiredState::Post { included_ids, .. }) = state {
                    prop_assert!(!included_ids.contains(&entry_id(0)));
                }
            }
        }

        #[test]
        fn an_answered_attempt_is_never_posted(
            cut_ms in 0u64..8_000,
            shown_ms in 0u64..8_000,
            answer_ms in 0u64..40_000,
        ) {
            let t = Instant::now();
            let mut coalescer = coalescer(PromptMode::AfterPromptGrace);
            coalescer.on_entry(
                &denial(E1, "api.example.com", 1),
                Some(destination("api.example.com")),
                EntryOffer::SessionOrProject,
                t,
            );
            coalescer.on_prompt_signal(PromptSignal::Cutting {
                entry_id: E1.to_owned(),
                count: 1,
                observed_at: t + milliseconds(cut_ms),
    projection: None,
            });
            coalescer.on_prompt_signal(PromptSignal::Shown {
                entry_id: E1.to_owned(),
                count: 1,
                observed_at: t + milliseconds(shown_ms),
    projection: None,
            });
            coalescer.on_prompt_signal(PromptSignal::Answered {
                entry_id: E1.to_owned(),
                count: 1,
                destination: destination("api.example.com"),
                suppress_destination: false,
                observed_at: t + milliseconds(answer_ms),
    projection: None,
            });
            let state = coalescer.poll_desired(t + Duration::from_secs(3_600), false, false);
            let posted = matches!(
                &state,
                Some(DesiredState::Post { included_ids, .. })
                    if included_ids.contains(&E1.to_owned())
            );
            // F5: the answer's instant decides nothing. An answer anywhere from
            // well inside the grace to well after it leaves nothing to post.
            prop_assert!(
                !posted,
                "an answered attempt was posted (cut {} ms, shown {} ms, answer {} ms)",
                cut_ms,
                shown_ms,
                answer_ms
            );
        }

        #[test]
        fn the_flood_interval_bounds_every_post_after_the_first(
            posts in proptest::collection::vec(1u64..60, 1..8),
        ) {
            let t = Instant::now();
            let mut coalescer = coalescer(PromptMode::Immediate);
            let mut last: Option<Instant> = None;
            let mut at_ms = 0u64;
            for (index, gap) in posts.iter().enumerate() {
                at_ms += gap;
                let at = t + milliseconds(at_ms);
                coalescer.on_entry(
                    &denial(&entry_id(index), "api.example.com", 1),
                    None,
                    EntryOffer::SessionOrProject,
                    at,
                );
                let state = coalescer.poll_desired(at, last.is_some(), false);
                if let Some(DesiredState::Post {
                    included_ids,
                    revision,
                    ..
                }) = state
                {
                    if let Some(previous) = last {
                        prop_assert!(at >= previous + MIN_POST_INTERVAL);
                    }
                    coalescer.on_post_acked(&included_ids, revision, at);
                    last = Some(at);
                }
            }
        }
    }
    #[test]
    fn affected_quiet_and_incomplete_retire_pending_notified_early_and_timers() {
        let t = Instant::now();
        let mut coverage = LaneSet::default();
        coverage.other.union_interval(Ordinal(1), Ordinal(1));
        let mut first = coalescer(PromptMode::AfterPromptGrace);
        first.on_affected_presented(
            &denial(E1, "api.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            coverage.clone(),
            Some(Ordinal(1)),
            None,
            crate::refusal::announcement::ViewGen(1),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        assert!(first.cold_pending_map().contains_key(E1));
        first.on_prompt_signal(PromptSignal::Shown {
            entry_id: E1.to_owned(),
            count: 1,
            observed_at: t,
            projection: None,
        });
        assert!(first.next_deadline(t).is_some());
        first.on_affected_quiet(E1, QuietReason::Cut, t);
        assert!(first.cold_pending_map().is_empty());
        assert!(first.cold_notified_map().is_empty());
        assert!(first.cold_early_signals().is_empty());
        assert!(first.next_deadline(t).is_none());

        let mut second = coalescer(PromptMode::Immediate);
        second.on_affected_presented(
            &denial(E1, "api.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            coverage.clone(),
            Some(Ordinal(1)),
            None,
            crate::refusal::announcement::ViewGen(1),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        assert!(second.cold_notified_map().contains_key(E1));
        second.on_affected_incomplete(E1);
        assert!(second.cold_notified_map().is_empty());
        assert!(second.poll_desired(t, false, false).is_none());
    }

    #[test]
    fn selective_post_ack_settles_only_exact_covered_inflight_op() {
        let t = Instant::now();
        let mut coverage = LaneSet::default();
        coverage.name.union_interval(Ordinal(1), Ordinal(2));
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_affected_presented(
            &denial(E1, "api.example.com", 2),
            None,
            EntryOffer::SessionOrProject,
            coverage.clone(),
            Some(Ordinal(2)),
            None,
            crate::refusal::announcement::ViewGen(1),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        let op1 = OpGen(1);
        let mut only_one = coverage.clone();
        only_one.name.union_interval(Ordinal(1), Ordinal(1));
        coalescer.on_post_committed(
            op1,
            &[RowCoverage {
                id: E1.to_owned(),
                view_gen: crate::refusal::announcement::ViewGen(1),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes: only_one.clone(),
            }],
        );
        // An ack for another op settles nothing (still owed/debt).
        coalescer.on_post_acked_exact(
            &[E1.to_owned()],
            0,
            t,
            OpGen(9),
            1,
            crate::refusal::announcement::OpKind::Post,
            "banner",
            &[RowCoverage {
                id: E1.to_owned(),
                view_gen: crate::refusal::announcement::ViewGen(1),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes: only_one.clone(),
            }],
        );
        assert_eq!(
            coalescer.cold_notified_map()[E1].delivered,
            LaneSet::default()
        );
        // The matching op's exact coverage settles only covered ordinals 1? Here
        // both covered 1..2 were committed; ack only ordinal 1.
        let mut ack_one = LaneSet::default();
        ack_one.name.union_interval(Ordinal(1), Ordinal(1));
        coalescer.on_post_acked_exact(
            &[E1.to_owned()],
            0,
            t,
            op1,
            1,
            crate::refusal::announcement::OpKind::Post,
            "banner",
            &[RowCoverage {
                id: E1.to_owned(),
                view_gen: crate::refusal::announcement::ViewGen(1),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes: ack_one,
            }],
        );
        let notified = &coalescer.cold_notified_map()[E1];
        assert!(notified.delivered.contains(Ordinal(1)));
        assert!(!notified.delivered.contains(Ordinal(2)));
        assert!(notified.coverage.contains(Ordinal(2)));
        assert!(!notified.coverage.contains(Ordinal(1)));
    }

    #[test]
    fn affected_suppression_preserves_other_lane_debt() {
        let t = Instant::now();
        let mut coverage = LaneSet::default();
        coverage.name.union_interval(Ordinal(1), Ordinal(1));
        coverage.other.union_interval(Ordinal(2), Ordinal(2));
        let mut coalescer = coalescer(PromptMode::Immediate);
        coalescer.on_affected_presented(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            coverage,
            Some(Ordinal(2)),
            None,
            crate::refusal::announcement::ViewGen(1),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        coalescer.on_prompt_signal(PromptSignal::Answered {
            entry_id: E1.to_owned(),
            count: 2,
            destination: destination("api.example.com"),
            suppress_destination: true,
            observed_at: t,
            projection: None,
        });
        let notified = &coalescer.cold_notified_map()[E1];
        assert!(notified.coverage.other.contains(Ordinal(2)));
        assert!(!notified.coverage.name.contains(Ordinal(1)));
    }

    #[test]
    fn affected_remove_ack_clears_presence_not_delivered_ledger() {
        let t = Instant::now();
        let mut coverage = LaneSet::default();
        coverage.other.union_interval(Ordinal(1), Ordinal(1));
        let mut c = coalescer(PromptMode::Immediate);
        c.on_affected_presented(
            &denial(E1, "api.example.com", 1),
            None,
            EntryOffer::SessionOrProject,
            coverage.clone(),
            Some(Ordinal(1)),
            None,
            crate::refusal::announcement::ViewGen(1),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        let op = OpGen(1);
        c.on_post_committed(
            op,
            &[RowCoverage {
                id: E1.to_owned(),
                view_gen: crate::refusal::announcement::ViewGen(1),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes: coverage.clone(),
            }],
        );
        c.on_post_acked_exact(
            &[E1.to_owned()],
            0,
            t,
            op,
            1,
            crate::refusal::announcement::OpKind::Post,
            "banner",
            &[RowCoverage {
                id: E1.to_owned(),
                view_gen: crate::refusal::announcement::ViewGen(1),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes: coverage,
            }],
        );
        assert!(c.cold_notified_map()[E1].delivered.contains(Ordinal(1)));
        c.on_remove_acked();
        assert!(
            !c.cold_notified_map().contains_key(E1),
            "delivered-only context is not re-posted after remove"
        );
        assert!(c.poll_desired(t, false, false).is_none());
    }
    #[test]
    fn affected_facts_adopt_supplier_even_when_visible_bytes_match() {
        let t = Instant::now();
        let mut coverage = LaneSet::default();
        coverage.other.union_interval(Ordinal(1), Ordinal(1));
        let mut c = coalescer(PromptMode::Immediate);
        let entry = denial(E1, "api.example.com", 1);
        c.on_affected_presented(
            &entry,
            None,
            EntryOffer::SessionOrProject,
            coverage.clone(),
            Some(Ordinal(1)),
            None,
            crate::refusal::announcement::ViewGen(1),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        let revision = c.revision();
        c.on_affected_presented(
            &entry,
            None,
            EntryOffer::SessionOrProject,
            coverage,
            Some(Ordinal(2)),
            None,
            crate::refusal::announcement::ViewGen(2),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        assert!(c.revision() > revision, "supplier ordinal change is news");
        assert_eq!(c.affected_coverage(E1).map(|(_, _)| ()), Some(()));
    }

    #[test]
    fn affected_answer_receipt_scopes_to_exact_ordinals() {
        let t = Instant::now();
        let mut coverage = LaneSet::default();
        coverage.name.union_interval(Ordinal(2), Ordinal(3));
        let mut c = coalescer(PromptMode::Immediate);
        c.on_affected_presented(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            coverage,
            Some(Ordinal(3)),
            None,
            crate::refusal::announcement::ViewGen(1),
            crate::refusal::announcement::Epoch(0),
            t,
        );
        let mut settled = LaneSet::default();
        settled.name.union_interval(Ordinal(2), Ordinal(2));
        c.on_answered_affected_exact(E1, &settled, &destination("api.example.com"), false);
        let notified = &c.cold_notified_map()[E1];
        assert!(!notified.coverage.contains(Ordinal(2)));
        assert!(notified.coverage.contains(Ordinal(3)));
    }
    /// T7: a same-incarnation retry keeps the acknowledged banner passive;
    /// after a Remove ack the reintroduced entry ID is not alerted by the old
    /// acknowledgment (the next post is active).
    #[test]
    fn same_incarnation_retry_passive_reintroduced_id_not_alerted() {
        let t = Instant::now();
        let mut c = coalescer(PromptMode::Immediate);
        c.on_entry(
            &denial(E1, "api.example.com", 1),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t,
        );
        let (first, first_ids, first_revision) = owed(c.poll_desired(t, false, false));
        assert!(!first.passive);
        c.on_entry(
            &denial(E1, "api.example.com", 2),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t + milliseconds(1),
        );
        let (_, _, second_revision) = owed(c.poll_desired(t + milliseconds(1), false, false));
        c.on_post_acked(&first_ids, first_revision, t + milliseconds(2));
        // Same incarnation retry (new revision) after the first ack: passive.
        let (retry, retry_ids, retry_revision) =
            owed(c.poll_desired(t + milliseconds(2) + MIN_POST_INTERVAL, true, false));
        assert!(retry.passive, "same-incarnation retry must not re-alert");
        assert_eq!(retry.title, "Blocked: tcp api.example.com:443 (2×)");
        c.on_post_acked(&retry_ids, retry_revision, t + milliseconds(3));
        // Remove ack clears presence; a reintroduced same ID with a newer attempt
        // must not inherit the old alerted flag (next post active).
        c.on_remove_acked();
        c.on_entry(
            &denial(E1, "api.example.com", 3),
            Some(destination("api.example.com")),
            EntryOffer::SessionOrProject,
            t + milliseconds(4),
        );
        // An old ack arriving again cannot mark the reintroduced ID alerted.
        c.on_post_acked(&retry_ids, retry_revision, t + milliseconds(5));
        let (reintroduced, _, _) = owed(c.poll_desired(t + milliseconds(6), false, false));
        assert!(
            !reintroduced.passive,
            "a reintroduced ID after Remove ack opens actively"
        );
        assert_eq!(reintroduced.title, "Blocked: tcp api.example.com:443 (3×)");
        let _ = second_revision;
    }

    #[test]
    fn cold_pending_map_never_expands_non_history_or_beyond_retained_attempts() {
        use crate::refusal::announcement::{MAX_RETAINED_ATTEMPTS_PER_ROW, OrdRange};
        let t = Instant::now();
        let mut c = coalescer(PromptMode::AfterPromptGrace);
        c.on_entry(
            &denial(E1, "api.example.com", 1000),
            None,
            EntryOffer::SessionOrProject,
            t,
        );
        let non_history = c.cold_pending_map();
        let row = &non_history[E1];
        assert_eq!(
            row.coverage.other.ranges,
            vec![OrdRange::new(Ordinal(1), Ordinal(1000))]
        );
        assert!(
            row.attempts.is_empty(),
            "non-history legacy rows keep coverage only, no per-attempt state"
        );
        let bounded = c.cold_pending_map_with(&|_| Some(1000));
        assert_eq!(
            bounded[E1].attempts.len(),
            MAX_RETAINED_ATTEMPTS_PER_ROW,
            "history expansion is capped at the retained-attempt bound"
        );
    }
}

#[cfg(test)]
mod retained_context_tests {
    use super::*;
    use crate::refusal::announcement::{AttemptEvidence, Epoch, ViewGen};
    use crate::refusal::{Destination, EntryKey};

    fn meta() -> SessionMeta {
        SessionMeta {
            project_hash: "9c1f00aa".to_owned(),
            project_name: "demo".to_owned(),
            session_id: SessionId::parse("3f9a12c4").unwrap(),
        }
    }

    fn denial(id: &str, name: &str) -> RefusalEntry {
        RefusalEntry {
            id: id.to_owned(),
            key: EntryKey {
                kind: Kind::NetworkDenial,
                destination: Destination::Host {
                    protocol: "tcp".to_owned(),
                    name: name.to_owned(),
                    port: Some(443),
                },
                credential: None,
            },
            layer: "tenant".to_owned(),
            last_site: "tls-sni".to_owned(),
            last_ip: None,
            name: None,
            last_location: None,
            last_reason: None,
            last_revision: 1,
            count: 1,
            ignored: None,
            first_ms: 1_000,
            last_ms: 1_001,
        }
    }

    fn name_coverage(ordinal: u64) -> LaneSet {
        let mut lanes = LaneSet::default();
        lanes
            .name
            .union_interval(Ordinal(ordinal), Ordinal(ordinal));
        lanes
    }

    fn evidence(name: &str) -> AttemptEvidence {
        AttemptEvidence {
            name: Some(crate::refusal::GuestName {
                name: name.to_owned(),
                source: "sni".to_owned(),
                truncated: false,
            }),
            site: "tls-sni".to_owned(),
            ip: None,
            observed_ms: 1_000,
            policy_revision: 1,
        }
    }

    fn presented(c: &mut Coalescer, id: &str, name: &str, ordinal: u64, now: Instant) {
        let allowance =
            Allowance::parse(&format!("tcp://{name}:443")).expect("a hostname allowance");
        let mut entry = denial(id, name);
        entry.count = ordinal;
        c.on_affected_presented(
            &entry,
            Some(allowance),
            EntryOffer::SessionOrProject,
            name_coverage(ordinal),
            Some(Ordinal(ordinal)),
            Some(evidence(name)),
            ViewGen(ordinal),
            Epoch(0),
            now,
        );
    }

    fn post_and_ack(c: &mut Coalescer, now: Instant) -> Vec<String> {
        let Some(DesiredState::Post {
            included_ids,
            revision,
            coverage,
            op,
            ..
        }) = c.poll_desired(now, false, false)
        else {
            panic!("expected a post");
        };
        c.on_post_committed(op, &coverage);
        c.on_post_acked_exact(
            &included_ids,
            revision,
            now,
            op,
            1,
            OpKind::Post,
            "banner",
            &coverage,
        );
        included_ids
    }

    #[test]
    fn d11_coalescer_retained_context_excluded_from_ordered_ids_and_payload() {
        let t = Instant::now();
        let mut c = Coalescer::new(meta(), PromptMode::Immediate, Timings::default());
        presented(&mut c, "row-1", "retained.example", 1, t);
        let ids = post_and_ack(&mut c, t);
        assert_eq!(ids, vec!["row-1".to_owned()]);
        c.on_affected_quiet_ignored("row-1", true, t);
        assert!(c.is_retained("row-1"));
        assert!(c.ordered().is_empty());
        assert!(c.notified_ids().is_empty());
        assert!(!c.has_new_destination());
    }

    #[test]
    fn d12_coalescer_retained_only_never_posts_or_removes() {
        let t = Instant::now();
        let mut c = Coalescer::new(meta(), PromptMode::Immediate, Timings::default());
        presented(&mut c, "row-1", "retained.example", 1, t);
        post_and_ack(&mut c, t);
        c.on_affected_quiet_ignored("row-1", true, t);
        assert!(c.poll_desired(t, false, false).is_none());
        assert!(c.poll_desired(t, true, false).is_none());
        assert!(c.on_session_end(t, false).is_none());
        assert!(c.on_session_end(t, true).is_none());
    }

    #[test]
    fn d13_coalescer_next_post_omits_retained_context() {
        let t = Instant::now();
        let mut c = Coalescer::new(meta(), PromptMode::Immediate, Timings::default());
        presented(&mut c, "row-1", "retained.example", 1, t);
        post_and_ack(&mut c, t);
        c.on_affected_quiet_ignored("row-1", true, t);
        presented(&mut c, "row-2", "new.example", 1, t);
        let Some(DesiredState::Post {
            payload,
            included_ids,
            ..
        }) = c.poll_desired(t + Duration::from_secs(60), true, false)
        else {
            panic!("new active entry posts");
        };
        assert_eq!(included_ids, vec!["row-2".to_owned()]);
        assert!(
            !payload.body.contains("retained.example"),
            "{}",
            payload.body
        );
        assert!(
            !payload.title.contains("retained.example"),
            "{}",
            payload.title
        );
    }

    #[test]
    fn d14_coalescer_ack_and_failure_settlement_ignores_retained_context() {
        let t = Instant::now();
        let mut c = Coalescer::new(meta(), PromptMode::Immediate, Timings::default());
        presented(&mut c, "row-1", "retained.example", 1, t);
        post_and_ack(&mut c, t);
        c.on_affected_quiet_ignored("row-1", true, t);
        let coverage = vec![RowCoverage {
            id: "row-1".to_owned(),
            view_gen: ViewGen(1),
            cuts_epoch: Epoch(0),
            lanes: name_coverage(1),
        }];
        c.on_post_acked_exact(
            &["row-1".to_owned()],
            0,
            t,
            OpGen(1),
            2,
            OpKind::Post,
            "banner",
            &coverage,
        );
        c.on_post_failed(OpGen(1), &coverage);
        assert!(c.is_retained("row-1"));
        assert!(c.notified.get("row-1").unwrap().coverage.is_empty());
    }

    #[test]
    fn d15_coalescer_remove_acked_prunes_retained_context() {
        let t = Instant::now();
        let mut c = Coalescer::new(meta(), PromptMode::Immediate, Timings::default());
        presented(&mut c, "row-1", "retained.example", 1, t);
        post_and_ack(&mut c, t);
        c.on_affected_quiet_ignored("row-1", true, t);
        c.on_remove_acked();
        assert!(!c.notified.contains_key("row-1"));
        assert!(!c.is_retained("row-1"));
    }

    #[test]
    fn d7_quiet_ignored_preserves_acknowledged_context_and_no_remove_later_post_omits_it() {
        let t = Instant::now();
        let mut c = Coalescer::new(meta(), PromptMode::Immediate, Timings::default());
        presented(&mut c, "row-1", "retained.example", 1, t);
        post_and_ack(&mut c, t);
        c.on_affected_quiet_ignored("row-1", true, t);
        // The acknowledged banner stays; no DesiredState::None (Remove) is owed.
        assert!(c.poll_desired(t, true, false).is_none());
        presented(&mut c, "row-2", "other.example", 1, t);
        let Some(DesiredState::Post { included_ids, .. }) =
            c.poll_desired(t + Duration::from_secs(60), true, false)
        else {
            panic!("other row posts");
        };
        assert_eq!(included_ids, vec!["row-2".to_owned()]);
        // A later Presented clears retention and re-enters ordered().
        presented(
            &mut c,
            "row-1",
            "retained.example",
            2,
            t + Duration::from_millis(1),
        );
        assert!(!c.is_retained("row-1"));
        let Some(DesiredState::Post { included_ids, .. }) =
            c.poll_desired(t + Duration::from_secs(10), true, false)
        else {
            panic!("presented after retention posts");
        };
        assert!(included_ids.contains(&"row-1".to_owned()));
    }
}
