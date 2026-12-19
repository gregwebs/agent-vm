//! Following the runtime's `network.log` into memory and onto disk.
//!
//! One task owns the stream; one *thread* owns the file. The split is the whole
//! point: a slow or wedged disk must not stall the reader, and a reader that
//! falls behind must not grow the launcher's memory without bound.
//!
//! Ordering is owned by [`Persister`]: it holds at most one pending job and
//! keeps the newest, so a burst of updates costs one write rather than one write
//! each, and a job older than the last one written is dropped. The final write is
//! terminal — nothing after it may replace the record that says the session
//! ended.
//!
//! Nothing here fails a launch (AC14). Every failure is either a gap in the
//! record (marked, and shown as a footer) or the end of following.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use futures::future::BoxFuture;
use microsandbox::MicrosandboxError;
use microsandbox::logs::{
    LogCursor, LogEntry, LogSource, LogStreamOptions, LogStreamStart, NetworkLogRecord,
};
use tokio::sync::{broadcast, watch};

use super::SessionSnapshot;
use super::announcement;
use super::log::SessionsDir;

/// The longest the log may trail ingestion by while writes succeed (AC3). The
/// bound starts at ingestion, not at the guest's refusal: the runtime wakes this
/// follower on the append itself (microsandbox #126), and keeps its 2 s interval
/// only as a net for a notification that never arrived.
pub(crate) const POST_INTERVAL: Duration = Duration::from_secs(2);

/// The persistence tick: the follower posts a dirty snapshot on the first tick
/// after ingestion, so the tick *is* the rate limit and the log trails ingestion
/// by at most this plus the write.
///
/// A quarter of [`POST_INTERVAL`] on purpose. A tick of the full interval would
/// make the bound exactly the interval, so any scheduling latency at all would
/// break it — which is what the previous shape did: it gated the post on
/// "`POST_INTERVAL` since the last post" *and* woke every `POST_INTERVAL`, so a
/// sub-millisecond offset could push a post a whole tick later.
const POST_TICK: Duration = Duration::from_millis(POST_INTERVAL.as_millis() as u64 / 4);

/// How often a session with no control socket writes a heartbeat. Three of
/// these fit inside [`super::log::HEARTBEAT_STALE_MS`], so one missed write does
/// not make a live session look unclean.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Reopen attempts after a stream error before following gives up.
const REOPEN_TRIES: u32 = 3;
const REOPEN_PAUSE: Duration = Duration::from_secs(1);

/// How long [`Persister::post_final`]'s owner waits for the last write.
pub(crate) const FINAL_WAIT: Duration = Duration::from_secs(2);

/// How many updates a subscriber may fall behind before it is told it lagged.
pub(crate) const UPDATE_BUFFER: usize = 256;

/// The SDK's log stream, restated here because the SDK keeps the alias behind a
/// private module. A type alias is transparent, so this *is* the SDK's
/// `LogStream`.
pub(crate) type LogStream = std::pin::Pin<
    Box<dyn futures::Stream<Item = microsandbox::MicrosandboxResult<LogEntry>> + Send + 'static>,
>;

/// Opens one stream over this sandbox's `network.log`.
///
/// A shared closure rather than a `Sandbox` handle so (a) the real engine can be
/// driven over a hand-written log in a test with no VM, and (b) the follower and
/// the post-stop drain hold the *same* opener. The plan wrote `FnMut`; `Fn` is
/// what lets the drain re-open after the follower has stopped.
pub(crate) type Opener = Arc<
    dyn Fn(LogStreamOptions) -> BoxFuture<'static, microsandbox::MicrosandboxResult<LogStream>>
        + Send
        + Sync,
>;

/// The one non-following read that finishes a session (§6.4's step 2).
pub(crate) fn drain_options(cursor: Option<LogCursor>) -> LogStreamOptions {
    LogStreamOptions {
        sources: vec![LogSource::Network],
        start: match cursor {
            Some(cursor) => LogStreamStart::From(cursor),
            None => LogStreamStart::Beginning,
        },
        until: None,
        follow: false,
    }
}

/// The one shared state a feed has: the entries, and the update channel.
///
/// The mutation lock is also the handoff lock. Taking a snapshot and subscribing
/// under it is what makes `subscribe` race-free: an update can be neither lost
/// between the two nor delivered twice into the snapshot.
pub(crate) struct LiveRefusals {
    state: Mutex<LiveState>,
}

struct LiveState {
    session: super::SessionRefusals,
    /// The one shared ring: one `PublishedEvent` per raw item on the cold
    /// path (same order/count), plus raw-less `CutBatch`/`Withdraw` only once
    /// projection is active. Carries the monotone `PubSeq`. Socket subscribers
    /// read only `Update.raw` from it; announcement consumers read every item.
    events: broadcast::Sender<announcement::PublishedEvent>,
    /// The hint fence, locked after the live lock (live lock → hint fence).
    /// Shared (via `Arc`) with the session's `Hint` so the refusal line's once-ness
    /// is the gate's armed/committed/claimed state, not a detached flag.
    hint: Arc<announcement::HintGate>,
    /// Unique per live owner; binds a controlled `ReaderProgress` to it.
    #[allow(dead_code)]
    owner_nonce: u64,
    /// Set synchronously when the owner begins teardown or is dropped, so an
    /// accepted connection cannot mutate session ignores after it.
    mutations_closed: bool,
}

fn next_owner_nonce() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::SeqCst)
}

/// A raw subscriber over the shared ring: yields only `Update.raw`, skipping
/// raw-less internal `CutBatch`/`Withdraw` items (and sharing the ring's lag
/// boundary with announcement consumers).
pub(crate) struct RawUpdates {
    rx: broadcast::Receiver<announcement::PublishedEvent>,
}

impl RawUpdates {
    pub(crate) async fn recv(&mut self) -> Result<super::Update, broadcast::error::RecvError> {
        loop {
            match self.rx.recv().await? {
                announcement::PublishedEvent {
                    payload: announcement::EventPayload::Update { raw, .. },
                    ..
                } => return Ok(raw),
                _ => continue,
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn try_recv(&mut self) -> Result<super::Update, broadcast::error::TryRecvError> {
        loop {
            match self.rx.try_recv()? {
                announcement::PublishedEvent {
                    payload: announcement::EventPayload::Update { raw, .. },
                    ..
                } => return Ok(raw),
                _ => continue,
            }
        }
    }
}

impl LiveRefusals {
    pub(crate) fn new(session: super::SessionRefusals) -> Arc<Self> {
        let (events, _) = broadcast::channel(UPDATE_BUFFER);
        Arc::new(Self {
            state: Mutex::new(LiveState {
                session,
                events,
                hint: Arc::new(announcement::HintGate::new()),
                owner_nonce: next_owner_nonce(),
                mutations_closed: false,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, LiveState> {
        // A follower panic would poison the lock; the entries are still readable
        // and refusing to serve them would turn a display failure into a launch
        // failure, so the guard is taken through the poison.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn snapshot(&self) -> SessionSnapshot {
        self.lock().session.snapshot()
    }

    /// The typed snapshot carrier for one surface: one raw snapshot plus only
    /// that surface's sparse overlay.
    pub(crate) fn snapshot_typed_for(
        &self,
        surface: announcement::Surface,
    ) -> announcement::TypedSnapshot {
        let mut state = self.lock();
        state.session.sync_incomplete_notice();
        state.session.typed_snapshot_for(surface)
    }

    /// Test-only full carrier across all surfaces.
    #[cfg(test)]
    pub(crate) fn snapshot_typed(&self) -> announcement::TypedSnapshot {
        let mut state = self.lock();
        state.session.sync_incomplete_notice();
        state.session.typed_snapshot()
    }

    /// Run `f` under the live lock. Narrow: the authoritative-answer fence
    /// (allowances state -> live lock, never reverse) is the only non-feed
    /// caller; `f` receives the live session to perform `try_begin_handoff` and
    /// settlement in one critical section.
    pub(crate) fn with_live<R>(&self, f: impl FnOnce(&mut super::SessionRefusals) -> R) -> R {
        let mut state = self.lock();
        let result = f(&mut state.session);
        state.session.sync_incomplete_notice();
        result
    }

    /// The once-per-session typed notice sink, test-observable.
    #[allow(dead_code)]
    pub(crate) fn notice_sink(&self) -> announcement::NoticeSink {
        self.lock().session.notice_sink()
    }

    /// The shared hint fence: the refusal line's once-ness is this gate's
    /// armed/committed/claimed state, so a replacement ticket re-arms the
    /// session's one `Hint` without a detached flag.
    pub(crate) fn hint_gate(&self) -> Arc<announcement::HintGate> {
        Arc::clone(&self.lock().hint)
    }

    /// One bounded page of this launch's adopted ignores, copied under the lock
    /// and encoded by the caller after it is released (#904 PR 1).
    pub(crate) fn ignore_page(
        &self,
        after: Option<&crate::ignores::IgnoredName>,
    ) -> crate::ignores::IgnorePage {
        self.lock().session.ignore_page(after)
    }

    /// One bounded page at protocol v5: tool sources plus active session marks.
    pub(crate) fn ignore_page_v5(
        &self,
        after: Option<&crate::ignores::IgnoredName>,
    ) -> crate::ignores::IgnorePage {
        self.lock().session.ignore_page_v5(after)
    }

    /// Close the session-ignore mutation gate under the synchronous live lock.
    pub(crate) fn close_mutations(&self) {
        self.lock().mutations_closed = true;
    }

    /// Apply one session-only ignore under the live lock. Declared ownership is
    /// checked first (immutable, even during teardown), then the ending gate.
    pub(crate) fn apply_session_ignore(
        &self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
        row_id: Option<&str>,
    ) -> crate::ignores::SessionIgnoreResult {
        #[cfg(test)]
        session_ignore_test_gates::hit(session_ignore_test_gates::Point::BeforeApply);
        let mut state = self.lock();
        if let Some(declared) = state.session.declared_ignore(name) {
            return crate::ignores::SessionIgnoreResult::Declared {
                destination: name.as_str().to_owned(),
                tool: declared.tool,
                source: declared.source.label(),
            };
        }
        if state.mutations_closed || state.session.is_ended() || state.session.capture_started() {
            return crate::ignores::SessionIgnoreResult::Ending {
                destination: name.as_str().to_owned(),
            };
        }
        let was_active = state.session.projection_active();
        let (result, event) = state.session.apply_session_ignore(name, record_id, row_id);
        let Some(event) = event else {
            return result;
        };
        #[cfg(test)]
        session_ignore_test_gates::hit(session_ignore_test_gates::Point::AfterFloorsBeforePublish);
        let matches_ignore = |ticket: &announcement::HintTicket| {
            ticket.surface == announcement::Surface::Hint
                && ticket
                    .target
                    .canonical
                    .as_ref()
                    .is_some_and(|canonical| canonical.as_str() == name.as_str())
        };
        if !was_active && state.session.projection_active() {
            let targeted = state.hint.lock().phase.targeted_by(&matches_ignore);
            let outcome = state.hint.with(|gate| gate.activate(targeted));
            if outcome.notice {
                state.session.note_incomplete(
                    outcome
                        .incomplete
                        .unwrap_or(announcement::IncompleteReason::SomeRefusalsNotRetained),
                );
            }
        }
        #[cfg(test)]
        session_ignore_test_gates::hit(session_ignore_test_gates::Point::BeforeHintCancel);
        state.hint.with(|gate| gate.cut_matching(matches_ignore));
        state.session.sync_incomplete_notice();
        let pub_seq = state.session.next_pub_seq();
        let published = announcement::PublishedEvent {
            pub_seq,
            payload: event,
        };
        let _ = state.events.send(published);
        #[cfg(test)]
        session_ignore_test_gates::hit(session_ignore_test_gates::Point::AfterPublish);
        result
    }

    /// Remove one session ignore mark under the live lock. A declared name is
    /// reported as config-owned; no event is published and no hint re-armed.
    pub(crate) fn remove_session_ignore(
        &self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
    ) -> crate::ignores::SessionUnignoreResult {
        let mut state = self.lock();
        if let Some(declared) = state.session.declared_ignore(name) {
            return crate::ignores::SessionUnignoreResult::Declared {
                destination: name.as_str().to_owned(),
                tool: declared.tool,
                source: declared.source.label(),
            };
        }
        if state.mutations_closed || state.session.is_ended() || state.session.capture_started() {
            return crate::ignores::SessionUnignoreResult::Ending {
                destination: name.as_str().to_owned(),
            };
        }
        state.session.remove_session_ignore(name, record_id)
    }

    /// A snapshot and a subscription taken together: the one handoff that
    /// neither loses an update nor repeats one.
    pub(crate) fn subscribe(&self) -> (SessionSnapshot, RawUpdates) {
        let state = self.lock();
        (
            state.session.snapshot(),
            RawUpdates {
                rx: state.events.subscribe(),
            },
        )
    }

    /// Fold one record in and publish the result, if it changed anything.
    ///
    /// An announced attempt comes back as the exact hint ticket, with its
    /// generation and ordering stamps assigned **under the live lock → hint fence**
    /// so a later stale fire/permit can be rejected. `None` is a record that
    /// changed nothing. Every update is published and marked dirty, quiet and lost
    /// ones included, so a session whose only activity is ignored refusals still
    /// records them.
    pub(crate) fn ingest(
        &self,
        record: &NetworkLogRecord,
        dirty: &mut bool,
        now_ms: i64,
    ) -> Option<IngestOutcome> {
        let mut state = self.lock();
        if state.session.is_ended() {
            return None;
        }
        state.session.beat(now_ms);
        let (update, ingested) = state.session.ingest_attempt(record)?;
        let affected = state.session.take_pending_affected();
        state.session.sync_incomplete_notice();
        // Sent while the lock is held: `broadcast::Sender::send` never blocks, and
        // sending outside it would let a subscriber take a snapshot that already
        // contains the entry and then receive it again as an update.
        publish_update_with(&mut state, update, affected);
        *dirty = true;
        match ingested {
            super::Ingested::Announced(attempt) => {
                // Assign the exact ticket under live lock → hint fence.
                let epoch = state.session.epoch();
                let admission_rev = state.session.revision();
                let admission_pub_seq = state.session.pub_seq();
                let active = state.session.projection_active();
                let gap_seq = state.session.gap_seq();
                let (ticket, overflow) = state.hint.with(|gate| {
                    let ticket = gate.note_announced(
                        attempt,
                        active,
                        gap_seq,
                        epoch,
                        admission_rev,
                        admission_pub_seq,
                    );
                    (ticket, gate.notice_sent)
                });
                if overflow {
                    state
                        .session
                        .note_incomplete(announcement::IncompleteReason::SomeRefusalsNotRetained);
                }
                Some(IngestOutcome::Announced(ticket))
            }
            super::Ingested::Quiet => Some(IngestOutcome::Quiet),
        }
    }

    fn mark_gap(&self, dirty: &mut bool) {
        let mut state = self.lock();
        if let Some(update) = state.session.mark_gap() {
            publish_update(&mut state, update);
            *dirty = true;
        }
        // Every gap observation is mirrored to the hint fence even when the raw
        // ring publishes nothing (blocker 1: repeated gaps publish no item).
        let gap_seq = state.session.gap_seq();
        state.hint.lock().observe_gap(gap_seq);
    }

    /// Record a gap the follower could not record itself: its position is unknown
    /// because it panicked or would not stop, so what it skipped cannot be
    /// re-read without counting some records twice.
    pub(crate) fn note_gap(&self) {
        let mut dirty = false;
        self.mark_gap(&mut dirty);
    }

    fn beat(&self, now_ms: i64) {
        self.lock().session.beat(now_ms);
    }

    /// Mark the session ended and publish it. Idempotent: the first end wins, so
    /// a teardown that runs twice cannot move `ended_ms`.
    pub(crate) fn ended(&self, now_ms: i64) -> SessionSnapshot {
        let mut state = self.lock();
        let update = state.session.ended(now_ms);
        let snapshot = state.session.snapshot();
        publish_update(&mut state, update);
        snapshot
    }

    /// The typed end: raw carrier plus capture token, frozen carrier with
    /// explicit cut floors, and an empty bounded `FinalJournal`. Both persister
    /// calls keep receiving the raw [`Self::ended`] snapshot; this is the
    /// announcement consumers' carrier.
    pub(crate) fn ended_typed(
        &self,
        now_ms: i64,
    ) -> (announcement::TypedSnapshot, announcement::FinalCarrier) {
        let mut state = self.lock();
        let update = state.session.ended(now_ms);
        publish_update(&mut state, update);
        let carrier = state.session.freeze();
        state.session.sync_incomplete_notice();
        (
            state
                .session
                .typed_snapshot_for(announcement::Surface::Desktop),
            carrier,
        )
    }

    /// Subscribe an announcement consumer: the typed snapshot plus an ordered
    /// typed-event reader. The surface selects the consumer's own
    /// overlay and installs its immutable subscription baselines atomically
    /// under the live lock; the reader yields every surface's ordered events.
    pub(crate) fn subscribe_announcements(
        &self,
        surface: announcement::Surface,
        start: announcement::Start,
    ) -> (announcement::Read, announcement::Reader) {
        let (read, reader) = {
            let mut state = self.lock();
            let snapshot = state.session.typed_snapshot_for(surface);
            if matches!(start, announcement::Start::First) {
                let ledger = state.session.cold_ledger_mut(surface);
                for entry in &snapshot.raw.entries {
                    ledger.install_baseline(&entry.id, announcement::Ordinal(entry.count));
                }
            }
            let read = announcement::Read { snapshot, start };
            let reader = announcement::Reader::new(surface, state.events.subscribe());
            (read, reader)
        };
        // Test-only barrier after the atomic snapshot+subscribe handoff: a test
        // can publish an update while the subscriber has its exact snapshot and
        // live reader but has not yet consumed either.
        #[cfg(test)]
        snapshot_test_gates::hit(snapshot_test_gates::Point::AfterSubscribeHandoff);
        (read, reader)
    }

    /// Test seam: apply a name cut under the live lock, publishing one raw-less
    /// `CutBatch` typed event (never a raw `Update`).
    #[cfg(test)]
    pub(crate) fn cut(
        &self,
        surface: announcement::Surface,
        canonical: &crate::egress_hostname::CanonicalHostname,
    ) -> announcement::EventPayload {
        activation_test_gates::hit(
            activation_test_gates::Point::BeforeActivationLock,
            canonical.as_str(),
        );
        let mut state = self.lock();
        if state.session.is_ended() || state.session.capture_started() {
            // Cuts/ingest freeze at ended: reject the post-end cut as a no-op
            // without publishing an event, bumping the epoch or moving floors.
            return announcement::EventPayload::CutBatch {
                rev: state.session.revision(),
                epoch: state.session.epoch(),
                cut: announcement::CutId(state.session.epoch().get()),
                changes: Vec::new(),
                notice: None,
            };
        }
        let was_active = state.session.projection_active();
        let payload = state.session.cut(surface, canonical);
        let now_active = state.session.projection_active();
        // Only a Hint-surface cut excludes hint candidates, matched by exact
        // canonical/lane facts and attempt position (never merely a changed row
        // id; Prompt/Desktop cuts never cancel Hint obligations).
        let cut_floors: Vec<(String, announcement::Ordinal)> = match &payload {
            announcement::EventPayload::CutBatch { changes, .. } => changes
                .iter()
                .filter_map(|change| {
                    state
                        .session
                        .cut_floor_for(surface, &change.id)
                        .map(|floor| (change.id.clone(), floor))
                })
                .collect(),
            _ => Vec::new(),
        };
        let matches_cut = |ticket: &announcement::HintTicket| {
            if surface != announcement::Surface::Hint
                || ticket.surface != announcement::Surface::Hint
            {
                return false;
            }
            if ticket.target.canonical.as_ref() != Some(canonical) {
                return false;
            }
            match (&ticket.target.row_id, ticket.target.row_ordinal) {
                (Some(row), Some(ordinal)) => cut_floors
                    .iter()
                    .any(|(id, floor)| id == row && ordinal <= *floor),
                (None, _) => true,
                _ => false,
            }
        };
        if !was_active && now_active {
            // First activation of Book under live lock → hint fence: apply the
            // outcome table exactly once (targeted if this activating cut
            // excludes the pending ticket).
            let targeted = state.hint.lock().phase.clone().targeted_by(&matches_cut);
            let outcome = state.hint.with(|gate| gate.activate(targeted));
            if outcome.notice {
                state.session.note_incomplete(
                    outcome
                        .incomplete
                        .unwrap_or(announcement::IncompleteReason::SomeRefusalsNotRetained),
                );
            }
        }
        // A cut invalidates matching uncommitted candidates and re-arms the
        // earliest retained survivor (committed/claimed stays terminal).
        state.hint.with(|gate| gate.cut_matching(matches_cut));
        state.session.sync_incomplete_notice();
        let pub_seq = state.session.next_pub_seq();
        let event = announcement::PublishedEvent {
            pub_seq,
            payload: payload.clone(),
        };
        let _ = state.events.send(event);
        payload
    }

    /// Test seam: feed one hint ticket into the gate under live → hint lock.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn note_hint_ticket(&self, ticket: Option<announcement::HintTicket>, active: bool) {
        let state = self.lock();
        let gap_seq = state.session.gap_seq();
        state.hint.lock().note_attempt(ticket, active, gap_seq);
    }

    /// Test seam: activation outcome table under live → hint lock.
    #[cfg(test)]
    pub(crate) fn activate_hint(
        &self,
        targeted: announcement::ActivationTarget,
    ) -> announcement::ActivationOutcome {
        let mut state = self.lock();
        let outcome = state.hint.lock().activate(targeted.is_targeted());
        if outcome.notice {
            state.session.note_incomplete(
                outcome
                    .incomplete
                    .unwrap_or(announcement::IncompleteReason::SomeRefusalsNotRetained),
            );
        }
        outcome
    }

    /// Test seam: commit/claim a hint ticket generation.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn commit_hint(&self, generation: u64) {
        let state = self.lock();
        state.hint.lock().commit(generation);
    }

    #[cfg(test)]
    pub(crate) fn claim_hint(&self) {
        let state = self.lock();
        state.hint.lock().claim();
    }

    /// Test seam: cut matching hint candidates and re-arm the earliest survivor.
    #[cfg(test)]
    pub(crate) fn cut_hint_candidates(&self, matches: impl Fn(&announcement::HintTicket) -> bool) {
        let state = self.lock();
        state.hint.lock().cut_matching(matches);
    }

    /// Test access to the hint gate state (under live → hint lock).
    #[cfg(test)]
    pub(crate) fn hint_state<R>(&self, f: impl FnOnce(&announcement::HintGateState) -> R) -> R {
        let state = self.lock();
        let guard = state.hint.lock();
        f(&guard)
    }

    #[cfg(test)]
    pub(crate) fn projection_active_for_test(&self) -> bool {
        self.lock().session.projection_active()
    }

    /// Test access to the live session under the live lock.
    #[cfg(test)]
    pub(crate) fn with_session<R>(&self, f: impl FnOnce(&super::SessionRefusals) -> R) -> R {
        let state = self.lock();
        f(&state.session)
    }

    /// Classify a controlled replacement against this live owner. Order:
    /// missing/wrong owner and future cursor are missing evidence; an ambiguous
    /// handoff is an unknown delivery outcome; a source gap or unverifiable row
    /// position is not-retained. Normal suppression is never incomplete.
    #[allow(dead_code)]
    fn identity_reason(
        &self,
        state: &LiveState,
        progress: &announcement::ReaderProgress,
        target_surface: Option<announcement::Surface>,
    ) -> Option<announcement::IncompleteReason> {
        if progress.owner != Some(state.owner_nonce)
            || progress.owner_ptr != Some(self as *const Self as usize)
        {
            return Some(announcement::RecoveryProblem::WrongOwner.reason());
        }
        if let Some(surface) = target_surface
            && progress.surface != surface
        {
            return Some(announcement::RecoveryProblem::WrongOwner.reason());
        }
        if progress.checkpoint.pub_seq > state.session.pub_seq()
            || progress.checkpoint.rev > state.session.revision()
        {
            return Some(announcement::RecoveryProblem::FutureCursor.reason());
        }
        None
    }

    fn replacement_reason(
        &self,
        state: &LiveState,
        progress: &announcement::ReaderProgress,
    ) -> Option<announcement::IncompleteReason> {
        if let Some(reason) = self.identity_reason(state, progress, None) {
            return Some(reason);
        }
        if progress.ambiguous_handoff {
            return Some(announcement::RecoveryProblem::AmbiguousHandoff.reason());
        }
        let raw = state.session.snapshot();
        if raw.gap {
            return Some(announcement::RecoveryProblem::SourceGap.reason());
        }
        let unverifiable = progress
            .observed
            .iter()
            .chain(progress.baselines.iter())
            .any(|(id, ordinal)| {
                raw.entries
                    .iter()
                    .find(|entry| &entry.id == id)
                    .map_or(ordinal.get() > 0, |entry| ordinal.get() > entry.count)
            });
        if unverifiable {
            return Some(announcement::RecoveryProblem::ExhaustedPosition.reason());
        }
        None
    }

    /// Test seam: controlled receiver replacement scaffolding. A wrong
    /// owner or future cursor returns typed incomplete; otherwise a fresh
    /// snapshot + reader with the checkpoint as the replay cutoff.
    #[cfg(test)]
    pub(crate) fn replace(
        &self,
        progress: announcement::ReaderProgress,
    ) -> announcement::ReplacementOutcome {
        let mut state = self.lock();
        let reason = self.replacement_reason(&state, &progress);
        let snapshot = state.session.typed_snapshot_for(progress.surface);
        let reader = announcement::Reader::new(progress.surface, state.events.subscribe());
        if let Some(reason) = reason {
            state.session.note_incomplete(reason);
            announcement::ReplacementOutcome::Incomplete {
                snapshot,
                reader,
                reason,
            }
        } else {
            announcement::ReplacementOutcome::Complete { snapshot, reader }
        }
    }

    /// Progress bound to this live owner at the current published checkpoint.
    #[cfg(test)]
    pub(crate) fn reader_progress(
        &self,
        surface: announcement::Surface,
    ) -> announcement::ReaderProgress {
        let state = self.lock();
        announcement::ReaderProgress::owned(
            surface,
            announcement::ReaderCheckpoint {
                rev: state.session.revision(),
                pub_seq: state.session.pub_seq(),
            },
            state.owner_nonce,
            self as *const Self as usize,
        )
    }

    /// Progress bound to this live owner at an arbitrary consumed checkpoint,
    /// carrying the surface's exact cold-ledger baselines/observed watermarks.
    pub(crate) fn progress_at(
        &self,
        surface: announcement::Surface,
        checkpoint: announcement::ReaderCheckpoint,
    ) -> announcement::ReaderProgress {
        let state = self.lock();
        let ledger = state.session.cold_ledger(surface);
        let mut progress = announcement::ReaderProgress::owned(
            surface,
            checkpoint,
            state.owner_nonce,
            self as *const Self as usize,
        );
        progress.baselines = ledger.baselines.clone();
        progress.observed = ledger.observed.clone();
        progress
    }

    /// Controlled receiver replacement: under the live lock drain the old
    /// typed reader (staged replay then channel queue), classify progress, and
    /// resubscribe. Intact drains become a replay-then-snapshot reader in
    /// `pub_seq` order; a lag reports `UnreadUpdatesLost` + one notice and never
    /// truncates the retained subset as complete.
    pub(crate) fn replace_reader(
        &self,
        progress: announcement::ReaderProgress,
        mut old: announcement::Reader,
    ) -> announcement::ReplacementOutcome {
        let mut state = self.lock();
        let surface = old.surface;
        if let Some(reason) = self.identity_reason(&state, &progress, Some(surface)) {
            // Identity/surface/future mismatch: reject without consuming or
            // replacing the old reader, so unread events survive.
            state.session.note_incomplete(reason);
            let snapshot = state.session.typed_snapshot_for(surface);
            return announcement::ReplacementOutcome::Incomplete {
                snapshot,
                reader: old,
                reason,
            };
        }
        let mut drained = Vec::new();
        let lagged = old.drain_for_replacement(&mut drained).err();
        let reason = if lagged.is_some() {
            Some(announcement::IncompleteReason::UnreadUpdatesLost)
        } else {
            self.replacement_reason(&state, &progress)
        };
        let snapshot = state.session.typed_snapshot_for(surface);
        let rx = state.events.subscribe();
        match reason {
            Some(reason) => {
                state.session.note_incomplete(reason);
                announcement::ReplacementOutcome::Incomplete {
                    snapshot,
                    reader: announcement::Reader::new(surface, rx),
                    reason,
                }
            }
            None => {
                let cutoff = snapshot.pub_seq;
                let replay: Vec<announcement::PublishedEvent> = drained
                    .into_iter()
                    .filter(|event| event.pub_seq > progress.checkpoint.pub_seq)
                    .collect();
                let reconcile = snapshot.clone();
                let reader =
                    announcement::Reader::from_replay(surface, rx, replay, reconcile, cutoff);
                announcement::ReplacementOutcome::Complete { snapshot, reader }
            }
        }
    }

    /// Test seam: controlled replacement that drains the old receiver under the
    /// live lock. A lagged receiver reports `UnreadUpdatesLost` + one
    /// notice and never truncates the retained prefix as complete.
    #[cfg(test)]
    pub(crate) fn replace_with_drain(
        &self,
        progress: announcement::ReaderProgress,
        mut old: broadcast::Receiver<announcement::PublishedEvent>,
    ) -> (
        announcement::ReplacementOutcome,
        Vec<announcement::PublishedEvent>,
    ) {
        let mut state = self.lock();
        let mut drained = Vec::new();
        let mut lagged = false;
        loop {
            match old.try_recv() {
                Ok(event) => drained.push(event),
                Err(broadcast::error::TryRecvError::Lagged(_)) => {
                    lagged = true;
                    break;
                }
                Err(broadcast::error::TryRecvError::Empty)
                | Err(broadcast::error::TryRecvError::Closed) => break,
            }
        }
        let reason = if lagged {
            Some(announcement::IncompleteReason::UnreadUpdatesLost)
        } else {
            self.replacement_reason(&state, &progress)
        };
        let snapshot = state.session.typed_snapshot_for(progress.surface);
        let reader = announcement::Reader::new(progress.surface, state.events.subscribe());
        let outcome = match reason {
            Some(reason) => {
                state.session.note_incomplete(reason);
                announcement::ReplacementOutcome::Incomplete {
                    snapshot,
                    reader,
                    reason,
                }
            }
            None => announcement::ReplacementOutcome::Complete { snapshot, reader },
        };
        (outcome, drained)
    }

    /// Valid live owner + retained progress recovery, with no disk input (the
    /// display log has no live checkpoint and never overrides live state).
    #[allow(dead_code)]
    pub(crate) fn recover_live(
        &self,
        progress: announcement::ReaderProgress,
    ) -> announcement::RecoveryOutcome {
        let mut state = self.lock();
        match self.replacement_reason(&state, &progress) {
            None => announcement::RecoveryOutcome::Complete {
                snapshot: state.session.typed_snapshot_for(progress.surface),
            },
            Some(reason) => {
                state.session.note_incomplete(reason);
                announcement::RecoveryOutcome::Incomplete {
                    reason,
                    notice: announcement::RecoveryNotice::new(
                        &state.session.snapshot().info.id,
                        reason,
                    ),
                }
            }
        }
    }
}

/// Publish one raw update to the legacy ring and the matching typed event to
/// the announcement ring, assigning the monotone `PubSeq` under the same live
/// lock. Cold paths emit exactly one raw item and one typed `Update` per base
/// item (same order/count).
fn publish_update(
    state: &mut MutexGuard<'_, LiveState>,
    update: super::Update,
) -> announcement::PubSeq {
    publish_update_with(state, update, Vec::new())
}

fn publish_update_with(
    state: &mut MutexGuard<'_, LiveState>,
    update: super::Update,
    affected: Vec<announcement::RowChange>,
) -> announcement::PubSeq {
    let pub_seq = state.session.next_pub_seq();
    let event = announcement::PublishedEvent {
        pub_seq,
        payload: announcement::EventPayload::Update {
            raw: update.clone(),
            affected,
        },
    };
    let _ = state.events.send(event);
    pub_seq
}

/// The one hint stderr gets (AC7).
///
/// The refusal line's once-ness is the shared hint fence's armed/committed/
/// claimed state when a gate is attached: a replacement ticket re-arms
/// it without a detached flag, and a stale/cut ticket writes nothing. The
/// notifications-off line is an independent once-flag (no gate), and un-gated
/// test hints keep the legacy flag.
#[cfg(test)]
pub(crate) mod hint_test_gates {
    use super::super::super::test_fixtures::gates::{SyncGate, SyncRegistry, arm_sync, hit_sync};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        DirectBeforeCommit,
    }

    static GATES: SyncRegistry<Point> = Mutex::new(Vec::new());

    pub(crate) fn arm(point: Point) -> Arc<SyncGate> {
        arm_sync(&GATES, point, None)
    }

    pub(crate) fn hit(point: Point) {
        hit_sync(&GATES, point, None);
    }
}

#[cfg(test)]
pub(crate) mod activation_test_gates {
    use super::super::super::test_fixtures::gates::{SyncGate, SyncRegistry, arm_sync, hit_sync};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        BeforeActivationLock,
    }

    static GATES: SyncRegistry<Point> = Mutex::new(Vec::new());

    pub(crate) fn arm(point: Point, target: &str) -> Arc<SyncGate> {
        arm_sync(&GATES, point, Some(target))
    }

    pub(crate) fn hit(point: Point, target: &str) {
        hit_sync(&GATES, point, Some(target));
    }
}

#[cfg(test)]
pub(crate) mod session_ignore_test_gates {
    use super::super::super::test_fixtures::gates::{SyncRegistry, hit_sync};
    use std::sync::Mutex;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        BeforeApply,
        AfterFloorsBeforePublish,
        BeforeHintCancel,
        AfterPublish,
    }

    static GATES: SyncRegistry<Point> = Mutex::new(Vec::new());

    pub(crate) fn hit(point: Point) {
        hit_sync(&GATES, point, None);
    }
}

#[cfg(test)]
pub(crate) mod snapshot_test_gates {
    use super::super::super::test_fixtures::gates::{SyncGate, SyncRegistry, arm_sync, hit_sync};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        AfterSubscribeHandoff,
    }

    static GATES: SyncRegistry<Point> = Mutex::new(Vec::new());

    pub(crate) fn arm(point: Point) -> Arc<SyncGate> {
        arm_sync(&GATES, point, None)
    }

    pub(crate) fn hit(point: Point) {
        hit_sync(&GATES, point, None);
    }
}

pub(crate) struct Hint {
    /// The shared fence for the refusal line; `None` for notifications-off and
    /// un-gated test hints.
    gate: Option<Arc<announcement::HintGate>>,
    /// The legacy once-flag, used only when `gate` is `None`.
    fired: AtomicBool,
    /// What this hint says. ADR-0064's refusal hint is [`Line::Refusal`], rendered
    /// by [`hint_line`]; the notifications-off line is a fixed sentence
    /// ([`crate::notify::NOTIFICATIONS_OFF`]) and is delivered by exactly the same
    /// machinery (#501 slice 4 R6).
    line: Line,
    /// What the first refusal named, for the line that names it. For a gated
    /// refusal line this is the fallback once a generation is committed/claimed;
    /// while armed, the fence's ticket names the destination.
    destination: Mutex<Option<String>>,
    /// Where the line goes. Production is stderr; a test captures it, so the
    /// once-ness can be counted rather than inferred from a flag.
    sink: HintSink,
    /// The PTY relay a not-yet-fired hint was redirected to (#501 slice 3 R26).
    ///
    /// Held and checked under the same lock `fire` uses, so the hint is delivered
    /// to exactly one of the two surfaces: whichever of `redirect` and `fire` takes
    /// this lock first decides, and the other observes it.
    relay: Mutex<Option<Arc<RelayHint>>>,
}

/// A hint's text: one sentence, or one sentence that names its destination.
enum Line {
    /// A line that stands as written (the notifications-off hint).
    Fixed(&'static str),
    /// ADR-0064's line, which names the refused destination when the first
    /// refusal said what it was ([`hint_line`]).
    Refusal,
}

enum HintSink {
    Stderr,
    #[cfg(test)]
    Capture(Arc<Mutex<Vec<String>>>),
}

/// The relay's end of a redirected hint.
///
/// A redirected hint is *owed* to the relay the moment it fires, and *delivered*
/// when the relay's writer accepts its bytes; [`HintRelay::detach`] is the one
/// other way out, so a hint still owed at session end goes to stderr exactly as
/// it does today. Generation-aware: the fence's armed generation is the
/// source of truth for a gated line, so a cut re-arm wakes the relay with no
/// further ingest.
struct RelayHint {
    /// The last generation `fire_ticket` owed (0 = none). For a gated line the
    /// fence is authoritative; this is the raw owe.
    pending_generation: AtomicU64,
    /// The highest generation the prompt consumed.
    consumed_generation: AtomicU64,
    /// The line's bytes reached the writer (terminal).
    delivered: AtomicBool,
    /// The prompt question claimed the hint (terminal and spent).
    claimed: AtomicBool,
    notified: tokio::sync::Notify,
}

impl RelayHint {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            pending_generation: AtomicU64::new(0),
            consumed_generation: AtomicU64::new(0),
            delivered: AtomicBool::new(false),
            claimed: AtomicBool::new(false),
            notified: tokio::sync::Notify::new(),
        })
    }

    fn owe(&self, generation: u64) {
        self.pending_generation.store(generation, Ordering::SeqCst);
        // `notify_waiters` wakes only registered waiters; `fired` re-checks the
        // pending generation first, so a waiter that was not yet registered when
        // this ran still sees the hint on its next poll.
        self.notified.notify_waiters();
    }

    fn pending(&self) -> u64 {
        self.pending_generation.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn pending_for_test(&self) -> u64 {
        self.pending_generation.load(Ordering::SeqCst)
    }

    fn consumed(&self) -> u64 {
        self.consumed_generation.load(Ordering::SeqCst)
    }

    fn consume(&self, generation: u64) {
        self.consumed_generation
            .fetch_max(generation, Ordering::SeqCst);
    }

    fn delivered(&self) -> bool {
        self.delivered.load(Ordering::SeqCst)
    }

    fn mark_delivered(&self) {
        self.delivered.store(true, Ordering::SeqCst);
        self.notified.notify_waiters();
    }

    fn claimed(&self) -> bool {
        self.claimed.load(Ordering::SeqCst)
    }

    fn mark_claimed(&self) {
        self.claimed.store(true, Ordering::SeqCst);
        self.delivered.store(true, Ordering::SeqCst);
        self.notified.notify_waiters();
    }
}

/// The relay's handle on a hint routed to it. By value, so the route has to be
/// detached (or the hint delivered) before the handle is dropped.
#[derive(Clone)]
pub(crate) struct HintRelay {
    hint: Arc<Hint>,
    relay: Arc<RelayHint>,
}

impl HintRelay {
    /// Today's bytes for a terminal: `\r`, this hint's line, `\r\n`.
    ///
    /// Instance-specific, not one fixed frame: two hints share this seam
    /// (#501 slice 4 R6), and framing the refusal line for the notifications-off
    /// one printed the wrong sentence (Phase 3's F7). Written by the relay's own
    /// writer, so it can never land inside a guest or prompt sequence.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let line = self.line();
        let mut bytes = Vec::with_capacity(line.len() + 3);
        bytes.push(b'\r');
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        bytes
    }

    /// The line this route delivers, now that a fired hint knows the destination
    /// it names.
    pub(crate) fn line(&self) -> String {
        self.hint.line()
    }

    /// Wait for an unconsumed pending generation. Cancel-safe: the pending
    /// generation is re-read before every wait, so a missed wakeup costs one poll.
    ///
    /// Returns the generation to consume. Parks for good once the line is
    /// delivered or claimed (terminal): a wait that returned for ever would keep
    /// its `select!` branch ready for ever (finding 5).
    pub(crate) async fn fired(&self) -> u64 {
        loop {
            if self.relay.delivered() || self.relay.claimed() {
                return std::future::pending().await;
            }
            let pending = self.current_pending();
            if pending != 0 && pending > self.relay.consumed() {
                return pending;
            }
            self.notified().await;
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_generation_for_test(&self) -> u64 {
        self.relay.pending_for_test()
    }

    /// The generation owed now: the fence's armed generation for a gated line
    /// (so a cut re-arm is seen with no further ingest), else the last owe.
    fn current_pending(&self) -> u64 {
        match &self.hint.gate {
            Some(gate) => gate.armed_generation().unwrap_or(0),
            None => self.relay.pending(),
        }
    }

    async fn notified(&self) {
        match &self.hint.gate {
            Some(gate) => gate.changed().await,
            None => self.relay.notified.notified().await,
        }
    }

    /// Consume `generation` (the prompt handled this fire). Returns whether it is
    /// still the armed generation: a stale fire is rejected and queues nothing.
    /// Stale generations never advance the consumed watermark, so a lower stale
    /// value cannot poison a later replacement generation.
    pub(crate) fn consume(&self, generation: u64) -> bool {
        match &self.hint.gate {
            Some(gate) => {
                if !gate.is_armed_generation(generation) {
                    return false;
                }
                self.relay.consume(generation);
                true
            }
            None => {
                self.relay.consume(generation);
                true
            }
        }
    }

    /// Take the hint if `generation` is still the armed generation: `Some` means
    /// [`Self::bytes`] must be written exactly once. A stale generation (cut/
    /// cancelled/committed/claimed) writes nothing and is **not** marked delivered
    /// ( permit validation). For a gated line, this is the routed commit:
    /// the writer handoff of hint bytes. Validation and commit are one atomic
    /// fence transition, and the ticket's own destination is captured under the
    /// same lock.
    pub(crate) fn take_generation(&self, generation: u64) -> Option<u64> {
        if self.relay.delivered() || self.relay.claimed() {
            return None;
        }
        let pending = self.current_pending();
        if pending == 0 || pending != generation {
            return None;
        }
        if let Some(gate) = &self.hint.gate {
            let destination = gate.with(|state| {
                if !state.is_armed_generation(generation) {
                    return None;
                }
                let destination = match &state.phase {
                    announcement::HintPhase::Owed(ticket) => ticket.target.destination_text.clone(),
                    _ => None,
                };
                state.commit(generation);
                Some(destination)
            });
            let destination = destination?;
            // A replacement ticket (cut re-arm, no new ingest) names its own
            // destination: record it (including `None`, clearing any stale A
            // destination) before the line is framed.
            self.hint.set_destination(destination);
        }
        self.relay.mark_delivered();
        Some(generation)
    }

    /// The terminal was told by something better than the line — the access
    /// prompt's own question. Nothing is owed to stderr, and [`Self::fired`] parks
    /// for good: the claim is unconditional and order-independent, so a hint that
    /// fires after the claim stays quiet too. A gated line marks its fence
    /// claimed (terminal for every later generation).
    pub(crate) fn claim(&self) {
        self.relay.mark_claimed();
        if let Some(gate) = &self.hint.gate {
            gate.with(|state| {
                if !matches!(state.phase, announcement::HintPhase::Committed(_)) {
                    state.claim();
                }
            });
        }
    }

    /// Remove this route from the hint's slot, if it still owns it.
    fn clear_route(&self) {
        let mut route = self
            .hint
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if route
            .as_ref()
            .is_some_and(|relay| Arc::ptr_eq(relay, &self.relay))
        {
            *route = None;
        }
    }

    /// The typed line still owed to stderr, if any: delivered/claimed/committed
    /// lines are terminal, a stale pending generation writes nothing, and a gated
    /// replacement ticket names its own destination from the fence. Reads only
    /// the retained pending ticket/gate state; writes nothing.
    fn owed_line(&self) -> Option<String> {
        if self.relay.delivered() || self.relay.claimed() {
            return None;
        }
        match &self.hint.gate {
            Some(gate) => {
                let state = gate.lock();
                let announcement::HintPhase::Owed(ticket) = &state.phase else {
                    return None;
                };
                Some(match self.hint.line {
                    Line::Fixed(text) => text.to_owned(),
                    Line::Refusal => hint_line(ticket.target.destination_text.as_deref()),
                })
            }
            None => {
                if self.relay.pending() == 0 {
                    return None;
                }
                Some(self.hint.line())
            }
        }
    }

    /// Give the hint back to stderr. Returns whether a hint fired but was never
    /// written, which the session epilogue must then print as it does today.
    #[cfg(test)]
    pub(crate) fn detach(self) -> bool {
        self.clear_route();
        self.owed_line().is_some()
    }

    /// Detach this route and return only the still-owed typed line (exactly one
    /// epilogue line per kind), validating the retained pending ticket/fence
    /// state. The line is computed after the route is taken so a concurrent fire
    /// cannot race the epilogue dispatch.
    pub(crate) fn take_owed_line(self) -> Option<String> {
        self.clear_route();
        self.owed_line()
    }
}

/// ADR-0064's line, naming the refused destination when the first refusal said
/// what it was.
///
/// The destination is [`super::Destination::hint_target`]'s rendering: a DNS
/// name or an address, ASCII and bounded by construction. So this line carries no
/// guest punctuation — a newline cannot forge a launcher line out of it and a `;`
/// cannot add a sentence to it — and the framing below (`\r{line}\r\n`) can trust
/// one byte per char.
pub(crate) fn hint_line(destination: Option<&str>) -> String {
    let mut line = String::from("==> The sandbox refused a guest network request");
    if let Some(destination) = destination {
        line.push_str(" for ");
        line.push_str(destination);
    }
    line.push_str("; run `agent-vm access` to see refusals (shown once per session)");
    line
}

impl Default for Hint {
    fn default() -> Self {
        Self::new()
    }
}

impl Hint {
    fn with_line(line: Line) -> Self {
        // The terminal framing below (`\r{line}\r\n`) assumes one byte per char.
        // A fixed line is a constant in this crate (`notify::tests::
        // the_notifications_off_line_is_terminal_safe` pins it), and a named
        // destination is ASCII by construction ([`hint_line`]).
        if let Line::Fixed(text) = line {
            assert!(text.is_ascii(), "a hint line must be ASCII");
        }
        Self {
            gate: None,
            fired: AtomicBool::new(false),
            line,
            destination: Mutex::new(None),
            sink: HintSink::Stderr,
            relay: Mutex::new(None),
        }
    }

    pub(crate) fn new() -> Self {
        Self::with_line(Line::Refusal)
    }

    /// The session's refusal hint sharing the live fence: the fence's
    /// armed/committed/claimed state is its once-ness, so a replacement ticket
    /// re-arms it and a stale ticket writes nothing.
    pub(crate) fn new_with_gate(gate: Arc<announcement::HintGate>) -> Self {
        let mut hint = Self::with_line(Line::Refusal);
        hint.gate = Some(gate);
        hint
    }

    /// The session's second hint: macOS notifications are off (#501 slice 4 R6).
    ///
    /// A separate `Hint` rather than a second line on this one: the two lines are
    /// independent facts (a refusal was filed, notifications cannot show it), and
    /// answering a question claims the refusal hint only.
    ///
    /// `LiveSession` builds it, and the driver fires it.
    pub(crate) fn notifications_off() -> Self {
        Self::with_line(Line::Fixed(crate::notify::NOTIFICATIONS_OFF))
    }

    /// A hint that records what it would have printed.
    #[cfg(test)]
    pub(crate) fn capture() -> (Self, Arc<Mutex<Vec<String>>>) {
        Self::capture_line(Line::Refusal)
    }

    /// A capturing refusal hint attached to a shared fence (test-only).
    #[cfg(test)]
    pub(crate) fn capture_with_gate(
        gate: Arc<announcement::HintGate>,
    ) -> (Self, Arc<Mutex<Vec<String>>>) {
        let (mut hint, lines) = Self::capture_line(Line::Refusal);
        hint.gate = Some(gate);
        (hint, lines)
    }

    /// The same, for the notifications-off line.
    #[cfg(test)]
    pub(crate) fn capture_notifications_off() -> (Self, Arc<Mutex<Vec<String>>>) {
        Self::capture_line(Line::Fixed(crate::notify::NOTIFICATIONS_OFF))
    }

    #[cfg(test)]
    fn capture_line(line: Line) -> (Self, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                gate: None,
                fired: AtomicBool::new(false),
                line,
                destination: Mutex::new(None),
                sink: HintSink::Capture(Arc::clone(&lines)),
                relay: Mutex::new(None),
            },
            lines,
        )
    }

    /// The line this hint carries. For a gated refusal line the armed ticket
    /// names the destination; once committed/claimed the last-fired destination
    /// is the fallback. An unfired line reads with nothing named.
    pub(crate) fn line(&self) -> String {
        match self.line {
            Line::Fixed(text) => text.to_owned(),
            Line::Refusal => hint_line(self.destination_for_line().as_deref()),
        }
    }

    fn destination_for_line(&self) -> Option<String> {
        match &self.gate {
            Some(gate) => match &gate.lock().phase {
                announcement::HintPhase::Owed(ticket) => ticket.target.destination_text.clone(),
                _ => self
                    .destination
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            },
            None => self
                .destination
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
        }
    }

    /// Whether this hint has already fired (spent or delivered).
    fn has_fired(&self) -> bool {
        match &self.gate {
            Some(gate) => !matches!(gate.lock().phase, announcement::HintPhase::Available),
            None => self.fired.load(Ordering::SeqCst),
        }
    }

    fn set_destination(&self, destination: Option<String>) {
        match self.line {
            // A fixed line names nothing; a destination here is a caller's error.
            Line::Fixed(_) => debug_assert!(destination.is_none(), "a fixed hint names nothing"),
            Line::Refusal => {
                *self
                    .destination
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = destination;
            }
        }
    }

    fn write_line(&self) {
        match &self.sink {
            HintSink::Stderr => write_hint_to_stderr(&self.line()),
            #[cfg(test)]
            HintSink::Capture(lines) => lines
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(self.line()),
        }
    }

    /// Route a not-yet-fired hint to the PTY relay (#501 slice 3 R26).
    ///
    /// A hint that already fired stays where it went: stderr. Taking the route
    /// lock before deciding is what makes "exactly one surface" true rather than
    /// likely — `fire`/`fire_ticket` decides under the same lock.
    pub(crate) fn redirect(self: &Arc<Self>) -> HintRelay {
        let mut route = self
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let relay = RelayHint::new();
        if !self.has_fired() {
            *route = Some(Arc::clone(&relay));
        }
        HintRelay {
            hint: Arc::clone(self),
            relay,
        }
    }

    /// Fire the exact announced ticket through the shared fence. A stale ticket
    /// (cut/cancelled/committed/claimed) writes nothing. Routed bytes are owed to
    /// the relay and committed at the writer handoff; un-routed stderr delivery
    /// commits here (the dispatch decision) before the detached write.
    pub(crate) fn fire_ticket(&self, ticket: announcement::HintTicket) {
        let Some(gate) = &self.gate else {
            // Un-gated (test) hint: the legacy once-flag and route-lock ordering.
            self.fire(ticket.target.destination_text.clone());
            return;
        };
        let destination = ticket.target.destination_text.clone();
        let route = self
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Route lock first (the same order `redirect` uses), then validate the
        // fence. A stale/cut/cancelled/committed/claimed ticket writes nothing.
        if !gate.is_armed_generation(ticket.generation) {
            return;
        }
        if let Some(relay) = route.as_ref() {
            self.set_destination(destination);
            relay.owe(ticket.generation);
            return;
        }
        // Direct dispatch: validate-and-commit are one atomic fence transition
        // under the route lock, then bytes are written outside every lock.
        #[cfg(test)]
        hint_test_gates::hit(hint_test_gates::Point::DirectBeforeCommit);
        let committed = gate.with(|state| {
            if state.is_armed_generation(ticket.generation) {
                state.commit(ticket.generation);
                true
            } else {
                false
            }
        });
        drop(route);
        if !committed {
            return;
        }
        self.set_destination(destination);
        self.write_line();
    }

    /// Deliver the hint at most once, naming `destination` when the hint names
    /// one. The legacy un-gated once-flag (notifications-off, and un-gated test
    /// hints). Detached, so a stalled stderr delays no teardown; the delivery
    /// handle is dropped, so nothing waits for it either.
    ///
    /// The route lock is taken before the once-flag, so a hint firing while
    /// `redirect` runs is either routed or printed, never both and never neither.
    ///
    /// `pub(crate)` so the notification driver can fire the session's
    /// notifications-off hint (#501 slice 4 R6); the once-flag is the only gate,
    /// so repeated denials are already no-ops.
    pub(crate) fn fire(&self, destination: Option<String>) {
        debug_assert!(
            self.gate.is_none(),
            "a gated refusal hint fires through fire_ticket"
        );
        let route = self
            .relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.fired.swap(true, Ordering::SeqCst) {
            return;
        }
        self.set_destination(destination);
        if let Some(relay) = route.as_ref() {
            // Un-gated: a fixed non-zero generation is the "fired once" marker.
            relay.owe(1);
            return;
        }
        drop(route);
        self.write_line();
    }

    /// Fire as the follower would, for a test that drives the relay directly.
    #[cfg(test)]
    pub(crate) fn fire_for_test(&self) {
        self.fire(None);
    }

    /// The same, naming a destination as a refusal record would.
    #[cfg(test)]
    pub(crate) fn fire_naming_for_test(&self, destination: &str) {
        self.fire(Some(destination.to_owned()));
    }

    #[cfg(test)]
    fn fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }
}

/// One hint line on stderr, in today's framing.
///
/// One function for every stderr path: the ordinary one, and the epilogue's, when a
/// redirected hint was still owed at session end. Framed on a terminal so a line the
/// guest is mid-way through cannot swallow it.
///
/// The line is [`hint_line`]'s or a constant in [`crate::notify`];
/// `notify::tests::the_notifications_off_line_is_terminal_safe` asserts the
/// property the framing relies on.
pub(crate) fn write_hint_to_stderr(line: &str) {
    let text = if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        format!("\r{line}\r")
    } else {
        line.to_owned()
    };
    drop(crate::launch_notice::LaunchNotices::to_stderr().emit_detached(text));
}

/// The following stream's options: the refusal log source, from the start, live.
pub(crate) fn options(start: &LogStreamStart) -> LogStreamOptions {
    LogStreamOptions {
        // `Network` is never in the default source set, so this is the only way
        // to read refusal records at all.
        sources: vec![LogSource::Network],
        start: start.clone(),
        until: None,
        follow: true,
    }
}

/// Follow `network.log` until `stop` is set or following gives up.
///
/// Returns the last cursor it read, so the caller can drain the rest of the file
/// after the producer has stopped (§6.4's `finish`) instead of losing whatever
/// was written after the last poll.
///
/// Every wait — the `open`, the pause between attempts, and the stream itself —
/// runs under the one ticker and the one stop check. That is what makes AC3's
/// persistence deadline a property of the follower rather than of a healthy
/// stream: a session whose stream will not open is exactly when a dirty record
/// would otherwise wait, and a session told to stop is exactly when it must not
/// keep sleeping through the pause.
pub(crate) async fn follow(
    open: Opener,
    live: Arc<LiveRefusals>,
    persist: PersistHandle,
    hint: Arc<Hint>,
    mut stop: watch::Receiver<bool>,
    has_socket: bool,
) -> Option<LogCursor> {
    let mut cursor: Option<LogCursor> = None;
    let mut dirty = false;
    let mut start = LogStreamStart::Beginning;
    let mut failures = 0u32;
    let mut ticker = tokio::time::interval(POST_TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut beat = Beat {
        persist: persist.clone(),
        last_post: tokio::time::Instant::now(),
    };

    let cursor = 'follow: loop {
        let opened = match wait(
            open(options(&start)),
            &mut stop,
            &mut ticker,
            &mut beat,
            &live,
            has_socket,
            &mut dirty,
        )
        .await
        {
            Some(opened) => opened,
            None => break 'follow cursor,
        };
        let mut stream = match opened {
            Ok(stream) => stream,
            Err(error) => {
                if !resume_after(
                    &error,
                    &mut start,
                    &mut failures,
                    &mut cursor,
                    &live,
                    &mut dirty,
                ) {
                    break 'follow cursor;
                }
                if wait(
                    tokio::time::sleep(REOPEN_PAUSE),
                    &mut stop,
                    &mut ticker,
                    &mut beat,
                    &live,
                    has_socket,
                    &mut dirty,
                )
                .await
                .is_none()
                {
                    break 'follow cursor;
                }
                continue;
            }
        };
        loop {
            // No reset here: the failure count is reset by a *read*
            // (`Some(Ok(_))` below), not by an open. A stream that opens and
            // then errors immediately is the case the cap exists for, so an
            // open on its own must not excuse it.
            let next = wait(
                futures::StreamExt::next(&mut stream),
                &mut stop,
                &mut ticker,
                &mut beat,
                &live,
                has_socket,
                &mut dirty,
            )
            .await;
            match next {
                None => break 'follow cursor,
                Some(Some(Ok(entry))) => {
                    failures = 0;
                    accept(entry, &live, &hint, &mut dirty, &mut cursor);
                }
                Some(Some(Err(error))) => {
                    if !resume_after(
                        &error,
                        &mut start,
                        &mut failures,
                        &mut cursor,
                        &live,
                        &mut dirty,
                    ) {
                        break 'follow cursor;
                    }
                    if wait(
                        tokio::time::sleep(REOPEN_PAUSE),
                        &mut stop,
                        &mut ticker,
                        &mut beat,
                        &live,
                        has_socket,
                        &mut dirty,
                    )
                    .await
                    .is_none()
                    {
                        break 'follow cursor;
                    }
                    break;
                }
                // The stream ended by itself. That is not "no more refusals
                // forever", so the follower tries the same resume as an error
                // would, bounded.
                Some(None) => {
                    failures += 1;
                    if failures > REOPEN_TRIES {
                        break 'follow cursor;
                    }
                    start = match &cursor {
                        Some(cursor) => LogStreamStart::From(cursor.clone()),
                        None => LogStreamStart::Beginning,
                    };
                    if wait(
                        tokio::time::sleep(REOPEN_PAUSE),
                        &mut stop,
                        &mut ticker,
                        &mut beat,
                        &live,
                        has_socket,
                        &mut dirty,
                    )
                    .await
                    .is_none()
                    {
                        break 'follow cursor;
                    }
                    break;
                }
            }
        }
    };
    // Leaving with a dirty record would wait for the next tick of a task that is
    // gone, so the last change is offered here even though nothing may be left to
    // write it (a teardown's `post_final` follows, and the persister keeps the
    // newer job).
    flush(&persist, &live, &mut dirty);
    cursor
}

/// The tick's work, kept in one value so a wait can drive it without owning the
/// follower's whole state.
struct Beat {
    persist: PersistHandle,
    /// When a snapshot was last offered, for the socketless heartbeat only: a
    /// dirty record is offered on the next tick regardless.
    last_post: tokio::time::Instant,
}

/// Offer a dirty snapshot. The tick is the rate limit, so there is no second
/// one here: a dirty record is posted on the first tick after ingestion.
fn flush(persist: &PersistHandle, live: &LiveRefusals, dirty: &mut bool) {
    if *dirty {
        persist.post(live.snapshot());
        *dirty = false;
    }
}

/// Await `future` while keeping the ticker and the stop check alive.
///
/// `None` means the stop was set (or its sender dropped): the caller stops
/// following. Every wait in [`follow`] goes through here, so a stop interrupts a
/// pause, an `open` and a stalled stream alike, and the persistence tick runs in
/// all of them.
async fn wait<F: std::future::Future>(
    future: F,
    stop: &mut watch::Receiver<bool>,
    ticker: &mut tokio::time::Interval,
    beat: &mut Beat,
    live: &LiveRefusals,
    has_socket: bool,
    dirty: &mut bool,
) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                // A sender that dropped is a stop too: nothing else sets it.
                if changed.is_err() || *stop.borrow() {
                    return None;
                }
            }
            _ = ticker.tick() => {
                live.beat(now_ms());
                let heartbeat = !has_socket && beat.last_post.elapsed() >= HEARTBEAT_INTERVAL;
                if *dirty || heartbeat {
                    beat.persist.post(live.snapshot());
                    beat.last_post = tokio::time::Instant::now();
                    *dirty = false;
                }
            }
            output = &mut future => return Some(output),
        }
    }
}

/// Decide how to resume after an error. `false` means stop following.
///
/// A missed rotation or an invalid cursor means the file being read has left the
/// chain, so **every retained file is newer**: reopening from `Beginning` cannot
/// double-count, and needs no watermark. Any other error resumes from the last
/// cursor, because that one is still valid.
fn resume_after(
    error: &MicrosandboxError,
    start: &mut LogStreamStart,
    failures: &mut u32,
    cursor: &mut Option<LogCursor>,
    live: &Arc<LiveRefusals>,
    dirty: &mut bool,
) -> bool {
    *failures += 1;
    if *failures > REOPEN_TRIES {
        return false;
    }
    live.mark_gap(dirty);
    *start = match error {
        MicrosandboxError::MissedRotation { .. } | MicrosandboxError::InvalidCursor(_) => {
            LogStreamStart::Beginning
        }
        _ => match cursor {
            Some(cursor) => LogStreamStart::From(cursor.clone()),
            None => LogStreamStart::Beginning,
        },
    };
    true
}

/// What one ingest means for the ring and the hint.
///
/// Distinct from [`super::Ingested`] (the decode-side seed): this carries the
/// fully-stamped ticket the caller must fire/validate against the shared fence.
#[allow(clippy::large_enum_variant)] // one outcome per ingest; boxing would allocate per refusal
pub(crate) enum IngestOutcome {
    /// Recorded but not announced (ignored/suppressed): no hint ticket.
    Quiet,
    /// Announced: the exact ticket, generation-assigned under the fence.
    Announced(announcement::HintTicket),
}

/// Decode one entry and fold it in.
///
/// The cursor is kept for *every* entry, decodable or not: the position is what
/// a resume means, and a line this build cannot read is still a line that has
/// been consumed.
pub(crate) fn accept(
    entry: LogEntry,
    live: &Arc<LiveRefusals>,
    hint: &Arc<Hint>,
    dirty: &mut bool,
    cursor: &mut Option<LogCursor>,
) {
    *cursor = Some(entry.cursor.clone());
    let Ok(record) = serde_json::from_slice::<NetworkLogRecord>(&entry.data) else {
        // The runtime wrote a record this build cannot decode: a newer format
        // version, or an event tag these SDK enums do not carry (`serde` has no
        // `#[serde(other)]` to fall back to). The line was read but its meaning
        // was not, so whether it was a refusal is unknown — a gap, not silence.
        live.mark_gap(dirty);
        return;
    };
    // Only an announced attempt may spend the hint's once-ness: an ignored
    // refusal is recorded, published and never announced, and 512 of them must not
    // silence the first refusal of a destination the tool really needs. The fire
    // is validated against the shared fence (a stale/cut ticket writes nothing).
    if let Some(IngestOutcome::Announced(ticket)) = live.ingest(&record, dirty, now_ms()) {
        hint.fire_ticket(ticket);
    }
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

/// The one ordered writer: a thread, one pending job, the newest kept.
pub(crate) struct Persister {
    slot: Arc<Slot>,
    /// `None` once the thread has been detached by `Drop`.
    thread: Option<std::thread::JoinHandle<()>>,
}

struct Slot {
    state: Mutex<SlotState>,
    wake: Condvar,
}

struct SlotState {
    /// The newest job waiting. A second post replaces it; only the newest
    /// snapshot is worth writing, because every snapshot is absolute.
    pending: Option<Job>,
    /// The revision the last write put on disk.
    written_rev: u64,
    stopping: bool,
    /// Set when [`PersistHandle::post_final`] has offered the final snapshot.
    /// Nothing may displace it: the terminal record is the one that says the
    /// session ended, and a dirty tick between the offer and the write would
    /// otherwise replace it with a snapshot that is not final.
    final_offered: bool,
    /// Set when the final snapshot has been written (or failed).
    finished: bool,
    /// Whether the final snapshot reached the disk. Only a persisted record may be
    /// followed by a final banner (R9, B5), so `FinalWait::wait` reports this
    /// rather than a bare "the writer is done".
    final_ok: bool,
    /// Test-only: the writer takes no job while this is set, so a test can put
    /// a job in the slot and know it is still there when `Drop` runs. See
    /// [`PersistHandle::hold_writer`].
    #[cfg(test)]
    holding: bool,
    /// Test-only: the writer is parked at [`SlotState::holding`], having taken
    /// nothing since.
    #[cfg(test)]
    held: bool,
}

enum Job {
    Snapshot(SessionSnapshot),
    Final(SessionSnapshot),
}

impl Job {
    fn snapshot(&self) -> &SessionSnapshot {
        match self {
            Self::Snapshot(snapshot) | Self::Final(snapshot) => snapshot,
        }
    }
}

impl Persister {
    /// Start the writer thread for one session.
    pub(crate) fn new(dir: SessionsDir) -> Self {
        let slot = Arc::new(Slot {
            state: Mutex::new(SlotState {
                pending: None,
                written_rev: 0,
                stopping: false,
                final_offered: false,
                finished: false,
                final_ok: false,
                #[cfg(test)]
                holding: false,
                #[cfg(test)]
                held: false,
            }),
            wake: Condvar::new(),
        });
        let worker = Arc::clone(&slot);
        let thread = std::thread::Builder::new()
            .name("agent-vm-refusal-log".into())
            .spawn(move || write_loop(&worker, &dir))
            .ok();
        Self { slot, thread }
    }

    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.slot
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A handle the follower can hold while this value keeps the thread alive.
    pub(crate) fn handle(&self) -> PersistHandle {
        PersistHandle {
            slot: Arc::clone(&self.slot),
        }
    }

    /// Offer a snapshot. Never blocks, never waits for the disk.
    pub(crate) fn post(&self, snapshot: SessionSnapshot) {
        self.handle().post(snapshot)
    }

    /// Offer the final snapshot, after which nothing replaces it.
    pub(crate) fn post_final(&self, snapshot: SessionSnapshot) -> FinalWait {
        self.handle().post_final(snapshot)
    }
}

/// The posting half of a [`Persister`], cloneable so it can outlive the caller.
#[derive(Clone)]
pub(crate) struct PersistHandle {
    slot: Arc<Slot>,
}

impl PersistHandle {
    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.slot
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Offer a snapshot. Never blocks, never waits for the disk.
    ///
    /// Refused once the final snapshot has been offered: a `post` that landed
    /// after it would displace the record that says the session ended.
    pub(crate) fn post(&self, snapshot: SessionSnapshot) {
        let mut state = self.lock();
        if state.stopping || state.final_offered || state.finished {
            return;
        }
        state.pending = Some(Job::Snapshot(snapshot));
        self.slot.wake.notify_one();
    }

    /// Offer the final snapshot, after which nothing replaces it.
    pub(crate) fn post_final(&self, snapshot: SessionSnapshot) -> FinalWait {
        let mut state = self.lock();
        if !state.stopping && !state.final_offered && !state.finished {
            state.pending = Some(Job::Final(snapshot));
            state.final_offered = true;
            self.slot.wake.notify_one();
        }
        let wait = FinalWait {
            slot: Arc::clone(&self.slot),
        };
        // The lock is released before the caller waits.
        drop(state);
        wait
    }
}

#[cfg(test)]
impl PersistHandle {
    /// Park the writer before it takes its next job, and wait until it is there.
    ///
    /// A test that holds the log's lock only blocks a *write*, and a blocked
    /// write gives up after `log::LOCK_WAIT`; a second later there is nothing
    /// deterministic about what is pending. A parked thread is: it takes nothing
    /// until [`PersistHandle::release_writer`], so the job a test posts next is
    /// provably still pending at [`Persister::drop`]. `limit` only bounds a
    /// hang, so a `false` says the thread took a job or never started.
    pub(crate) fn hold_writer(&self, limit: Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        let mut state = self.lock();
        state.holding = true;
        self.slot.wake.notify_all();
        while !state.held {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .slot
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
        true
    }

    /// Whether `post_final` has offered the terminal job (the capture is fixed).
    pub(crate) fn final_offered(&self) -> bool {
        self.lock().final_offered
    }

    /// Let the parked writer take the next job.
    pub(crate) fn release_writer(&self) {
        let mut state = self.lock();
        state.holding = false;
        drop(state);
        self.slot.wake.notify_all();
    }
}

impl Drop for Persister {
    /// Nonblocking on purpose: a teardown must not wait for a disk. The thread
    /// is detached; a write in flight finishes on its own.
    ///
    /// A pending *final* job is kept, so the thread still has it to write after
    /// this returns. `LiveSession::drop` may not block, so the detached thread is
    /// the only writer left for the record that says the session ended, and
    /// discarding the job here lost that record whenever the thread had not
    /// already taken it — a race the dropper wins on a loaded machine (#572). A
    /// pending snapshot is still dropped: the final job is the newer one, and a
    /// teardown has no reader left to serve.
    ///
    /// Keeping it makes the record possible, not certain. It is written on the
    /// thread's next iteration, and only if the process is still alive then, the
    /// thread exists (`new` silently keeps none when the spawn fails), and the
    /// write succeeds. Best effort is all a teardown that may not block can
    /// promise.
    fn drop(&mut self) {
        let mut state = self.lock();
        state.stopping = true;
        if !matches!(state.pending, Some(Job::Final(_))) {
            state.pending = None;
        }
        drop(state);
        self.slot.wake.notify_all();
        drop(self.thread.take());
    }
}

/// A bounded wait for the final write.
pub(crate) struct FinalWait {
    slot: Arc<Slot>,
}

impl FinalWait {
    /// Wait at most `limit` for the final write.
    ///
    /// `TimedOut` when the write did not finish in time, `Persisted` when the final
    /// snapshot reached the disk, and `Failed` when the writer gave up trying. The
    /// notifier's teardown acts on the difference (B5): a banner claiming
    /// durability must not follow a record that is not there.
    pub(crate) fn wait(self, limit: Duration) -> crate::notify::FinalWriteStatus {
        let deadline = std::time::Instant::now() + limit;
        let mut state = self.slot.state.lock().unwrap_or_else(|p| p.into_inner());
        while !state.finished {
            let now = std::time::Instant::now();
            if now >= deadline {
                return crate::notify::FinalWriteStatus::TimedOut;
            }
            let (next, timeout) = self
                .slot
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if timeout.timed_out() && !state.finished {
                return crate::notify::FinalWriteStatus::TimedOut;
            }
        }
        if state.final_ok {
            crate::notify::FinalWriteStatus::Persisted
        } else {
            crate::notify::FinalWriteStatus::Failed
        }
    }
}

fn write_loop(slot: &Slot, dir: &SessionsDir) {
    // What this thread has already reported, so a newer log's warning is said
    // once and an eviction is not announced on every write.
    let mut reported_warning: Option<String> = None;
    let mut reported_evictions = 0u64;
    // A write that keeps failing would otherwise say so on every tick, turning
    // one broken log into a notice storm. Said once, and said again only after a
    // write has succeeded, so the message means "since the last good write".
    let mut write_failing = false;
    // Whether this thread's last write landed, for the final record's status.
    let mut final_ok = false;
    loop {
        let job = {
            let mut state = slot.state.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                // Test-only: take nothing while a test holds the writer, so
                // what it posted is still pending when it drops the persister.
                #[cfg(test)]
                {
                    while state.holding {
                        state.held = true;
                        slot.wake.notify_all();
                        state = slot.wake.wait(state).unwrap_or_else(|p| p.into_inner());
                    }
                    state.held = false;
                }
                if let Some(job) = state.pending.take() {
                    break Some(job);
                }
                if state.stopping {
                    break None;
                }
                state = slot
                    .wake
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        let Some(job) = job else { return };
        let snapshot = job.snapshot().clone();
        let final_job = matches!(job, Job::Final(_));
        let state = slot.state.lock().unwrap_or_else(|p| p.into_inner());
        // An older snapshot must never overwrite a newer one, and nothing may
        // replace the final record.
        let skip = snapshot.rev < state.written_rev || state.finished;
        drop(state);
        if !skip {
            match dir.write(&snapshot, now_ms()) {
                Ok(report) => {
                    final_ok = true;
                    if write_failing {
                        write_failing = false;
                        tracing::info!("the refusal log is writable again");
                    }
                    // A newer build's log is reported once, not on every write;
                    // an eviction is reported when the count moves.
                    if let Some(warning) = report.warning
                        && reported_warning.as_deref() != Some(warning.as_str())
                    {
                        tracing::warn!("{warning}");
                        reported_warning = Some(warning);
                    }
                    if report.evicted_sessions > reported_evictions {
                        reported_evictions = report.evicted_sessions;
                        tracing::info!(
                            evicted = report.evicted_sessions,
                            "the refusal log evicted whole sessions to stay bounded"
                        );
                    }
                }
                // A display log that cannot be written never fails the launch
                // (AC14); this message is the whole of what says so, so it has to
                // be actionable and it has to be said once.
                Err(error) => {
                    final_ok = false;
                    if !write_failing {
                        write_failing = true;
                        tracing::warn!(
                            "could not write the refusal log: {error:#}. This session's refusals \
                             are not being recorded; they are still listed live by `agent-vm \
                             access` while the session runs. The next successful write says so."
                        );
                    }
                }
            }
        }
        if !skip {
            let mut state = slot.state.lock().unwrap_or_else(|p| p.into_inner());
            state.written_rev = state.written_rev.max(snapshot.rev);
        }
        if final_job {
            let mut state = slot.state.lock().unwrap_or_else(|p| p.into_inner());
            state.finished = true;
            state.final_ok = final_ok;
            drop(state);
            slot.wake.notify_all();
            return;
        }
    }
}

#[cfg(test)]
mod tests;
