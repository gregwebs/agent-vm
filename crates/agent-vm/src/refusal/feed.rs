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

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use futures::future::BoxFuture;
use microsandbox::MicrosandboxError;
use microsandbox::logs::{
    LogCursor, LogEntry, LogSource, LogStreamOptions, LogStreamStart, NetworkLogRecord,
};
use tokio::sync::{broadcast, watch};

use super::SessionSnapshot;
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

#[cfg(test)]
pub(crate) use super::Ingested as IngestOutcome;
pub(crate) use super::{FirstWriteOutcome, FirstWriteTicket, PromptTicket};

/// How often a blocked hint writer re-polls and checks cancellation.
const HINT_POLL_SLICE: Duration = Duration::from_millis(20);
/// Overall bound on one detached hint's wait for writability.
const HINT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// The one shared state a feed has: the entries, the update channel and the
/// refusal hint fence.
pub(crate) struct LiveRefusals {
    state: Mutex<LiveState>,
    hint: std::sync::RwLock<Arc<Hint>>,
}

struct LiveState {
    session: super::SessionRefusals,
    updates: broadcast::Sender<super::Update>,
    mutations_closed: bool,
    committed_prompt: Option<PromptTicket>,
    committed_desktop: Option<u64>,
}

impl LiveRefusals {
    #[allow(dead_code)]
    pub(crate) fn new(session: super::SessionRefusals) -> Arc<Self> {
        Self::new_with_hint(session, Arc::new(Hint::new()))
    }

    pub(crate) fn new_with_hint(session: super::SessionRefusals, hint: Arc<Hint>) -> Arc<Self> {
        let (updates, _) = broadcast::channel(UPDATE_BUFFER);
        let live = Arc::new(Self {
            state: Mutex::new(LiveState {
                session,
                updates,
                mutations_closed: false,
                committed_prompt: None,
                committed_desktop: None,
            }),
            hint: std::sync::RwLock::new(hint),
        });
        live.hint().attach_live(Arc::downgrade(&live));
        live
    }

    pub(crate) fn hint(&self) -> Arc<Hint> {
        Arc::clone(&self.hint.read().unwrap_or_else(|p| p.into_inner()))
    }

    #[cfg(test)]
    pub(crate) fn set_hint_for_tests(self: &Arc<Self>, hint: Arc<Hint>) {
        hint.attach_live(Arc::downgrade(self));
        *self.hint.write().unwrap_or_else(|p| p.into_inner()) = hint;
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

    /// One bounded page of this launch's ignores, copied under the lock and
    /// encoded by the caller after it is released.
    pub(crate) fn ignore_page(
        &self,
        after: Option<&crate::ignores::IgnoredName>,
    ) -> crate::ignores::IgnorePage {
        self.lock().session.ignore_page(after)
    }

    pub(crate) fn close_mutations(&self) {
        self.lock().mutations_closed = true;
    }

    /// A snapshot and a subscription taken together: the one handoff that
    /// neither loses an update nor repeats one.
    pub(crate) fn subscribe(&self) -> (SessionSnapshot, broadcast::Receiver<super::Update>) {
        let state = self.lock();
        (state.session.snapshot(), state.updates.subscribe())
    }

    /// Fold one record in and publish the result, if it changed anything. The
    /// hint is admitted while still holding the live state lock, so an ignore
    /// cannot arm a hint after committing.
    pub(crate) fn ingest(
        &self,
        record: &NetworkLogRecord,
        dirty: &mut bool,
        now_ms: i64,
    ) -> Option<super::Ingested> {
        let ingested = {
            let mut state = self.lock();
            state.session.beat(now_ms);
            let (update, ingested) = state.session.ingest_attempt(record)?;
            let _ = state.updates.send(update);
            *dirty = true;
            if let super::Ingested::Announced {
                seq,
                destination,
                canonical,
            } = &ingested
            {
                self.hint()
                    .fire_attempt(*seq, canonical.clone(), destination.clone());
            }
            ingested
        };
        self.drive_capture_hint();
        Some(ingested)
    }

    fn drive_capture_hint(&self) {
        let hint = self.hint();
        hint.commit_capture_pending(self);
    }

    fn mark_gap(&self, dirty: &mut bool) {
        let mut state = self.lock();
        if let Some(update) = state.session.mark_gap() {
            let _ = state.updates.send(update);
            *dirty = true;
        }
    }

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
        let _ = state.updates.send(update);
        snapshot
    }

    fn ending_result(state: &LiveState, _destination: &crate::ignores::IgnoredName) -> bool {
        state.mutations_closed || state.session.is_ended()
    }

    /// A detached pre-first-byte failure/timeout clears only the matching pending
    /// generation, leaving the hint armed for a future announced refusal.
    pub(crate) fn abandon_hint_generation(&self, generation: u64) {
        let _state = self.lock();
        let hint = self.hint();
        let mut inner = hint.inner.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(
            inner.state,
            HintState::Pending {
                generation: current,
                ..
            } if current == generation
        ) {
            inner.state = HintState::Idle;
            bump_hint_version(&hint);
        }
    }

    pub(crate) fn apply_session_ignore(
        &self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
        row_id: Option<&str>,
    ) -> crate::ignores::SessionIgnoreResult {
        use crate::ignores::SessionIgnoreResult;
        let result = {
            let mut state = self.lock();
            if let Some(declared) = state.session.declared_ignore(name) {
                return SessionIgnoreResult::Declared {
                    destination: name.as_str().to_owned(),
                    tool: declared.tool,
                    source: declared.source.label(),
                };
            }
            if let Some(project) = state.session.project_ignore(name) {
                return SessionIgnoreResult::Project {
                    destination: name.as_str().to_owned(),
                    record_id: project.record_id.as_str().to_owned(),
                };
            }
            if Self::ending_result(&state, name) {
                return SessionIgnoreResult::Ending {
                    destination: name.as_str().to_owned(),
                };
            }
            let (result, update) = state.session.apply_session_ignore(name, record_id, row_id);
            let Some(update) = update else {
                return result;
            };
            let surviving = state.session.first_surviving_hint();
            let _ = state.updates.send(update);
            self.hint().cancel_pending_and_rearm(surviving);
            result
        };
        self.drive_capture_hint();
        result
    }

    pub(crate) fn apply_session_unignore(
        &self,
        name: &crate::ignores::IgnoredName,
        record_id: &crate::ignores::RecordId,
    ) -> crate::ignores::SessionUnignoreResult {
        use crate::ignores::SessionUnignoreResult;
        let mut state = self.lock();
        if let Some(declared) = state.session.declared_ignore(name) {
            return SessionUnignoreResult::Declared {
                destination: name.as_str().to_owned(),
                tool: declared.tool,
                source: declared.source.label(),
            };
        }
        if let Some(project) = state.session.project_ignore(name) {
            return SessionUnignoreResult::Project {
                destination: name.as_str().to_owned(),
                record_id: project.record_id.as_str().to_owned(),
            };
        }
        if Self::ending_result(&state, name) {
            return SessionUnignoreResult::Ending {
                destination: name.as_str().to_owned(),
            };
        }
        let (result, update) = state.session.apply_session_unignore(name, record_id);
        if let Some(update) = update {
            let _ = state.updates.send(update);
        }
        result
    }

    #[allow(dead_code)]
    pub(crate) fn is_cancelled(&self, name: &crate::ignores::IgnoredName, seq: u64) -> bool {
        self.lock().session.cutoff_for(name) >= seq
    }

    #[allow(dead_code)]
    pub(crate) fn cutoff_for(&self, name: &crate::ignores::IgnoredName) -> u64 {
        self.lock().session.cutoff_for(name)
    }

    /// Whether a first-write ticket still names a valid, uncancelled target.
    /// Writers poll this while blocked so an ignore can cancel promptly.
    pub(crate) fn first_write_is_live(&self, ticket: &FirstWriteTicket) -> bool {
        let state = self.lock();
        match ticket {
            FirstWriteTicket::Hint {
                generation,
                seq,
                name,
            } => {
                let hint = self.hint();
                let inner = hint.inner.lock().unwrap_or_else(|p| p.into_inner());
                matches!(
                    &inner.state,
                    HintState::Pending {
                        generation: current_generation,
                        seq: current_seq,
                        dest,
                        ..
                    } if current_generation == generation
                        && current_seq == seq
                        && dest == name
                )
            }
            FirstWriteTicket::Prompt(prompt) => state.session.ticket_row_valid(
                &prompt.entry_id,
                prompt.seq,
                prompt.ignorable_name.as_ref(),
            ),
            FirstWriteTicket::Desktop { included, .. } => included
                .iter()
                .all(|(id, seq, name)| state.session.ticket_row_valid(id, *seq, name.as_ref())),
        }
    }

    /// The shared first-write gate. The caller has already polled for
    /// writability outside the lock; under the fixed live -> hint lock order
    /// this re-checks the ticket and performs one nonblocking one-byte write.
    pub(crate) fn commit_first_write(
        &self,
        ticket: FirstWriteTicket,
        bytes: Option<&[u8]>,
        write_first: impl FnOnce(&[u8]) -> std::io::Result<usize>,
    ) -> FirstWriteOutcome {
        let mut state = self.lock();
        let hint = self.hint();
        match ticket {
            FirstWriteTicket::Hint {
                generation,
                seq,
                name,
            } => {
                let mut inner = hint.inner.lock().unwrap_or_else(|p| p.into_inner());
                let current = match &inner.state {
                    HintState::Pending {
                        generation: current_generation,
                        seq: current_seq,
                        dest,
                        line,
                    } => Some((
                        *current_generation,
                        *current_seq,
                        dest.clone(),
                        line.clone(),
                    )),
                    _ => None,
                };
                let Some((current_generation, current_seq, current_dest, line)) = current else {
                    return FirstWriteOutcome::Cancelled;
                };
                if current_generation != generation || current_seq != seq || current_dest != name {
                    return FirstWriteOutcome::Stale;
                }
                let derived;
                let full: &[u8] = match bytes {
                    Some(bytes) => bytes,
                    None => {
                        derived = line.into_bytes();
                        &derived
                    }
                };
                if full.is_empty() {
                    return FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::InvalidInput,
                    ));
                }
                match write_first(full) {
                    Ok(0) => FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::WriteZero,
                    )),
                    Ok(written) => {
                        inner.state = HintState::Emitted;
                        inner.route = None;
                        bump_hint_version(&hint);
                        FirstWriteOutcome::Committed { written }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        FirstWriteOutcome::Retry
                    }
                    Err(error) => FirstWriteOutcome::Failed(error),
                }
            }
            FirstWriteTicket::Prompt(prompt) => {
                let valid = state.session.ticket_row_valid(
                    &prompt.entry_id,
                    prompt.seq,
                    prompt.ignorable_name.as_ref(),
                );
                if !valid {
                    return FirstWriteOutcome::Cancelled;
                }
                let Some(bytes) = bytes else {
                    return FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::InvalidInput,
                    ));
                };
                if bytes.is_empty() {
                    return FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::InvalidInput,
                    ));
                }
                match write_first(bytes) {
                    Ok(0) => FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::WriteZero,
                    )),
                    Ok(written) => {
                        state.committed_prompt = Some(prompt);
                        FirstWriteOutcome::Committed { written }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        FirstWriteOutcome::Retry
                    }
                    Err(error) => FirstWriteOutcome::Failed(error),
                }
            }
            FirstWriteTicket::Desktop { revision, included } => {
                let valid = included
                    .iter()
                    .all(|(id, seq, name)| state.session.ticket_row_valid(id, *seq, name.as_ref()));
                if !valid {
                    return FirstWriteOutcome::Cancelled;
                }
                let Some(bytes) = bytes else {
                    return FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::InvalidInput,
                    ));
                };
                if bytes.is_empty() {
                    return FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::InvalidInput,
                    ));
                }
                match write_first(bytes) {
                    Ok(0) => FirstWriteOutcome::Failed(std::io::Error::from(
                        std::io::ErrorKind::WriteZero,
                    )),
                    Ok(written) => {
                        state.committed_desktop = Some(revision);
                        FirstWriteOutcome::Committed { written }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        FirstWriteOutcome::Retry
                    }
                    Err(error) => FirstWriteOutcome::Failed(error),
                }
            }
        }
    }
}

/// The hint's state machine: one pending line at a time, generation-tagged so a
/// cancelled frame can be told apart from a newer pending one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HintState {
    Idle,
    Pending {
        generation: u64,
        seq: u64,
        dest: Option<crate::ignores::IgnoredName>,
        line: String,
    },
    Emitted,
}

struct HintInner {
    state: HintState,
    route: Option<u64>,
    destination: Option<String>,
    line_text: String,
    generation: u64,
    next_route: u64,
}

/// The one hint stderr/PTY gets (ADR-0064).
pub(crate) struct Hint {
    inner: Mutex<HintInner>,
    line: Line,
    sink: HintSink,
    live: std::sync::OnceLock<std::sync::Weak<LiveRefusals>>,
    version: watch::Sender<u64>,
    #[cfg(test)]
    test_fd: Mutex<Option<Arc<std::os::fd::OwnedFd>>>,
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

fn bump_hint_version(hint: &Hint) {
    let next = hint.version.borrow().wrapping_add(1);
    let _ = hint.version.send(next);
}

impl Hint {
    fn attach_live(&self, live: std::sync::Weak<LiveRefusals>) {
        let _ = self.live.set(live);
    }

    #[cfg(test)]
    pub(crate) fn set_test_detached_fd(&self, fd: std::os::fd::OwnedFd) {
        *self
            .test_fd
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(fd));
    }

    #[cfg(test)]
    fn test_detached_fd(&self) -> Option<Arc<std::os::fd::OwnedFd>> {
        self.test_fd
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn live(&self) -> Option<Arc<LiveRefusals>> {
        self.live.get().and_then(std::sync::Weak::upgrade)
    }
}

/// The relay's handle on a hint routed to it. By value, so the route has to be
/// detached (or the hint delivered) before the handle is dropped.
#[derive(Clone)]
pub(crate) struct HintRelay {
    hint: Arc<Hint>,
    route_id: u64,
}

impl HintRelay {
    /// Today's bytes for a terminal: `\r`, this hint's line, `\r\n`.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let line = self.line();
        let mut bytes = Vec::with_capacity(line.len() + 3);
        bytes.push(b'\r');
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        bytes
    }

    pub(crate) fn line(&self) -> String {
        self.hint.line()
    }

    /// Resolves when the hint promotes a pending generation newer than
    /// `seen_generation`. A terminal (emitted/claimed) line parks for ever.
    pub(crate) async fn fired_after(&self, seen_generation: u64) {
        let mut version = self.hint.version.subscribe();
        loop {
            let terminal = {
                let inner = self
                    .hint
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match &inner.state {
                    HintState::Emitted => true,
                    HintState::Pending { generation, .. } if *generation > seen_generation => {
                        return;
                    }
                    _ => false,
                }
            };
            if terminal {
                std::future::pending::<()>().await;
                return;
            }
            if version.changed().await.is_err() {
                return;
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) async fn fired(&self) {
        self.fired_after(0).await
    }

    pub(crate) fn pending_ticket(&self) -> Option<(u64, u64, Option<crate::ignores::IgnoredName>)> {
        self.hint.pending_ticket()
    }

    /// Take the hint if it is fired and not yet written: `true` means its bytes
    /// must be written exactly once.
    #[allow(dead_code)]
    pub(crate) fn take(&self) -> bool {
        let mut inner = self
            .hint
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if matches!(inner.state, HintState::Pending { .. }) {
            inner.state = HintState::Emitted;
            inner.route = None;
            bump_hint_version(&self.hint);
            true
        } else {
            false
        }
    }

    /// The terminal was told by something better than the line — the access
    /// prompt's own question. Nothing is owed to stderr.
    pub(crate) fn claim(&self) {
        let mut inner = self
            .hint
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.state = HintState::Emitted;
        inner.route = None;
        bump_hint_version(&self.hint);
    }

    /// Give the hint back to stderr. Returns whether a hint fired but was never
    /// written, which the session epilogue must then print.
    pub(crate) fn detach(self) -> bool {
        let mut inner = self
            .hint
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let owned = inner.route == Some(self.route_id);
        if owned {
            inner.route = None;
        }
        let owed = owned && matches!(inner.state, HintState::Pending { .. });
        if owed {
            inner.state = HintState::Emitted;
            bump_hint_version(&self.hint);
        }
        owed
    }
}

/// ADR-0064's line, naming the refused destination when the first refusal said
/// what it was.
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
        if let Line::Fixed(text) = line {
            assert!(text.is_ascii(), "a hint line must be ASCII");
        }
        let initial = match line {
            Line::Fixed(text) => text.to_owned(),
            Line::Refusal => hint_line(None),
        };
        let (version, _) = watch::channel(0u64);
        Self {
            inner: Mutex::new(HintInner {
                state: HintState::Idle,
                route: None,
                destination: None,
                line_text: initial,
                generation: 0,
                next_route: 1,
            }),
            line,
            sink: HintSink::Stderr,
            live: std::sync::OnceLock::new(),
            version,
            #[cfg(test)]
            test_fd: Mutex::new(None),
        }
    }

    pub(crate) fn new() -> Self {
        Self::with_line(Line::Refusal)
    }

    pub(crate) fn notifications_off() -> Self {
        Self::with_line(Line::Fixed(crate::notify::NOTIFICATIONS_OFF))
    }

    #[cfg(test)]
    pub(crate) fn capture() -> (Self, Arc<Mutex<Vec<String>>>) {
        Self::capture_line(Line::Refusal)
    }

    #[cfg(test)]
    pub(crate) fn capture_notifications_off() -> (Self, Arc<Mutex<Vec<String>>>) {
        Self::capture_line(Line::Fixed(crate::notify::NOTIFICATIONS_OFF))
    }

    #[cfg(test)]
    fn capture_line(line: Line) -> (Self, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let mut hint = Self::with_line(line);
        hint.sink = HintSink::Capture(Arc::clone(&lines));
        (hint, lines)
    }

    pub(crate) fn line(&self) -> String {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.line_text.clone()
    }

    #[allow(dead_code)]
    pub(crate) fn state(&self) -> HintState {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .state
            .clone()
    }

    pub(crate) fn pending_ticket(&self) -> Option<(u64, u64, Option<crate::ignores::IgnoredName>)> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match &inner.state {
            HintState::Pending {
                generation,
                seq,
                dest,
                ..
            } => Some((*generation, *seq, dest.clone())),
            _ => None,
        }
    }

    pub(crate) fn redirect(self: &Arc<Self>) -> HintRelay {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let route_id = inner.next_route;
        inner.next_route = inner.next_route.saturating_add(1);
        if matches!(inner.state, HintState::Idle) {
            inner.route = Some(route_id);
        }
        HintRelay {
            hint: Arc::clone(self),
            route_id,
        }
    }

    fn deliver_sync(&self, line: &str) {
        match &self.sink {
            HintSink::Stderr => write_fixed_hint(line),
            #[cfg(test)]
            HintSink::Capture(lines) => lines
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(line.to_owned()),
        }
    }

    #[cfg(test)]
    fn commit_capture_pending(&self, live: &LiveRefusals) {
        let lines = match &self.sink {
            HintSink::Capture(lines) => lines,
            HintSink::Stderr => return,
        };
        if self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .route
            .is_some()
        {
            return;
        }
        loop {
            let Some((generation, seq, name)) = self.pending_ticket() else {
                return;
            };
            match live.commit_first_write(
                FirstWriteTicket::Hint {
                    generation,
                    seq,
                    name,
                },
                None,
                |first| Ok(first.len().min(1)),
            ) {
                FirstWriteOutcome::Committed { .. } => {
                    let line = self.line();
                    lines
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(line);
                    return;
                }
                FirstWriteOutcome::Retry => continue,
                FirstWriteOutcome::Cancelled
                | FirstWriteOutcome::Stale
                | FirstWriteOutcome::Failed(_) => return,
            }
        }
    }

    #[cfg(not(test))]
    fn commit_capture_pending(&self, _live: &LiveRefusals) {}

    /// Deliver the hint at most once. Must be called while holding
    /// `LiveRefusals.state` when part of `LiveRefusals::ingest`.
    pub(crate) fn fire_attempt(
        &self,
        seq: u64,
        canonical: Option<crate::ignores::IgnoredName>,
        destination: Option<String>,
    ) {
        let mut spawn_generation = None;
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if matches!(inner.state, HintState::Pending { .. } | HintState::Emitted) {
                return;
            }
            let generation = inner.generation.saturating_add(1);
            inner.generation = generation;
            inner.destination = destination.clone();
            let line = match self.line {
                Line::Fixed(text) => text.to_owned(),
                Line::Refusal => hint_line(destination.as_deref()),
            };
            inner.line_text = line.clone();
            let has_route = inner.route.is_some();
            let capture = {
                #[cfg(test)]
                {
                    matches!(self.sink, HintSink::Capture(_))
                }
                #[cfg(not(test))]
                {
                    false
                }
            };
            let capture_standalone = capture
                && !has_route
                && matches!(self.line, Line::Refusal)
                && self.live().is_none();
            if !has_route && (matches!(self.line, Line::Fixed(_)) || capture_standalone) {
                inner.state = HintState::Emitted;
                bump_hint_version(self);
                let line = line.clone();
                drop(inner);
                self.deliver_sync(&line);
                return;
            }
            inner.state = HintState::Pending {
                generation,
                seq,
                dest: canonical,
                line,
            };
            if !has_route && !capture {
                spawn_generation = Some(generation);
            }
            bump_hint_version(self);
        }
        if let Some(generation) = spawn_generation {
            let Some(live) = self.live() else {
                // Standalone test hint without a live feed: deliver directly.
                let mut inner = self
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if matches!(
                    inner.state,
                    HintState::Pending { generation: current, .. } if current == generation
                ) {
                    inner.state = HintState::Emitted;
                    let line = inner.line_text.clone();
                    bump_hint_version(self);
                    drop(inner);
                    self.deliver_sync(&line);
                }
                return;
            };
            spawn_hint_writer(live, generation);
        }
    }

    /// Compatibility path for the notifications-off line and direct tests.
    pub(crate) fn fire(&self, destination: Option<String>) {
        let canonical = destination
            .as_deref()
            .and_then(|text| crate::ignores::IgnoredName::parse(text).ok());
        self.fire_attempt(0, canonical, destination);
    }

    #[cfg(test)]
    pub(crate) fn fire_for_test(&self) {
        self.fire(None);
    }

    #[cfg(test)]
    pub(crate) fn fire_naming_for_test(&self, destination: &str) {
        self.fire(Some(destination.to_owned()));
    }

    #[cfg(test)]
    pub(crate) fn fired(&self) -> bool {
        !matches!(self.state(), HintState::Idle)
    }

    /// Cancel a pending hint and promote the authoritative earliest surviving
    /// announced attempt, if any. Called under `LiveRefusals.state`.
    fn cancel_pending_and_rearm(&self, surviving: Option<super::HintAttempt>) {
        let mut spawn = None;
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let HintState::Pending { generation, .. } = inner.state else {
                return;
            };
            match surviving {
                Some(attempt) => {
                    let new_generation = inner.generation.saturating_add(1);
                    inner.generation = new_generation;
                    inner.destination = attempt.target.clone();
                    let line = hint_line(attempt.target.as_deref());
                    inner.line_text = line.clone();
                    let has_route = inner.route.is_some();
                    inner.state = HintState::Pending {
                        generation: new_generation,
                        seq: attempt.seq,
                        dest: attempt.ignorable,
                        line,
                    };
                    let capture = {
                        #[cfg(test)]
                        {
                            matches!(self.sink, HintSink::Capture(_))
                        }
                        #[cfg(not(test))]
                        {
                            false
                        }
                    };
                    if !has_route && !capture {
                        spawn = Some(new_generation);
                    }
                    let _ = generation;
                }
                None => {
                    inner.state = HintState::Idle;
                }
            }
            bump_hint_version(self);
        }
        if let Some(generation) = spawn
            && let Some(live) = self.live()
        {
            spawn_hint_writer(live, generation);
        }
    }
}

fn write_fixed_hint(line: &str) {
    write_hint_to_stderr(line);
}

fn stderr_hint_frame(line: &str) -> Vec<u8> {
    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        format!("\r{line}\r").into_bytes()
    } else {
        line.as_bytes().to_vec()
    }
}

fn spawn_hint_writer(live: Arc<LiveRefusals>, generation: u64) {
    let hint = live.hint();
    match &hint.sink {
        HintSink::Stderr => {
            let _ = std::thread::Builder::new()
                .name("agent-vm-hint".into())
                .spawn(move || stderr_hint_thread(live, hint, generation));
        }
        #[cfg(test)]
        HintSink::Capture(lines) => {
            let lines = Arc::clone(lines);
            let _ = std::thread::Builder::new()
                .name("agent-vm-hint-capture".into())
                .spawn(move || capture_hint_thread(live, hint, lines, generation));
        }
    }
}

#[cfg(test)]
fn capture_hint_thread(
    live: Arc<LiveRefusals>,
    hint: Arc<Hint>,
    lines: Arc<Mutex<Vec<String>>>,
    generation: u64,
) {
    loop {
        let Some((current, seq, name)) = hint.pending_ticket() else {
            return;
        };
        if current != generation {
            return;
        }
        match live.commit_first_write(
            FirstWriteTicket::Hint {
                generation: current,
                seq,
                name,
            },
            None,
            |first| Ok(first.len()),
        ) {
            FirstWriteOutcome::Committed { .. } => {
                let line = hint.line();
                lines
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(line);
                return;
            }
            FirstWriteOutcome::Retry => continue,
            FirstWriteOutcome::Cancelled
            | FirstWriteOutcome::Stale
            | FirstWriteOutcome::Failed(_) => return,
        }
    }
}

fn stderr_hint_thread(live: Arc<LiveRefusals>, hint: Arc<Hint>, generation: u64) {
    #[cfg(test)]
    let test_fd = hint.test_detached_fd();
    #[cfg(test)]
    let fd = test_fd
        .as_ref()
        .map(|fd| std::os::fd::AsRawFd::as_raw_fd(fd.as_ref()))
        .unwrap_or(libc::STDERR_FILENO);
    #[cfg(not(test))]
    let fd = libc::STDERR_FILENO;
    let settle = || {
        live.abandon_hint_generation(generation);
    };
    let Ok(_guard) = crate::host_stdio::NonBlockingGuard::acquire() else {
        settle();
        return;
    };
    let deadline = std::time::Instant::now() + HINT_WRITE_TIMEOUT;
    loop {
        let Some((current, seq, name)) = hint.pending_ticket() else {
            return;
        };
        if current != generation {
            return;
        }
        if std::time::Instant::now() >= deadline {
            settle();
            return;
        }
        if !crate::host_stdio::wait_writable(fd, HINT_POLL_SLICE) {
            continue;
        }
        let frame = stderr_hint_frame(&hint.line());
        let outcome = live.commit_first_write(
            FirstWriteTicket::Hint {
                generation: current,
                seq,
                name,
            },
            Some(&frame),
            |first| {
                // SAFETY: `first` is a live slice and the hint sink is open.
                let written = unsafe { libc::write(fd, first.as_ptr().cast(), 1) };
                if written < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(written as usize)
                }
            },
        );
        match outcome {
            FirstWriteOutcome::Committed { written } => {
                if written < frame.len()
                    && let Err(error) = crate::host_stdio::write_all_fd(
                        fd,
                        &frame[written..],
                        Some(std::time::Instant::now() + HINT_WRITE_TIMEOUT),
                        None,
                        HINT_POLL_SLICE,
                    )
                {
                    tracing::warn!(
                        target: "agent_vm::refusal",
                        %error,
                        "the committed refusal hint could not finish writing to stderr"
                    );
                }
                return;
            }
            FirstWriteOutcome::Retry => continue,
            FirstWriteOutcome::Cancelled
            | FirstWriteOutcome::Stale
            | FirstWriteOutcome::Failed(_) => {
                if matches!(outcome, FirstWriteOutcome::Failed(_)) {
                    settle();
                }
                return;
            }
        }
    }
}

/// One hint line on stderr, in today's framing.
pub(crate) fn write_hint_to_stderr(line: &str) {
    let text = if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        format!("\r{line}\r")
    } else {
        line.to_owned()
    };
    let _ = crate::launch_notice::LaunchNotices::to_stderr().emit_detached(text);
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
                    accept(entry, &live, &mut dirty, &mut cursor);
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

/// Decode one entry and fold it in.
///
/// The cursor is kept for *every* entry, decodable or not: the position is what
/// a resume means, and a line this build cannot read is still a line that has
/// been consumed.
pub(crate) fn accept(
    entry: LogEntry,
    live: &Arc<LiveRefusals>,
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
    // The hint is admitted inside `ingest` under the live lock.
    let _ = live.ingest(&record, dirty, now_ms());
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
