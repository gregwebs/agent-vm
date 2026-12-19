//! The takeover lifecycle, sans I/O: phases, the hold, the queue, the
//! answer line's use and the frames it asks the writer to write.
//!
//! Everything here is synchronous and takes an `Instant`, so a test drives exact
//! timelines and the session loop's branches stay thin. The relay never writes, never
//! grants and never decides whether a frame may still reach the terminal — that is
//! the writer's ledger (`direct_pty/ledger.rs`), which refuses a frame of a
//! generation that no longer owns the screen.
//!
//! # The phases, and what each one may do
//!
//! | phase | host input | guest output |
//! |---|---|---|
//! | `Idle` | to the guest | forwarded |
//! | `Cutting` | to the guest | forwarded up to the last safe boundary, held after |
//! | every other | consumed by the prompt | held |
//!
//! One takeover asks one question (I6). After its leave is confirmed the relay is
//! `Idle` for [`Timings::release_gap`] before the next question may start, so a guest
//! that keeps meeting refusals still gets its terminal back between questions.
//!
//! # Why one question per takeover
//!
//! Showing the next queued question without releasing the terminal let a
//! replenished queue hold it indefinitely (the first review's finding 8). Each
//! question now gets its own takeover, its own answer line and its own 2 s of
//! guest time.

use std::collections::VecDeque;

use tokio::time::Instant;

use crate::access_prompt::Owner;
use crate::access_prompt::Size;
use crate::access_prompt::guard::{self, Answer};
use crate::access_prompt::input::{InputScan, Position};
use crate::access_prompt::screen::{self, OfferText, ResultView, Status, View};
use crate::access_prompt::vt::{RestorableModes, Screen, VtState};
use crate::allowances::{AllowanceScope, Offer, PromptGrant};
use crate::egress_policy::Allowance;
use crate::notify::PromptSignal;
use crate::refusal::announcement::{
    AnswerCommitOutcome, AnswerKind, ColdPromptState, ColdQuestion, ColdQuestionState,
    DeclinedReason, DestinationReceiptKind, FrameGen, LaneSet, OpGen, Ordinal, ViewGen,
};

/// One refusal that may become a question. Built by the facade, which applies
/// the eligibility rules (R4, R5, R7); the relay only decides *when*.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) entry_id: String,
    pub(crate) destination: Allowance,
    pub(crate) cell: screen::Cell,
    pub(crate) count: u64,
    pub(crate) offer: Offer,
    /// The port the destination names, for the #491 label.
    pub(crate) port: Option<u16>,
    /// The typed projection an affected (presented) row carries: exact coverage,
    /// presentation generation, witness offer side and wait disposition. `None`
    /// is the legacy raw path, byte-identical (#915).
    pub(crate) projection: Option<Projection>,
}

/// The typed presentation facts one affected candidate carries, internal only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Projection {
    pub(crate) view_gen: ViewGen,
    pub(crate) coverage: LaneSet,
    /// The witness side of the offer authority (the `witness` allowance the
    /// first-frame gate rechecks against the raw row).
    pub(crate) witness: Option<Allowance>,
    pub(crate) wait: crate::refusal::announcement::WaitDisposition,
}

/// The exact coverage of the question whose Enter frame the writer accepted
///. A blocked redraw never changes this until its frame is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HandedOffQuestion {
    pub(crate) question_id: u64,
    pub(crate) op: OpGen,
    pub(crate) view_gen: ViewGen,
    pub(crate) coverage: LaneSet,
}

/// One question, with its latest count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) entry_id: String,
    pub(crate) destination: Allowance,
    pub(crate) cell: screen::Cell,
    pub(crate) count: u64,
    pub(crate) offer: Offer,
    pub(crate) port: Option<u16>,
    /// The typed projection an affected question carries (#915).
    pub(crate) projection: Option<Projection>,
    /// The question's operation generation (Book-owned; 0 on the legacy path).
    pub(crate) op: OpGen,
    /// The question's frame reservation generation (Book-owned; 0 on legacy).
    pub(crate) fg: FrameGen,
    /// The relay-local question identity, used to mirror the shown+waiting queue
    /// into the cold ledger.
    pub(crate) question_id: u64,
}

impl Item {
    pub(super) fn from_candidate(
        candidate: Candidate,
        op: OpGen,
        fg: FrameGen,
        question_id: u64,
    ) -> Self {
        Self {
            entry_id: candidate.entry_id,
            destination: candidate.destination,
            cell: candidate.cell,
            count: candidate.count,
            offer: candidate.offer,
            port: candidate.port,
            projection: candidate.projection,
            op,
            fg,
            question_id,
        }
    }

    pub(super) fn view(&self, session: &str, waiting: u64, overflow: u64) -> View {
        View {
            destination: self.cell.clone(),
            // The question's own line, filled in by the relay (`current_view`).
            typed: String::new(),
            count: self.count,
            session: session.to_owned(),
            offer: match self.offer {
                Offer::SessionOrProject => OfferText::SessionOrProject,
                Offer::ProjectNextLaunch => OfferText::ProjectNextLaunch { port: self.port },
            },
            waiting,
            overflow,
        }
    }
}

/// One grant, named by the refusal ID so the handler resolves it exactly as the
/// socket does (C6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrantRequest {
    pub(crate) entry_id: String,
    pub(crate) scope: AllowanceScope,
    pub(crate) destination: Allowance,
}

/// Which of the session's two once-per-session lines a hint frame carries.
///
/// Two lines, two kinds, one seam (#501 slice 4 §0.3): the notifications-off line
/// rides ADR-0064's hint route rather than a frame type of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HintKind {
    /// ADR-0064's line: the sandbox refused a guest network request.
    Refusal,
    /// macOS notifications are off, so a banner cannot carry the same news.
    NotificationsOff,
}

impl HintKind {
    /// Both kinds, in the order [`Relay::hints`] holds them.
    pub(crate) const ALL: [Self; 2] = [Self::Refusal, Self::NotificationsOff];

    fn index(self) -> usize {
        match self {
            Self::Refusal => 0,
            Self::NotificationsOff => 1,
        }
    }
}

/// One hint's route and delivery state (R26), generation-aware.
///
/// `Idle → Armed { generation } → Queued { generation } → Delivered { generation } | Claimed`;
/// a replacement ticket with a new generation re-arms from `Armed`/`Queued` (its
/// stale frame is dropped), while `Delivered`/`Claimed` are terminal.
struct HintSlot {
    /// The session's route for this line, when stderr is the same terminal. The
    /// relay is what marks the line delivered: it is the only place that knows
    /// when today's bytes were handed to the writer.
    route: Option<crate::refusal::feed::HintRelay>,
    state: HintSlotState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HintSlotState {
    Idle,
    Armed { generation: u64 },
    Queued { generation: u64 },
    Delivered { generation: u64 },
    Claimed,
}

impl HintSlot {
    fn new(route: Option<crate::refusal::feed::HintRelay>) -> Self {
        Self {
            route,
            state: HintSlotState::Idle,
        }
    }
}

/// A writer-handoff validity token for one prompt frame. A cut/redraw replacement
/// invalidates an unsent frame; the writer checks it only after reserving queue
/// capacity, so a stale permit writes nothing and never errors.
#[derive(Clone)]
pub(crate) struct FrameValidity {
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    live: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl std::fmt::Debug for FrameValidity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FrameValidity")
    }
}
impl PartialEq for FrameValidity {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for FrameValidity {}

impl FrameValidity {
    fn new() -> Self {
        Self {
            flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            live: None,
        }
    }
    fn live(check: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            live: Some(std::sync::Arc::new(check)),
        }
    }
    pub(crate) fn valid(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::SeqCst)
            && self.live.as_ref().is_none_or(|check| check())
    }
    fn invalidate(&self) {
        self.flag.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// One frame for the writer, mapped 1:1 onto its `OutputFrame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OutputItem {
    Data(Vec<u8>),
    /// One of the session's two once-per-session lines, stamped with the ticket
    /// generation it was armed for. A distinct frame so nothing has to
    /// identify it by comparing bytes (a guest frame could be byte-identical),
    /// and so the relay can mark it delivered only when the writer accepts it
    /// (M9/N6). The writer validates the generation at handoff; a stale permit
    /// writes nothing.
    Hint {
        kind: HintKind,
        generation: u64,
    },
    Takeover {
        generation: u64,
        step: Step,
        bytes: Vec<u8>,
        validity: FrameValidity,
    },
}

/// Which takeover frame this is. `Enter`/`Leave` are the two the writer confirms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Enter { screen: Screen },
    Redraw,
    Leave,
}

/// A cut cancelled the question while its Enter frame was still unsent.
/// The generation names the cancelled takeover. The session loop clears the
/// matching writer-confirmation slot and reconsiders survivors instead of
/// treating the dropped confirmation as a writer refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CancelledBeforeEnter(pub u64);

/// What the session loop must do next, in wire order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outbound {
    Frame(OutputItem),
    Grant(GrantRequest),
    Nudge,
}

/// Where a host read went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InputRoute {
    Guest(Vec<u8>),
    Consumed,
}

/// One host read, with the stamp the guard needs: `epoch` is taken **before**
/// `read(2)`, so a read that began after the visibility flush is the only one that
/// may act on the line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostChunk {
    pub(crate) bytes: Vec<u8>,
    pub(crate) epoch: u64,
}

/// How long a question waits before it is refused (R18) — and how long an queued
/// prompt that never became visible is left waiting.
pub(crate) const PROMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// How long the grant's sentence is shown (R20).
pub(crate) const RESULT_LINGER: std::time::Duration = std::time::Duration::from_millis(1500);
/// How long the terminal is the guest's before the next question (I4, R15).
pub(crate) const RELEASE_GAP: std::time::Duration = std::time::Duration::from_secs(2);
/// How long a forced cut waits for a safe boundary (R9).
pub(crate) const CUT_DEADLINE: std::time::Duration = std::time::Duration::from_millis(500);
/// How long the terminal has to confirm it drew the prompt (R17, §4.4).
pub(crate) const CPR_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// How long after the question becomes readable its input is ignored. The operator
/// may have been typing at the guest when the question appeared; the tail of that
/// typing must not become an answer, and reading the question always takes longer
/// than this.
pub(crate) const SETTLE_MS: std::time::Duration = std::time::Duration::from_millis(500);

/// Every duration the relay uses, so a test can shrink them and the production
/// values live in one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Timings {
    pub(crate) cut: std::time::Duration,
    pub(crate) cpr_wait: std::time::Duration,
    pub(crate) settle: std::time::Duration,
    pub(crate) prompt_timeout: std::time::Duration,
    pub(crate) result_linger: std::time::Duration,
    pub(crate) release_gap: std::time::Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            cut: CUT_DEADLINE,
            cpr_wait: CPR_WAIT,
            settle: SETTLE_MS,
            prompt_timeout: PROMPT_TIMEOUT,
            result_linger: RESULT_LINGER,
            release_gap: RELEASE_GAP,
        }
    }
}

/// Why a prompt was closed (R18, R21, R23, R25).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Close {
    Refused,
    StopAsking,
    TimedOut,
    AnsweredElsewhere,
    InputEnded,
    TooSmall,
    /// #915: the answer commit lost the cut-vs-answer race (stale) or the
    /// first-frame gate rejected the question. Closes without any signal.
    Stale,
}

/// Exactly the rows of §6.2.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Phase {
    Idle {
        /// When the leave was confirmed; `None` means no takeover has finished yet,
        /// so a waiting question may start at once.
        released_at: Option<Instant>,
    },
    Cutting {
        g: u64,
        since: Instant,
    },
    Entering {
        g: u64,
        queued_at: Instant,
        close: Option<Close>,
    },
    Confirming {
        g: u64,
        queued_at: Instant,
        written_at: Instant,
        close: Option<Close>,
    },
    Asking {
        g: u64,
        visible_at: Instant,
        /// The reader's read-start counter at the flush that followed visibility.
        visible_epoch: Option<u64>,
    },
    Granting {
        g: u64,
    },
    Lingering {
        g: u64,
        /// The result frame's hand-over instant (finding 10): the 1.5 s starts when
        /// the writer is given the result, not when it was queued.
        until: Option<Instant>,
    },
    Restoring {
        g: u64,
    },
}

impl Phase {
    fn generation(&self) -> Option<u64> {
        match self {
            Self::Idle { .. } => None,
            Self::Cutting { g, .. }
            | Self::Entering { g, .. }
            | Self::Confirming { g, .. }
            | Self::Asking { g, .. }
            | Self::Granting { g }
            | Self::Lingering { g, .. }
            | Self::Restoring { g } => Some(*g),
        }
    }

    /// Whether the takeover owns the terminal: host input is consumed, guest output
    /// held (I2).
    fn owns_terminal(&self) -> bool {
        !matches!(self, Self::Idle { .. } | Self::Cutting { .. })
    }
}

/// The relay.
pub(crate) struct Relay {
    vt: VtState,
    input: InputScan,
    phase: Phase,
    generation: u64,
    shown: Option<Item>,
    screen: Option<RestorableModes>,
    waiting: VecDeque<Item>,
    /// Destinations past the waiting cap, one entry each: a repeat of an overflowed
    /// destination must not inflate the count (finding 10).
    overflowed: Vec<Allowance>,
    suppressed: Vec<Allowance>,
    /// R29: destinations whose grant outlived its 40 s wait; not asked again.
    settling: Vec<Allowance>,
    held: Vec<Vec<u8>>,
    held_bytes: usize,
    outbound: VecDeque<Outbound>,
    size: Size,
    session: String,
    /// The line the operator has typed for the question on screen. Enter submits it;
    /// a read that is not one clean key stroke clears it (see [`super::guard`]).
    answer_line: String,
    input_open: bool,
    /// §4.4: `false` after one request went unanswered, so the session stops asking.
    cpr_answers: bool,
    /// The status line the question currently shows, so a redraw keeps it (R17).
    status: Status,
    /// The grant's result, while it is on screen (R20). Kept so a resize redraws the
    /// result instead of the question.
    result: Option<ResultView>,
    /// Whether the result's 1.5 s has started (it starts once, at hand-over).
    linger_started: bool,
    /// The position the enter frame asked the terminal to report (R17). Fixed when
    /// the frame is queued: recomputing it after a resize would expect a position no
    /// request named, cost the 1 s fallback and turn cursor-position replies off for
    /// the session (finding 20).
    asked_position: Option<Position>,
    /// The two once-per-session lines, indexed by [`HintKind::index`] (R26).
    hints: [HintSlot; 2],
    /// Sequenced prompt lifecycle signals for the notifier (B1–B3). Drained by the
    /// prompt's loop, so the relay stays synchronous and I/O-free: it records the
    /// transition, and the loop hands it on with a non-blocking send (R12).
    signals: Vec<PromptSignal>,
    /// Set when visibility was decided; the loop flushes the terminal's input and
    /// reports the reader's counter before any further input is classified.
    flush_pending: bool,
    /// The scope the shown question's grant was asked for, so its sentence reads as
    /// the CLI's would.
    grant_scope: Option<AllowanceScope>,
    /// D3-b's counter: consecutive timeouts with no host input. Inert until the
    /// operator adopts D3-b; the rule below never stops prompting.
    unanswered_in_a_row: u8,
    timings: Timings,
    /// The owner hooks for affected handoff/answer/withdrawal (#915). `None` is
    /// the standalone relay (legacy path), byte-identical.
    owner: Option<Owner>,
    /// Relay-local question identity, assigned per created question, mirrored
    /// into the cold ledger's shown+waiting queue.
    next_question_id: u64,
    /// The pre-forced-cut terminal tracker saved when an Enter frame is queued;
    /// restored if a cut/exclusion/answer cancels that still-unsent Enter, and
    /// cleared once the writer accepts the frame.
    pre_enter_vt: Option<VtState>,
    /// The generation whose Enter frame the writer has accepted (queued for its
    /// writer). Accepted frames stay in flight and wait for the real writer ack;
    /// only an unaccepted Enter may be cancelled before it is written.
    enter_accepted_generation: Option<u64>,
    /// Typed cancellation outcome for the session loop: the generation whose
    /// unsent Enter was removed, so the loop clears the matching writer-confirmation
    /// and pending-frame slots instead of treating a dropped oneshot as a writer
    /// refusal.
    cancelled_before_enter: Option<CancelledBeforeEnter>,
    /// The handed-off question coverage captured at first-frame acceptance
    /// (`frame_written`), distinct from a later queued redraw.
    handed_off: Option<HandedOffQuestion>,
    /// Coverage of the Enter frame queued for the current generation, before its
    /// first frame is written. Used to set `handed_off` without including a
    /// redraw that was still unaccepted.
    pending_enter_coverage: Option<LaneSet>,
    /// The outstanding unaccepted redraw's new coverage and its reservation
    /// generation, released on cancellation/replacement.
    pending_redraw: Option<(FrameGen, LaneSet)>,
    /// Validity of the currently queued Enter frame and the latest queued redraw;
    /// cut/retire invalidates them so a writer permit acquired later drops them.
    enter_validity: Option<FrameValidity>,
    active_redraw_validity: Option<FrameValidity>,
}

impl Relay {
    /// A relay over both hint routes: stderr is this terminal, so each line goes
    /// out through the writer that owns the screen. Test-only now that the facade
    /// installs the #915 owner hooks via [`Self::new_with_owner`].
    #[cfg(test)]
    pub(crate) fn new(
        session: String,
        size: Size,
        timings: Timings,
        refusal: Option<crate::refusal::feed::HintRelay>,
        notifications_off: Option<crate::refusal::feed::HintRelay>,
    ) -> Self {
        Self::new_with_owner(session, size, timings, refusal, notifications_off, None)
    }

    /// The same, with the #915 owner hooks installed for the affected path.
    pub(crate) fn new_with_owner(
        session: String,
        size: Size,
        timings: Timings,
        refusal: Option<crate::refusal::feed::HintRelay>,
        notifications_off: Option<crate::refusal::feed::HintRelay>,
        owner: Option<Owner>,
    ) -> Self {
        Self {
            vt: VtState::new(),
            input: InputScan::new(),
            phase: Phase::Idle { released_at: None },
            generation: 0,
            shown: None,
            screen: None,
            waiting: VecDeque::new(),
            overflowed: Vec::new(),
            suppressed: Vec::new(),
            settling: Vec::new(),
            held: Vec::new(),
            held_bytes: 0,
            outbound: VecDeque::new(),
            size,
            session,
            answer_line: String::new(),
            input_open: true,
            cpr_answers: true,
            status: Status::Asking,
            result: None,
            linger_started: false,
            asked_position: None,
            hints: [HintSlot::new(refusal), HintSlot::new(notifications_off)],
            signals: Vec::new(),
            flush_pending: false,
            grant_scope: None,
            unanswered_in_a_row: 0,
            timings,
            owner,
            next_question_id: 1,
            pre_enter_vt: None,
            enter_accepted_generation: None,
            cancelled_before_enter: None,
            handed_off: None,
            pending_enter_coverage: None,
            pending_redraw: None,
            enter_validity: None,
            active_redraw_validity: None,
        }
    }

    // ------------------------------------------------------------- accessors ---

    pub(crate) fn phase_name(&self) -> &'static str {
        match self.phase {
            Phase::Idle { .. } => "idle",
            Phase::Cutting { .. } => "cutting",
            Phase::Entering { .. } => "entering",
            Phase::Confirming { .. } => "confirming",
            Phase::Asking { .. } => "asking",
            Phase::Granting { .. } => "granting",
            Phase::Lingering { .. } => "lingering",
            Phase::Restoring { .. } => "restoring",
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    #[cfg(test)]
    pub(crate) fn at_safe_boundary_for_test(&self) -> bool {
        self.vt.at_safe_boundary()
    }

    /// Entry IDs of the shown and waiting questions (O(queue length); used to
    /// reconcile only held rows against the owner's sparse overlay).
    pub(crate) fn active_ids(&self) -> Vec<String> {
        let mut ids = Vec::new();
        if let Some(item) = &self.shown {
            ids.push(item.entry_id.clone());
        }
        for item in &self.waiting {
            ids.push(item.entry_id.clone());
        }
        ids
    }

    /// Whether this entry's question has already been handed off to the
    /// writer (its visible coverage captured); a raw drift later must render a
    /// refusal result rather than withdraw it as a second raw-agreement gate.
    pub(crate) fn has_handed_off(&self, entry_id: &str) -> bool {
        self.handed_off.as_ref().is_some_and(|handed| {
            self.shown
                .as_ref()
                .is_some_and(|item| item.entry_id == entry_id && item.op == handed.op)
        })
    }

    /// A held item that has no typed projection yet, with its allocated op and
    /// destination, for adopting an imported cold question after activation.
    pub(crate) fn unadopted_item(&self, entry_id: &str) -> Option<(OpGen, Allowance)> {
        let item = self
            .shown
            .as_ref()
            .filter(|item| item.entry_id == entry_id)
            .or_else(|| self.waiting.iter().find(|item| item.entry_id == entry_id))?;
        item.projection
            .is_none()
            .then(|| (item.op, item.destination.clone()))
    }

    pub(crate) fn adopt_imported_projection(
        &mut self,
        entry_id: &str,
        view_gen: ViewGen,
        coverage: LaneSet,
        witness: Allowance,
    ) -> bool {
        let item = self
            .shown
            .as_mut()
            .filter(|item| item.entry_id == entry_id)
            .or_else(|| {
                self.waiting
                    .iter_mut()
                    .find(|item| item.entry_id == entry_id)
            });
        let Some(item) = item else {
            return false;
        };
        if item.projection.is_some() {
            return false;
        }
        item.projection = Some(Projection {
            view_gen,
            coverage,
            witness: Some(witness),
            wait: crate::refusal::announcement::WaitDisposition::Immediate,
        });
        true
    }

    /// The current projected view generation held for one entry, if any.
    pub(crate) fn item_view_gen(&self, entry_id: &str) -> Option<ViewGen> {
        let projection = self
            .shown
            .as_ref()
            .filter(|item| item.entry_id == entry_id)
            .or_else(|| self.waiting.iter().find(|item| item.entry_id == entry_id))
            .and_then(|item| item.projection.as_ref())?;
        Some(projection.view_gen)
    }

    /// Reconcile one held affected question with its exact current presentation
    ///: replace its whole displayed facts/count/coverage and reserve any
    /// newly added coverage for the redraw, never restaging shared visible work.
    pub(crate) fn reconcile_affected(
        &mut self,
        entry_id: &str,
        candidate: Candidate,
        view_gen: ViewGen,
        coverage: LaneSet,
        now: Instant,
    ) -> bool {
        let _ = (view_gen, &coverage);
        if let Some(shown) = self.shown.as_mut()
            && shown.entry_id == entry_id
        {
            let (added, _touched) = Self::recompose_affected(shown, candidate);
            if shown.projection.is_some() {
                let op = shown.op;
                let previous = self.pending_redraw.take();
                if let Some(owner) = &self.owner
                    && matches!(
                        self.phase,
                        Phase::Entering { .. }
                            | Phase::Confirming { .. }
                            | Phase::Asking { .. }
                            | Phase::Granting { .. }
                            | Phase::Lingering { .. }
                    )
                    && !added.is_empty()
                {
                    if let Some(fg) =
                        owner.stage_pending_redraw(&shown.entry_id, op, &added, previous)
                    {
                        shown.fg = fg;
                        self.pending_redraw = Some((fg, added));
                    }
                } else if let Some((old_fg, _)) = previous
                    && let Some(owner) = &self.owner
                {
                    owner.release_redraw(op, old_fg);
                }
                self.redraw_current();
            }
            let _ = now;
            return true;
        }
        if let Some(waiting) = self
            .waiting
            .iter_mut()
            .find(|item| item.entry_id == entry_id)
        {
            Self::recompose_affected(waiting, candidate);
            let _ = now;
            return true;
        }
        false
    }

    fn frame_validity(&self, item: &Item) -> FrameValidity {
        let Some(owner) = self.owner.clone() else {
            return FrameValidity::new();
        };
        let row = item.entry_id.clone();
        let projection = item.projection.clone();
        FrameValidity::live(move || {
            owner.refusals.with_live(|session| {
                use crate::refusal::announcement::RowPresentation;
                match session
                    .surface_presentation(crate::refusal::announcement::Surface::Prompt, &row)
                {
                    None => projection
                        .as_ref()
                        .is_none_or(|projection| projection.view_gen == ViewGen(0)),
                    Some(entry) => match (&projection, &entry.presentation) {
                        (Some(expected), RowPresentation::Presented(_)) => {
                            expected.view_gen == entry.view_gen
                        }
                        _ => false,
                    },
                }
            })
        })
    }

    fn signal_projection(
        &self,
        entry_id: &str,
    ) -> Option<crate::notify::coalesce::SignalProjection> {
        let item = self
            .shown
            .as_ref()
            .filter(|item| item.entry_id == entry_id)
            .or_else(|| self.waiting.iter().find(|item| item.entry_id == entry_id))?;
        let projection = item.projection.as_ref()?;
        Some(crate::notify::coalesce::SignalProjection {
            view_gen: projection.view_gen,
            op: item.op,
            coverage: projection.coverage.clone(),
        })
    }

    fn item_projection(item: &Item) -> Option<crate::notify::coalesce::SignalProjection> {
        let projection = item.projection.as_ref()?;
        Some(crate::notify::coalesce::SignalProjection {
            view_gen: projection.view_gen,
            op: item.op,
            coverage: projection.coverage.clone(),
        })
    }

    #[cfg(test)]
    pub(crate) fn has_queued_takeover(&self) -> bool {
        self.outbound
            .iter()
            .any(|outbound| matches!(outbound, Outbound::Frame(OutputItem::Takeover { .. })))
    }

    fn release_pending_redraw(&mut self) {
        if let Some((fg, _)) = self.pending_redraw.take()
            && let Some(owner) = &self.owner
            && let Some(item) = &self.shown
        {
            owner.release_redraw(item.op, fg);
        }
        if let Some(validity) = self.active_redraw_validity.take() {
            validity.invalidate();
        }
    }

    fn invalidate_enter_frame(&mut self) {
        if let Some(validity) = self.enter_validity.take() {
            validity.invalidate();
        }
    }

    pub(crate) fn queued_frames(&self) -> usize {
        self.outbound
            .iter()
            .filter(|item| matches!(item, Outbound::Frame(_)))
            .count()
    }

    /// The hint route for one line, for the pump's delivery wrapper (M9).
    pub(crate) fn hint_route(&self, kind: HintKind) -> Option<crate::refusal::feed::HintRelay> {
        self.hints[kind.index()].route.clone()
    }

    /// Every signal the relay emitted since the last drain, in the order the
    /// transitions happened. The loop hands them to the notifier and nothing else
    /// reads them, so a drain that never happens costs notifications, not the
    /// session.
    pub(crate) fn drain_signals(&mut self) -> Vec<PromptSignal> {
        std::mem::take(&mut self.signals)
    }

    /// `Baselined`: an entry the prompt started with, so it will never ask for
    /// `<= count` (R6, B1). Named for every entry in the subscription's snapshot,
    /// not only the ones this launch could ask about.
    pub(crate) fn baseline(&mut self, entry_id: &str, count: u64, now: Instant) {
        self.signals.push(PromptSignal::Baselined {
            entry_id: entry_id.to_owned(),
            count,
            observed_at: now.into_std(),
            projection: None,
        });
    }

    pub(crate) fn wants_host_input(&self) -> bool {
        self.phase.owns_terminal()
    }

    /// The one bound on the hold (R14): the relay may take another SDK event while
    /// what it holds stays under the cap.
    pub(crate) fn may_receive_guest_output(&self) -> bool {
        guard::may_hold(self.held_bytes) && self.queued_frames() == 0
    }

    pub(crate) fn wants_input_flush(&self) -> bool {
        self.flush_pending
    }

    pub(crate) fn waiting_len(&self) -> usize {
        self.waiting.len()
    }

    /// The relay's full shown+waiting prompt queue, mirrored into the owner's
    /// cold ledger (#915). Shown first, then waiting in order; at most
    /// `MAX_WAITING + 1`.
    pub(crate) fn cold_prompt_state(&self) -> ColdPromptState {
        let mut questions = Vec::new();
        if let Some(item) = &self.shown {
            let state = match &self.phase {
                Phase::Cutting { .. } | Phase::Entering { .. } => {
                    ColdQuestionState::Reserved(item.fg)
                }
                _ => ColdQuestionState::Visible,
            };
            questions.push(self.cold_question(item, state));
        }
        for item in &self.waiting {
            questions.push(self.cold_question(item, ColdQuestionState::Queued));
        }
        ColdPromptState {
            questions,
            suppressed: self.suppressed.clone(),
            settling: self.settling.clone(),
            overflowed: self.overflowed.clone(),
            input_open: self.input_open,
            cpr_answers: self.cpr_answers,
        }
    }

    fn legacy_coverage(item: &Item) -> LaneSet {
        let mut lanes = LaneSet::default();
        if item.count > 0 {
            lanes.other.union_interval(Ordinal(1), Ordinal(item.count));
        }
        lanes
    }

    fn item_coverage(item: &Item) -> LaneSet {
        item.projection
            .as_ref()
            .map_or_else(|| Self::legacy_coverage(item), |p| p.coverage.clone())
    }

    fn recompose_item(item: &mut Item, remaining: &LaneSet) {
        if let Some(projection) = item.projection.as_mut() {
            projection.coverage = remaining.clone();
        } else {
            item.projection = Some(Projection {
                view_gen: ViewGen(0),
                coverage: remaining.clone(),
                witness: None,
                wait: crate::refusal::announcement::WaitDisposition::Immediate,
            });
        }
        item.count = lane_count(remaining);
    }

    fn cold_question(&self, item: &Item, state: ColdQuestionState) -> ColdQuestion {
        ColdQuestion {
            question_id: item.question_id,
            op: item.op,
            view_gen: item.projection.as_ref().map_or(ViewGen(0), |p| p.view_gen),
            row: item.entry_id.clone(),
            coverage: Self::item_coverage(item),
            state,
            enter_accepted: matches!(
                &self.phase,
                Phase::Entering { g, .. } if self.enter_accepted_generation == Some(*g)
            ),
            deadline: self.deadline().map(|at| at.into_std()),
        }
    }

    /// #915 Quiet: retire an affected row with no offer/post. Drops any waiting/
    /// shown item for this id and releases its reservation, without emitting an
    /// answer/decline signal.
    pub(crate) fn retire(&mut self, entry_id: &str, now: Instant) {
        self.waiting.retain(|item| item.entry_id != entry_id);
        let Some(item) = self.shown.clone() else {
            return;
        };
        if item.entry_id != entry_id {
            return;
        }
        self.withdraw_shown(now, item);
    }

    /// Session ignore: cancel only queued/pre-Enter solely-named questions;
    /// mixed questions stay alive and recompose to their unnamed attempts; a
    /// question past the Enter writer-acceptance boundary stays answerable.
    pub(crate) fn ignore_quiet(&mut self, entry_id: &str, now: Instant) {
        if let Some(owner) = &self.owner {
            let mut waiting = VecDeque::new();
            while let Some(mut item) = self.waiting.pop_front() {
                if item.entry_id != entry_id {
                    waiting.push_back(item);
                    continue;
                }
                let coverage = Self::item_coverage(&item);
                if owner.prompt_op_solely_ignored(&item.entry_id, item.op) {
                    owner.release_ignored_prompt(&item.entry_id, item.op, &coverage);
                    continue;
                }
                match owner.prompt_op_remaining_coverage(&item.entry_id, item.op) {
                    Some(remaining) if !remaining.is_empty() => {
                        Self::recompose_item(&mut item, &remaining);
                        waiting.push_back(item);
                    }
                    _ => {
                        owner.release_ignored_prompt(&item.entry_id, item.op, &coverage);
                    }
                }
            }
            self.waiting = waiting;
            let Some(item) = self.shown.clone() else {
                return;
            };
            if item.entry_id != entry_id {
                return;
            }
            let coverage = Self::item_coverage(&item);
            let pre_enter = match self.phase {
                Phase::Cutting { .. } => true,
                Phase::Entering { g, .. } => self.enter_accepted_generation != Some(g),
                _ => false,
            };
            if !pre_enter {
                return;
            }
            if owner.prompt_op_solely_ignored(&item.entry_id, item.op) {
                owner.release_ignored_prompt(&item.entry_id, item.op, &coverage);
                self.cancel_shown_without_receipt(now);
                return;
            }
            match owner.prompt_op_remaining_coverage(&item.entry_id, item.op) {
                Some(remaining) if !remaining.is_empty() => {
                    if let Some(shown) = self.shown.as_mut() {
                        Self::recompose_item(shown, &remaining);
                    }
                    self.pending_enter_coverage = Some(remaining);
                }
                _ => {
                    owner.release_ignored_prompt(&item.entry_id, item.op, &coverage);
                    self.cancel_shown_without_receipt(now);
                }
            }
            return;
        }
        // Without owner hooks (standalone legacy relay) ignore quiet keeps the
        // legacy retire behavior for queued questions.
        self.waiting.retain(|item| item.entry_id != entry_id);
    }

    fn cancel_shown_without_receipt(&mut self, now: Instant) {
        match self.phase.clone() {
            Phase::Cutting { g, .. } => {
                if let Some(vt) = self.pre_enter_vt.take() {
                    self.vt = vt;
                }
                for frame in std::mem::take(&mut self.held) {
                    self.release(frame);
                }
                self.held_bytes = 0;
                self.drop_shown(now);
                self.cancelled_before_enter = Some(CancelledBeforeEnter(g));
                self.emit_hint_if_due();
                self.maybe_start(now);
            }
            Phase::Entering { g, .. } => {
                let _ = self.cancel_before_enter(g, now);
            }
            _ => {}
        }
    }

    /// The shown question's handed-off identity for the first-frame gate and
    /// answer commit (affected only; `None` on the legacy path).
    fn shown_handoff(&self) -> Option<(&Item, &Projection)> {
        let item = self.shown.as_ref()?;
        let projection = item.projection.as_ref()?;
        Some((item, projection))
    }

    // ---------------------------------------------------------------- input ---

    /// The terminal's pending input was flushed; `epoch` is the reader's read-start
    /// counter at the flush. Only a read that *started* after it can answer.
    pub(crate) fn input_flushed(&mut self, epoch: u64, _now: Instant) {
        if !self.flush_pending {
            return;
        }
        self.flush_pending = false;
        if let Phase::Asking { visible_epoch, .. } = &mut self.phase {
            *visible_epoch = Some(epoch);
        }
    }

    /// One host read. The scan runs in every phase, so paste framing survives a
    /// takeover's start and end.
    pub(crate) fn host_input(&mut self, chunk: HostChunk, now: Instant) -> InputRoute {
        if chunk.bytes.is_empty() {
            return InputRoute::Consumed;
        }
        let position = self.cpr_position();
        let scan = self.input.scan(&chunk.bytes, position);
        if !self.phase.owns_terminal() {
            return InputRoute::Guest(chunk.bytes);
        }
        if matches!(self.phase, Phase::Confirming { close: None, .. }) && scan.cpr_at_prompt {
            // The terminal confirmed it processed everything before our request.
            // The reply is not input: it becomes visible, and the flush follows.
            self.become_visible(now);
            return InputRoute::Consumed;
        }
        // Answering is a line, not a keystroke: one clean key stroke edits it, Enter
        // submits it, and anything else clears it. Reads that started before
        // the flush cannot type, submit or deny either — the guard says so, and its
        // `Clear` is the only thing they can do.
        let answer = match self.phase.clone() {
            Phase::Asking {
                g,
                visible_at,
                visible_epoch,
            } => {
                let step = guard::line_step(guard::LineFacts {
                    chunk_len: chunk.bytes.len(),
                    byte: chunk.bytes[0],
                    too_soon: now < visible_at + self.timings.settle,
                    read_after_visible: visible_epoch.is_some_and(|epoch| chunk.epoch > epoch),
                    // A read that continues a sequence from an earlier read is never
                    // one of the operator's keys, even when it is a single letter.
                    continued: scan.continued,
                    in_paste: scan.in_paste,
                });
                self.edit_line(step);
                match step {
                    guard::LineStep::Submit => guard::answer_of(
                        self.answer_line.as_bytes(),
                        self.shown
                            .as_ref()
                            .is_some_and(|item| item.offer == Offer::SessionOrProject),
                    )
                    .map(|answer| (g, answer)),
                    guard::LineStep::Deny => Some((g, Answer::Refuse)),
                    _ => None,
                }
            }
            _ => None,
        };
        self.unanswered_in_a_row = 0;
        if let Some((g, answer)) = answer {
            self.answer(g, answer, now);
        }
        InputRoute::Consumed
    }

    fn cpr_position(&self) -> Option<Position> {
        match self.phase {
            Phase::Confirming { close: None, .. } if self.cpr_answers => self.asked_position,
            _ => None,
        }
    }

    /// Apply one read to the typed line, redrawing the input row when the line
    /// changed. The question itself never closes here: an unrecognised line does
    /// nothing at all, and Enter on one does nothing either.
    fn edit_line(&mut self, step: guard::LineStep) {
        match step {
            guard::LineStep::Typed(letter) => {
                if self.answer_line.len() >= guard::MAX_ANSWER_CHARS {
                    return;
                }
                self.answer_line.push(char::from(letter));
                self.redraw_status(self.status);
            }
            guard::LineStep::Erase => {
                if self.answer_line.pop().is_none() {
                    return;
                }
                self.redraw_status(self.status);
            }
            guard::LineStep::Clear => {
                if !self.answer_line.is_empty() {
                    self.answer_line.clear();
                    self.redraw_status(self.status);
                }
            }
            guard::LineStep::Submit | guard::LineStep::Deny | guard::LineStep::Ignore => {}
        }
    }

    fn become_visible(&mut self, now: Instant) {
        if let Phase::Confirming {
            g,
            written_at,
            close: None,
            ..
        } = self.phase
        {
            if now < written_at {
                return;
            }
            // Asking waits for the flush; the visible instant is now, which is the
            // earliest a read after the flush can be measured from.
            self.phase = Phase::Asking {
                g,
                visible_at: now,
                visible_epoch: None,
            };
            // `Shown` is visibility, not the question's existence: the 5 s grace and
            // the settle window both run from here (B2).
            if let Some(item) = &self.shown {
                self.signals.push(PromptSignal::Shown {
                    entry_id: item.entry_id.clone(),
                    count: item.count,
                    observed_at: now.into_std(),
                    projection: Self::item_projection(item),
                });
            }
            self.status = Status::Asking;
            self.flush_pending = true;
            self.unanswered_in_a_row = 0;
        }
    }

    /// The operator answered the question, which is exactly what the once-per-session
    /// hint line exists to say. One notice, not two: the question wins, so the hint
    /// is claimed rather than printed under the answer (an `s` followed by "the
    /// sandbox refused a guest network request" reads as if the refusal stuck).
    /// Claiming also tells the facade to stop waiting for a hint that will never
    /// come, and covers the reverse order — a hint fired after the claim.
    ///
    /// Answering, not visibility: a question that is drawn and withdrawn within
    /// milliseconds (the guest exited) was never readable, and the hint is then the
    /// only notice the operator ever gets.
    fn claim_hint(&mut self) {
        // Only ADR-0064's line. Answering a question tells the operator nothing
        // about notifications, so a notifications-off line is still owed.
        let slot = &mut self.hints[HintKind::Refusal.index()];
        slot.state = HintSlotState::Claimed;
        if let Some(hint) = &slot.route {
            hint.claim();
        }
    }

    /// `Declined`: the prompt will not ask this attempt.
    fn signal_declined(&mut self, entry_id: &str, count: u64, now: Instant) {
        let projection = self.signal_projection(entry_id);
        self.signals.push(PromptSignal::Declined {
            entry_id: entry_id.to_owned(),
            count,
            observed_at: now.into_std(),
            projection,
        });
    }

    /// The same, for the question on screen, when the caller has no identity of its
    /// own (a decline, a resize).
    fn signal_declined_shown(&mut self, now: Instant) {
        if let Some(item) = &self.shown {
            let (entry_id, count) = (item.entry_id.clone(), item.count);
            let projection = Self::item_projection(item);
            self.signals.push(PromptSignal::Declined {
                entry_id,
                count,
                observed_at: now.into_std(),
                projection,
            });
        }
    }

    /// `Answered`: a submitted line, Esc or Ctrl-C. `suppress_destination` is `true`
    /// only for `n`/`never`, which ends that destination for this session.
    fn signal_answered(&mut self, item: &Item, suppress_destination: bool, now: Instant) {
        self.signals.push(PromptSignal::Answered {
            entry_id: item.entry_id.clone(),
            count: item.count,
            destination: item.destination.clone(),
            suppress_destination,
            observed_at: now.into_std(),
            projection: Self::item_projection(item),
        });
    }

    fn answer(&mut self, g: u64, answer: Answer, now: Instant) {
        let Some(item) = self.shown.clone() else {
            return;
        };
        let (scope, kind) = match answer {
            Answer::Session => (AllowanceScope::Session, AnswerKind::CountScoped),
            Answer::Project => (AllowanceScope::Project, AnswerKind::CountScoped),
            Answer::Refuse => (AllowanceScope::Session, AnswerKind::CountScoped),
            Answer::StopAsking => (AllowanceScope::Session, AnswerKind::StopAskingNever),
        };
        #[cfg(test)]
        crate::access_prompt::prompt_test_gates::hit(
            crate::access_prompt::prompt_test_gates::Point::AnswerBeforeCommit,
        );
        // #915: the answer commit (authoritative-answer fence + cut-vs-answer
        // `try_begin_handoff`) runs **before** hint claim, relay effects and grant
        // enqueue. No raw/offer recheck happens here (that gate is first-frame).
        match self.commit_answer(&item, scope, kind) {
            AnswerCommitOutcome::Committed => {}
            AnswerCommitOutcome::Stale | AnswerCommitOutcome::NotStaged => {
                // Stale: drop with no signal/suppression/grant/claim.
                self.withdraw_shown(now, item);
                return;
            }
            AnswerCommitOutcome::AlreadyCommitted => {
                // Already answered/committed: close as answered elsewhere.
                self.dispose_answered(&item.destination, now, None);
                return;
            }
        }
        #[cfg(test)]
        crate::access_prompt::prompt_test_gates::hit(
            crate::access_prompt::prompt_test_gates::Point::AnswerAfterCommit,
        );
        self.claim_hint();
        match answer {
            Answer::Session | Answer::Project => {
                let scope = match answer {
                    Answer::Session => AllowanceScope::Session,
                    _ => AllowanceScope::Project,
                };
                self.grant_scope = Some(scope);
                // The "allowing..." redraw comes before the grant, so a queued grant
                // can never delay the one frame that tells the user their key landed
                // (M6). That redraw can also *close* the question (`TooSmall`); if it
                // did, the answer is dropped: granting into a closing takeover queued a
                // second Leave the writer refuses, and the session ended with a writer
                // error (round 3, A R2-1/B B1). A dropped answer is a decline, not an
                // answer.
                //
                // Unreachable through the public seam, and kept anyway: the status row
                // is always present, so the only layout that fails is a terminal below
                // the minimum — and a shrink reaches `resized`, which declines first.
                // There is deliberately no test for this arm; it is the guard that
                // keeps a future status row from re-opening the writer-error defect.
                if !self.redraw_status(Status::Allowing) {
                    self.signal_declined(&item.entry_id, item.count, now);
                    return;
                }
                self.outbound.push_back(Outbound::Grant(GrantRequest {
                    entry_id: item.entry_id.clone(),
                    scope,
                    destination: item.destination.clone(),
                }));
                // Count-scoped and emitted only once the grant is enqueued: it says
                // the attempt is answered, never that the grant succeeded (B3).
                self.signal_answered(&item, false, now);
                self.phase = Phase::Granting { g };
            }
            Answer::Refuse => {
                self.signal_answered(&item, false, now);
                self.close(Close::Refused);
            }
            Answer::StopAsking => {
                self.signal_answered(&item, true, now);
                self.suppressed.push(item.destination.clone());
                self.close(Close::StopAsking);
            }
        }
    }

    /// The #915 answer commit: fence + `try_begin_handoff` on the handed-off
    /// visible coverage, then record the exact receipt (affected only).
    fn commit_answer(
        &self,
        item: &Item,
        scope: AllowanceScope,
        kind: AnswerKind,
    ) -> AnswerCommitOutcome {
        let Some(owner) = &self.owner else {
            return AnswerCommitOutcome::Committed;
        };
        let Some(projection) = &item.projection else {
            // Legacy/unaffected cold row: record the exact owner-visible receipt
            // from the question's count coverage; no affected fence/handoff.
            let coverage = Self::legacy_coverage(item);
            owner.record_answer(
                &item.entry_id,
                &coverage,
                Some(item.op),
                scope,
                kind,
                Some(item.destination.clone()),
            );
            if kind == AnswerKind::StopAskingNever {
                owner.record_destination(
                    DestinationReceiptKind::NeverSuppressed,
                    item.destination.clone(),
                );
            }
            return AnswerCommitOutcome::Committed;
        };
        let coverage = self
            .handed_off
            .as_ref()
            .filter(|handed| handed.question_id == item.question_id && handed.op == item.op)
            .map_or_else(
                || projection.coverage.clone(),
                |handed| handed.coverage.clone(),
            );
        let outcome = owner.commit_answer(
            &item.entry_id,
            item.op,
            &coverage,
            scope,
            kind,
            std::slice::from_ref(&item.destination),
        );
        if matches!(outcome, AnswerCommitOutcome::Committed) {
            owner.record_answer(
                &item.entry_id,
                &coverage,
                Some(item.op),
                scope,
                kind,
                Some(item.destination.clone()),
            );
            if kind == AnswerKind::StopAskingNever {
                owner.record_destination(
                    DestinationReceiptKind::NeverSuppressed,
                    item.destination.clone(),
                );
            }
        }
        outcome
    }

    // --------------------------------------------------------------- output ---

    /// Guest bytes the SDK delivered.
    pub(crate) fn guest_output(&mut self, bytes: Vec<u8>, now: Instant) {
        if bytes.is_empty() {
            return;
        }
        match self.phase.clone() {
            Phase::Idle { .. } => {
                self.vt.advance(&bytes);
                self.outbound
                    .push_back(Outbound::Frame(OutputItem::Data(bytes)));
                // The hint goes out *at* the boundary these bytes reached, so it
                // cannot be written inside a guest sequence.
                self.emit_hint_if_due();
            }
            Phase::Cutting { g, .. } => match self.vt.last_safe_cut(&bytes) {
                Some(cut) => {
                    let (forward, rest) = bytes.split_at(cut);
                    self.vt.advance(forward);
                    if !forward.is_empty() {
                        self.outbound
                            .push_back(Outbound::Frame(OutputItem::Data(forward.to_vec())));
                    }
                    self.hold(rest.to_vec());
                    self.begin_enter(g, now, false);
                }
                None => {
                    self.vt.advance(&bytes);
                    self.outbound
                        .push_back(Outbound::Frame(OutputItem::Data(bytes)));
                    self.emit_hint_if_due();
                }
            },
            // `Restoring`: the leave is queued (or being written); the guest's bytes
            // follow it in FIFO order, tracked as they go. Holding them here was the
            // split behind three defects: output was dropped when the leave's
            // confirmation cleared the hold, and the tracker never saw the modes the
            // guest set during the takeover (§6.2, R8/R15).
            Phase::Restoring { .. } => self.release(bytes),
            _ => self.hold(bytes),
        }
    }

    /// Forward one frame to the writer and advance the tracker over it.
    ///
    /// One helper for every path that hands the terminal bytes it has not seen yet:
    /// the dispatch and `Cutting` paths above (which advance as they forward), the
    /// `Restoring` path, the held frames released behind a leave, the drain's tail
    /// and the decline path. Advancing exactly once in commit order is what keeps
    /// the tracker's modes and parse state equal to the terminal's (R9, R10, R12).
    fn release(&mut self, frame: Vec<u8>) {
        self.vt.advance(&frame);
        self.outbound
            .push_back(Outbound::Frame(OutputItem::Data(frame)));
        self.emit_hint_if_due();
    }

    fn hold(&mut self, bytes: Vec<u8>) {
        // The receive gate keeps the hold under the cap and clamps each event to the
        // SDK's own bound, so the kernel applies; anything else is counted exactly
        // rather than allowed to wrap.
        self.held_bytes = if self.held_bytes < guard::HELD_OUTPUT_BYTES
            && bytes.len() <= guard::MAX_SDK_EVENT_BYTES
        {
            guard::held_after(self.held_bytes, bytes.len())
        } else {
            self.held_bytes.saturating_add(bytes.len())
        };
        self.held.push(bytes);
    }

    fn emit_hint_if_due(&mut self) {
        // Only with no question in flight. A hint written while a takeover is being
        // prepared lands on the main screen, which the leave restores — so it would
        // appear *under* the operator's answer, the very thing the claim prevents.
        // `written` retries this when the leave returns the relay to `Idle`.
        if !matches!(self.phase, Phase::Idle { .. }) || !self.vt.at_safe_boundary() {
            return;
        }
        for kind in HintKind::ALL {
            let generation = match self.hints[kind.index()].state {
                HintSlotState::Armed { generation } => generation,
                _ => continue,
            };
            // No route (stderr is not this terminal): the line already went to
            // stderr, so the relay has nothing to do with it.
            let slot = &mut self.hints[kind.index()];
            if slot.route.is_none() {
                slot.state = HintSlotState::Delivered { generation };
                continue;
            }
            // Queue it exactly once, as its own frame. It is marked written only
            // when the writer accepts it; a frame queued and then discarded by a
            // forced end still belongs to stderr, and the epilogue prints it.
            self.outbound
                .push_back(Outbound::Frame(OutputItem::Hint { kind, generation }));
            slot.state = HintSlotState::Queued { generation };
        }
    }

    // ----------------------------------------------------------- the queue ---

    /// A refusal worth asking about. The facade already applied R4/R5/R7; this adds
    /// the relay's own state (suppressed, settling) and the queue rules (R22).
    pub(crate) fn offer(&mut self, candidate: Candidate, now: Instant) {
        if self.suppressed.contains(&candidate.destination) {
            // A destination the operator told us to stop asking about: nothing is
            // asked and nothing is notified, so this attempt has no signal at all.
            return;
        }
        if self.settling.contains(&candidate.destination) || !self.input_open {
            // R29 / R23: the session will not ask, so say so rather than let the
            // attempt wait for a question that cannot come.
            self.record_declined(
                &candidate,
                if self.settling.contains(&candidate.destination) {
                    DeclinedReason::Settling
                } else {
                    DeclinedReason::InputClosed
                },
            );
            self.signal_declined(&candidate.entry_id, candidate.count, now);
            return;
        }
        if self
            .shown
            .as_ref()
            .is_some_and(|shown| shown.destination == candidate.destination)
        {
            if let Some(shown) = self.shown.as_mut() {
                let (added, _) = Self::recompose(shown, candidate);
                if shown.projection.is_some() {
                    let op = shown.op;
                    let previous = self.pending_redraw.take();
                    if let Some(owner) = &self.owner
                        && matches!(
                            self.phase,
                            Phase::Entering { .. }
                                | Phase::Confirming { .. }
                                | Phase::Asking { .. }
                                | Phase::Granting { .. }
                                | Phase::Lingering { .. }
                        )
                        && !added.is_empty()
                    {
                        if let Some(fg) =
                            owner.stage_pending_redraw(&shown.entry_id, op, &added, previous)
                        {
                            shown.fg = fg;
                            let row = shown.entry_id.clone();
                            self.pending_redraw = Some((fg, added));
                            let _ = row;
                        }
                    } else if let Some((old_fg, _)) = previous
                        && let Some(owner) = &self.owner
                    {
                        owner.release_redraw(op, old_fg);
                    }
                }
                self.redraw_current();
            }
            return;
        }
        if let Some(existing) = self
            .waiting
            .iter_mut()
            .find(|item| item.destination == candidate.destination)
        {
            Self::recompose(existing, candidate);
            return;
        }
        if guard::may_queue(self.waiting.len()) {
            let (op, fg) = self
                .owner
                .as_ref()
                .map_or((OpGen(0), FrameGen(0)), Owner::alloc_question);
            let question_id = self.next_question_id;
            self.next_question_id = self.next_question_id.saturating_add(1);
            let item = Item::from_candidate(candidate, op, fg, question_id);
            let projection = Self::item_projection(&item);
            self.signals.push(PromptSignal::Queued {
                entry_id: item.entry_id.clone(),
                count: item.count,
                observed_at: now.into_std(),
                projection,
            });
            self.waiting.push_back(item);
        } else {
            // Overflow: the queue is full, so this attempt will not be asked. Said
            // for every attempt, not only the first one past the cap: each is
            // declined by its own count (R22).
            self.record_declined(&candidate, DeclinedReason::QueueFull);
            self.signal_declined(&candidate.entry_id, candidate.count, now);
            if !self.overflowed.contains(&candidate.destination) {
                self.overflowed.push(candidate.destination);
            }
        }
        // The count is part of the question (R22): a new waiting destination or a
        // new overflow is drawn, with the status the question is showing.
        if self.phase.owns_terminal() {
            self.redraw_current();
        }
        self.maybe_start(now);
    }

    /// #915 recomposition: an affected repeat unions exact coverage and adopts the
    /// latest witness/count; an unaffected (legacy) repeat keeps the existing
    /// `count.max` merge byte-for-byte. Returns the newly added coverage (empty on
    /// legacy rows), so only new attempts are reserved for a redraw.
    fn recompose(existing: &mut Item, candidate: Candidate) -> (LaneSet, bool) {
        let mut added = LaneSet::default();
        let affected = match (&mut existing.projection, &candidate.projection) {
            (Some(existing), Some(incoming)) => {
                let old = existing.coverage.clone();
                // Union exact per-lane coverage without filling holes, then adopt
                // the latest selected witness/facts.
                for range in &incoming.coverage.name.ranges {
                    existing.coverage.name.union_interval(range.lo, range.hi);
                }
                for range in &incoming.coverage.other.ranges {
                    existing.coverage.other.union_interval(range.lo, range.hi);
                }
                added = lane_difference(&existing.coverage, &old);
                existing.view_gen = incoming.view_gen;
                existing.witness = incoming.witness.clone();
                existing.wait = incoming.wait;
                true
            }
            _ => {
                // Legacy: preserve the historical merge.
                existing.count = candidate.count.max(existing.count);
                false
            }
        };
        if existing.projection.is_some() {
            // The presentation count is the selected count, not a running max.
            existing.count = candidate.count;
            existing.cell = candidate.cell;
            existing.destination = candidate.destination;
            existing.offer = candidate.offer;
            existing.port = candidate.port;
        }
        if affected {
            (added, true)
        } else {
            (added, false)
        }
    }

    fn recompose_affected(existing: &mut Item, candidate: Candidate) -> (LaneSet, bool) {
        Self::recompose(existing, candidate)
    }

    /// Record one exact decline receipt under the live lock (affected only).
    fn record_declined(&self, candidate: &Candidate, reason: DeclinedReason) {
        let Some(owner) = &self.owner else {
            return;
        };
        let Some(projection) = &candidate.projection else {
            return;
        };
        owner.record_declined(&candidate.entry_id, &projection.coverage, None, reason);
    }

    /// The facade could not turn this refusal into a candidate at all (R4, R5,
    /// R7): non-grantable, or a host proxy in use. Nothing is asked, so the
    /// attempt is declined and the banner route may carry it.
    pub(crate) fn cannot_offer(&mut self, entry_id: &str, count: u64, now: Instant) {
        self.signal_declined(entry_id, count, now);
    }

    /// An answer given elsewhere reached the relay (a wakeup or a lag case).
    pub(crate) fn answered(&mut self, destination: &Allowance, now: Instant) {
        self.dispose_answered(destination, now, None);
    }

    /// The facade's `AlreadyAnswered`: this session answered `destination` before the
    /// prompt could ask (R5), so the attempt is a real answer, never a decline
    /// (B3). `entry_id`/`count` are the refusal's, because nothing in the relay may
    /// know this attempt yet.
    pub(crate) fn already_answered(
        &mut self,
        entry_id: &str,
        count: u64,
        destination: &Allowance,
        now: Instant,
    ) {
        self.dispose_answered(destination, now, Some((entry_id.to_owned(), count)));
    }

    /// Drop `destination` from the queue and, if it is the question on screen, close
    /// it as answered. `identity` names the attempt when the caller knows it; a
    /// shown question names itself, and its own count is the truthful one.
    fn dispose_answered(
        &mut self,
        destination: &Allowance,
        now: Instant,
        identity: Option<(String, u64)>,
    ) {
        self.waiting.retain(|item| item.destination != *destination);
        // `settling` is deliberately **not** pruned: R29 says a destination whose
        // grant outlived its wait is not prompted again in this session, even after
        // the late grant lands and its wakeup arrives (M10/N7).
        let shown = self
            .shown
            .clone()
            .filter(|item| item.destination == *destination);
        let Some(item) = shown else {
            // Nothing is on screen for this destination: the attempt is disposed of
            // with the identity the caller carried, and no frame changes.
            if let Some((entry_id, count)) = identity {
                let projection = self.signal_projection(&entry_id);
                self.signals.push(PromptSignal::AlreadyAnswered {
                    entry_id,
                    count,
                    destination: destination.clone(),
                    observed_at: now.into_std(),
                    projection,
                });
            }
            return;
        };
        // Only a close the relay actually performs is a signal: `Granting`,
        // `Lingering` and `Restoring` already show this question's own answer, so a
        // wakeup changes nothing and says nothing (I8, R20).
        let closed = match self.phase.clone() {
            // Nothing is queued yet: back to Idle with no frame owed.
            Phase::Idle { .. } => false,
            Phase::Cutting { .. } => {
                self.drop_shown(now);
                true
            }
            Phase::Entering { g, close: None, .. } => {
                // Legacy schedule: an answer from elsewhere while Entering waits
                // for the already-queued Enter to be written, then one Leave.
                self.close_phase(Close::AnsweredElsewhere, g);
                true
            }
            Phase::Confirming { g, close: None, .. } => {
                self.close_phase(Close::AnsweredElsewhere, g);
                true
            }
            Phase::Asking { .. } => {
                self.close(Close::AnsweredElsewhere);
                true
            }
            _ => false,
        };
        if closed {
            let projection = Self::item_projection(&item);
            self.signals.push(PromptSignal::AlreadyAnswered {
                entry_id: item.entry_id,
                count: item.count,
                destination: destination.clone(),
                observed_at: now.into_std(),
                projection,
            });
        }
    }

    /// The destinations the relay is still holding: the shown question first, then
    /// the queue. Used to re-check an answer set that can no longer be trusted (a
    /// lagged or closed answers channel) instead of closing a question on a guess.
    pub(crate) fn pending_destinations(&self) -> Vec<Allowance> {
        let mut destinations = Vec::new();
        if let Some(shown) = &self.shown
            && self.phase.owns_terminal()
        {
            destinations.push(shown.destination.clone());
        }
        destinations.extend(self.waiting.iter().map(|item| item.destination.clone()));
        destinations
    }

    /// A destination whose grant outlived its 40 s wait is not asked again (R29).
    pub(crate) fn settle(&mut self, destination: Allowance) {
        if !self.settling.contains(&destination) {
            self.settling.push(destination.clone());
            if let Some(owner) = &self.owner {
                owner.record_destination(DestinationReceiptKind::PromptSettling, destination);
            }
        }
    }

    // ------------------------------------------------------------ lifecycle ---

    /// Start a takeover if one may start now.
    fn maybe_start(&mut self, now: Instant) {
        let Phase::Idle { released_at } = self.phase else {
            return;
        };
        if !self.input_open || self.waiting.is_empty() {
            return;
        }
        if let Some(released_at) = released_at
            && now < released_at + self.timings.release_gap
        {
            return;
        }
        // The head becomes the question, with an empty line. Whether it can be asked
        // is decided at the cut, where the tracker has seen everything `Cutting`
        // forwards (R9–R12).
        let Some(item) = self.waiting.pop_front() else {
            return;
        };
        self.answer_line.clear();
        self.generation += 1;
        let g = self.generation;
        // The backstop starts here: from now on the attempt may sit in `Cutting`
        // without reaching a safe boundary, and its banner must not wait for one.
        let projection = Self::item_projection(&item);
        self.signals.push(PromptSignal::Cutting {
            entry_id: item.entry_id.clone(),
            count: item.count,
            observed_at: now.into_std(),
            projection,
        });
        self.shown = Some(item);
        self.phase = Phase::Cutting { g, since: now };
        // A boundary already reached takes over at once.
        if self.vt.at_safe_boundary() {
            self.begin_enter(g, now, false);
        }
    }

    pub(super) fn current_view(&self) -> View {
        let waiting = self.waiting.len() as u64;
        let mut view = match &self.shown {
            Some(item) => item.view(&self.session, waiting, self.overflowed.len() as u64),
            None => View {
                destination: screen::Cell::from_guest(""),
                typed: String::new(),
                count: 0,
                session: self.session.clone(),
                offer: OfferText::SessionOrProject,
                waiting,
                overflow: self.overflowed.len() as u64,
            },
        };
        view.typed = self.answer_line.clone();
        view
    }

    /// Decline the takeover at the cut: the held bytes are the guest's and go out
    /// first, in order, then the question is left to `access`.
    fn decline(&mut self, now: Instant) {
        // The cut could not produce a question: the tracker does not know the
        // terminal's state, or the question does not fit (R25).
        self.signal_declined_shown(now);
        for frame in std::mem::take(&mut self.held) {
            self.release(frame);
        }
        self.held_bytes = 0;
        self.drop_shown(now);
    }

    fn drop_shown(&mut self, now: Instant) {
        self.pre_enter_vt = None;
        self.enter_accepted_generation = None;
        self.handed_off = None;
        self.pending_enter_coverage = None;
        self.release_pending_redraw();
        self.invalidate_enter_frame();
        self.shown = None;
        self.screen = None;
        self.result = None;
        self.linger_started = false;
        self.status = Status::Asking;
        self.answer_line.clear();
        self.asked_position = None;
        self.phase = Phase::Idle {
            released_at: Some(now),
        };
    }

    /// The takeover's screen is ready: queue `Enter` and become `Entering`.
    ///
    /// The tracker is read **here**, after everything `Cutting` forwarded and after
    /// any `CAN`, so a mode the guest set while the stream was being cut is the one
    /// the prompt saves and restores. A state the tracker cannot know, or a question
    /// that no longer fits, declines — and a decline releases every held byte in
    /// order before the relay returns to `Idle` (R8, R10, R25).
    ///
    /// `Some(CancelledBeforeEnter(g))` when the shown question's coverage was
    /// already cut/excluded/answered before its Enter was written: the
    /// pre-forced-cut tracker is restored, the unsent takeover is removed, held
    /// bytes are released in order, and survivors are reconsidered.
    fn begin_enter(
        &mut self,
        g: u64,
        now: Instant,
        forced_cut: bool,
    ) -> Option<CancelledBeforeEnter> {
        let Some(modes) = self.vt.modes().restorable() else {
            self.decline(now);
            return None;
        };
        let view = self.current_view();
        let Some(laid) = screen::layout_with(&view, self.size, self.status) else {
            self.decline(now);
            return None;
        };
        // Only now, with the takeover certain to be queued, does a forced cut abandon
        // the guest's half sequence: the `CAN` that does it is in this frame. Doing it
        // before the decision left the tracker at ground while the real terminal was
        // still inside the sequence (M7/N3).
        let before_cut = self.vt.clone();
        self.pre_enter_vt = Some(before_cut.clone());
        self.enter_accepted_generation = None;
        if forced_cut {
            self.vt.cancelled();
        }
        // #915: stage the shown question's coverage as `Reserved(fg)` under the
        // live lock before the Enter frame is queued. If the covered attempts
        // were already cut/excluded/answered, cancel the unsent Enter (a typed
        // outcome, not a dropped confirmation) and restore the tracker.
        if !self.stage_shown_reserved() {
            self.vt = before_cut;
            return Some(self.cancel_before_enter(g, now));
        }
        self.pending_enter_coverage = self
            .shown
            .as_ref()
            .and_then(|item| item.projection.as_ref())
            .map(|projection| projection.coverage.clone());
        self.screen = Some(modes);
        let (bytes, _) = screen::enter(&modes, &laid, forced_cut, self.cpr_answers);
        // No hint here: one that fired while the takeover was wanted waits for the
        // question's outcome. Written now it would land on the main screen and be
        // restored under the answer; if the question is withdrawn unread, the leave's
        // confirmation sends it (see `claim_hint`).
        let validity = self
            .shown
            .as_ref()
            .map(|item| self.frame_validity(item))
            .unwrap_or_else(FrameValidity::new);
        self.enter_validity = Some(validity.clone());
        self.outbound
            .push_back(Outbound::Frame(OutputItem::Takeover {
                generation: g,
                step: Step::Enter {
                    screen: modes.screen,
                },
                bytes,
                validity,
            }));
        self.result = None;
        self.linger_started = false;
        self.status = Status::Asking;
        self.asked_position = if self.cpr_answers {
            Some(Position {
                row: (laid.input_row() + 1) as u16,
                col: laid.cursor_col() as u16,
            })
        } else {
            None
        };
        self.phase = Phase::Entering {
            g,
            queued_at: now,
            close: None,
        };
        None
    }

    /// A cut cancelled the question before its Enter was written: remove
    /// the unsent Enter/redraw/Leave/nudge for this generation, release held guest
    /// bytes in order, return to `Idle`, and reconsider survivors. Emits no
    /// `Declined` signal (a cut is not a decline).
    fn cancel_before_enter(&mut self, g: u64, now: Instant) -> CancelledBeforeEnter {
        if let Some((fg, _)) = self.pending_redraw.take()
            && let Some(owner) = &self.owner
            && let Some(item) = &self.shown
        {
            owner.release_redraw(item.op, fg);
        }
        self.pending_enter_coverage = None;
        self.handed_off = None;
        self.release_pending_redraw();
        self.invalidate_enter_frame();
        self.outbound.retain(|outbound| match outbound {
            Outbound::Frame(OutputItem::Takeover {
                generation,
                validity,
                ..
            }) => {
                if *generation == g {
                    validity.invalidate();
                    false
                } else {
                    true
                }
            }
            Outbound::Frame(OutputItem::Data(_)) | Outbound::Frame(OutputItem::Hint { .. }) => true,
            Outbound::Grant(_) => true,
            Outbound::Nudge => false,
        });
        // Restore the pre-forced-cut tracker before releasing held guest bytes, so
        // they advance the state the terminal actually has (the CAN was never
        // written).
        if let Some(vt) = self.pre_enter_vt.take() {
            self.vt = vt;
        }
        self.enter_accepted_generation = None;
        for frame in std::mem::take(&mut self.held) {
            self.release(frame);
        }
        self.held_bytes = 0;
        self.drop_shown(now);
        self.maybe_start(now);
        if matches!(self.phase, Phase::Idle { .. }) {
            self.emit_hint_if_due();
        }
        self.cancelled_before_enter = Some(CancelledBeforeEnter(g));
        CancelledBeforeEnter(g)
    }

    /// #915: the writer accepted this frame into its queue (delivery of
    /// the held send completed). From now on an Enter is in flight and waits for
    /// the real writer ack; a cut may only close it so exactly one Leave follows.
    pub(crate) fn frame_accepted(&mut self, generation: u64, step: Step) {
        if matches!(step, Step::Enter { .. })
            && matches!(self.phase, Phase::Entering { g,.. } if g == generation)
        {
            if let Some(owner) = &self.owner
                && let Some(item) = &self.shown
            {
                owner.enter_frame_accepted(item.op, item.fg);
            }
            self.enter_accepted_generation = Some(generation);
            self.pre_enter_vt = None;
        }
        if matches!(step, Step::Redraw)
            && self.phase.generation() == Some(generation)
            && let Some((fg, added)) = self.pending_redraw.take()
        {
            self.active_redraw_validity = None;
            if let Some(item) = &self.shown {
                if let Some(owner) = &self.owner {
                    owner.redraw_written(&item.entry_id, item.op, fg);
                }
                if let Some(handed) = self.handed_off.as_mut() {
                    for range in &added.name.ranges {
                        handed.coverage.name.union_interval(range.lo, range.hi);
                    }
                    for range in &added.other.ranges {
                        handed.coverage.other.union_interval(range.lo, range.hi);
                    }
                }
            }
        }
    }

    /// Take the typed cancellation outcome for the session loop, if any.
    pub(crate) fn take_cancelled_before_enter(&mut self) -> Option<CancelledBeforeEnter> {
        self.cancelled_before_enter.take()
    }

    /// Cancel an unaccepted Enter frame before it reaches the writer; an accepted
    /// Enter stays in flight and is closed only after its real writer ack.
    fn cancel_unsent_enter_or_close(&mut self, why: Close, g: u64, now: Instant) {
        if matches!(
                            self.phase,
                    Phase::Entering {
                        g: current,
                    close: None,
                    ..
         } if current == g
        ) && self.enter_accepted_generation != Some(g)
        {
            let _ = self.cancel_before_enter(g, now);
            return;
        }
        self.close_phase(why, g);
    }

    /// The writer wrote the one outstanding `Enter` or `Leave` of this generation.
    pub(crate) fn written(&mut self, generation: u64, now: Instant) {
        let Some(current) = self.phase.generation() else {
            return;
        };
        if current != generation {
            return;
        }
        match self.phase.clone() {
            Phase::Entering {
                g,
                queued_at,
                close,
            } => match close {
                None => {
                    // #915: the first-frame raw/offer agreement gate
                    // (`Reserved`→`Visible`) runs when the writer accepts the
                    // Enter frame. On mismatch the reservation is released and the
                    // question withdrawn with no `Shown`, no grant and no claim.
                    if !self.first_frame_ok(g) {
                        self.withdraw_first_frame(now);
                        return;
                    }
                    if let Some(item) = &self.shown
                        && let Some(owner) = &self.owner
                    {
                        owner.first_frame_written(item.op, item.fg);
                    }
                    self.pre_enter_vt = None;
                    self.enter_accepted_generation = Some(g);
                    if let Some(item) = &self.shown
                        && let Some(projection) = &item.projection
                    {
                        self.handed_off = Some(HandedOffQuestion {
                            question_id: item.question_id,
                            op: item.op,
                            view_gen: projection.view_gen,
                            coverage: self
                                .pending_enter_coverage
                                .clone()
                                .unwrap_or_else(|| projection.coverage.clone()),
                        });
                    }
                    self.pending_enter_coverage = None;
                    self.phase = Phase::Confirming {
                        g,
                        queued_at,
                        written_at: now,
                        close: None,
                    };
                }
                // Something closed the question while its enter was queued: the
                // leave follows the enter the writer just confirmed.
                Some(_) => self.queue_restore(g),
            },
            Phase::Restoring { .. } => {
                self.phase = Phase::Idle {
                    released_at: Some(now),
                };
                self.shown = None;
                self.screen = None;
                self.handed_off = None;
                self.pending_enter_coverage = None;
                self.emit_hint_if_due();
                self.maybe_start(now);
            }
            _ => {}
        }
    }

    /// #915: stage the shown question's coverage as `Reserved(fg)` under the live
    /// lock before the Enter frame is queued (affected only).
    fn stage_shown_reserved(&self) -> bool {
        let Some(owner) = &self.owner else {
            return true;
        };
        let Some((item, projection)) = self.shown_handoff() else {
            return true;
        };
        owner.stage_reserved(&item.entry_id, item.op, item.fg, &projection.coverage)
    }

    /// #915: the first-frame raw/offer agreement gate. Rechecks the
    /// question's witness against the raw row under the live lock; on agreement
    /// runs `frame_written` (`Reserved`→`Visible`).
    fn first_frame_ok(&self, g: u64) -> bool {
        let Some(owner) = &self.owner else {
            return true;
        };
        let Some((item, projection)) = self.shown_handoff() else {
            return true;
        };
        if self.phase.generation() != Some(g) {
            return true;
        }
        owner.first_frame(
            &item.entry_id,
            item.op,
            item.fg,
            projection.witness.as_ref(),
        )
    }

    /// #915: the first-frame gate rejected the question. The reservation was
    /// already released; emit `Declined`, restore the terminal, and hand nothing
    /// else out (no grant, no hint claim, no `Shown`).
    fn withdraw_first_frame(&mut self, now: Instant) {
        self.signal_declined_shown(now);
        if let Some(g) = self.phase.generation() {
            self.invalidate_enter_frame();
            self.pending_enter_coverage = None;
            self.handed_off = None;
            if let Some(vt) = self.pre_enter_vt.take() {
                self.vt = vt;
            }
            // No frame bytes for the rejected first frame: remove any unsent
            // Enter for this generation and restore through the normal Leave.
            self.outbound.retain(|outbound| {
                !matches!(
                outbound,
                Outbound::Frame(OutputItem::Takeover {
                               generation,
                step: Step::Enter {.. },
                           ..
                }) if *generation == g
                                   )
            });
            self.queue_restore(g);
        }
    }

    /// #915: withdraw the shown question without an answer/decline signal (Quiet
    /// retire or a stale answer). Releases the op's reservation, then closes.
    fn withdraw_shown(&mut self, now: Instant, item: Item) {
        if let Some(owner) = &self.owner
            && let Some(projection) = &item.projection
        {
            owner.withdraw_prompt(&item.entry_id, item.op, &projection.coverage);
        }
        match self.phase.clone() {
            Phase::Cutting { g, .. } => {
                // A cut before any Enter was queued: release held guest bytes in
                // order, send no CAN and no Leave, restore to Idle, and report the
                // typed cancellation for this generation to the session loop.
                if let Some(vt) = self.pre_enter_vt.take() {
                    self.vt = vt;
                }
                for frame in std::mem::take(&mut self.held) {
                    self.release(frame);
                }
                self.held_bytes = 0;
                self.drop_shown(now);
                self.cancelled_before_enter = Some(CancelledBeforeEnter(g));
                self.emit_hint_if_due();
                self.maybe_start(now);
            }
            Phase::Idle { .. } => {
                self.drop_shown(now);
            }
            _ => {
                if let Some(g) = self.phase.generation() {
                    self.cancel_unsent_enter_or_close(Close::Stale, g, now);
                }
            }
        }
    }

    /// The prompt's own grant settled (or its wait expired).
    pub(crate) fn granted(&mut self, generation: u64, grant: PromptGrant, now: Instant) {
        let Phase::Granting { g } = self.phase else {
            return;
        };
        if g != generation {
            return;
        }
        let destination = self.shown.as_ref().map(|item| item.destination.clone());
        let view = match grant {
            PromptGrant::Reached(result) => {
                if let Some(destination) = &destination
                    && matches!(result, crate::allowances::GrantResult::NextLaunch { .. })
                {
                    self.settling.push(destination.clone());
                }
                let scope = self.grant_scope.unwrap_or(AllowanceScope::Session);
                let report = result.report(&format!("session {}", self.session), scope);
                let mut view = ResultView {
                    sentence: report.text,
                    undo: None,
                    retry: true,
                };
                if let Some(destination) = &destination {
                    view.undo = undo_command(&result, destination, scope);
                }
                view
            }
            PromptGrant::AnsweredElsewhere => {
                let sentence = match &destination {
                    Some(destination) => format!(
                        "already answered elsewhere: {} (agent-vm access allowances)",
                        crate::config::escape_str(&destination.to_string())
                    ),
                    None => "already answered elsewhere (agent-vm access allowances)".to_owned(),
                };
                ResultView {
                    sentence,
                    undo: None,
                    retry: false,
                }
            }
        };
        self.result = Some(view);
        self.redraw_result();
        // From the moment the result is *queued*, the takeover has a deadline. The
        // pump moves it to the frame's acceptance (`frame_taken`); until then this
        // bound is what guarantees the takeover ends even if the frame never moves.
        self.phase = Phase::Lingering {
            g,
            until: Some(now + self.timings.result_linger),
        };
    }

    /// A grant that outlived its 40 s wait: say so and stop asking that destination.
    pub(crate) fn grant_unconfirmed(&mut self, generation: u64, now: Instant) {
        let Phase::Granting { g } = self.phase else {
            return;
        };
        if g != generation {
            return;
        }
        let view = ResultView {
            sentence: "the change was not confirmed; check `agent-vm access allowances`".to_owned(),
            undo: None,
            retry: false,
        };
        if let Some(destination) = self.shown.as_ref().map(|item| item.destination.clone()) {
            self.settle(destination);
        }
        self.result = Some(view);
        self.redraw_result();
        self.phase = Phase::Lingering { g, until: None };
        let _ = now;
    }

    /// Close the open question: queue `Leave`, then the held output, then a nudge.
    fn close(&mut self, why: Close) {
        let Some(g) = self.phase.generation() else {
            return;
        };
        self.close_phase(why, g);
    }

    fn close_phase(&mut self, why: Close, g: u64) {
        match self.phase.clone() {
            Phase::Entering {
                g: current,
                queued_at,
                close: None,
            } if current == g => {
                // The enter frame is queued but not written: the question waits for
                // its confirmation before the leave, so the writer keeps its order.
                self.phase = Phase::Entering {
                    g,
                    queued_at,
                    close: Some(why),
                };
            }
            Phase::Confirming {
                g: current,
                queued_at,
                written_at,
                close: None,
            } if current == g => {
                self.phase = Phase::Confirming {
                    g,
                    queued_at,
                    written_at,
                    close: Some(why),
                };
                self.queue_restore(g);
            }
            Phase::Asking { g: current, .. }
            | Phase::Granting { g: current }
            | Phase::Lingering { g: current, .. }
                if current == g =>
            {
                self.queue_restore(g);
            }
            _ => {}
        }
    }

    fn queue_restore(&mut self, g: u64) {
        if let Some(owner) = &self.owner
            && let Some(item) = &self.shown
        {
            owner.release_prompt_op(&item.entry_id, item.op);
        }
        self.release_pending_redraw();
        self.enter_validity = None;
        self.outbound.retain(|outbound| match outbound {
            Outbound::Frame(OutputItem::Takeover {
                step: Step::Redraw,
                validity,
                ..
            }) => {
                validity.invalidate();
                false
            }
            _ => true,
        });
        let Some(modes) = self.screen else {
            self.phase = Phase::Restoring { g };
            return;
        };
        let (leave, _) = screen::leave(&modes);
        self.outbound
            .push_back(Outbound::Frame(OutputItem::Takeover {
                generation: g,
                step: Step::Leave,
                bytes: leave,
                validity: FrameValidity::new(),
            }));
        for frame in std::mem::take(&mut self.held) {
            self.release(frame);
        }
        self.held_bytes = 0;
        if screen::nudges(modes.screen) {
            self.outbound.push_back(Outbound::Nudge);
        }
        self.result = None;
        self.linger_started = false;
        self.status = Status::Asking;
        self.asked_position = None;
        self.phase = Phase::Restoring { g };
    }

    /// The terminal was resized. A question that no longer fits is refused (R25); one
    /// that still fits is redrawn at the new size.
    pub(crate) fn resized(&mut self, size: Size, now: Instant) {
        self.size = size;
        if !self.phase.owns_terminal() {
            self.emit_hint_if_due();
            return;
        }
        let view = self.current_view();
        match screen::layout_with(&view, size, self.status) {
            Some(_) => self.redraw_current(),
            None => {
                // `Declined` only while the attempt is still unanswered. Host input
                // outranks a resize, so an Enter and a `SIGWINCH` can arrive in the
                // same turn; after an answer (`Granting`/`Lingering`) or a close
                // (`Restoring`) the attempt already has its disposition, and a second,
                // contradictory one would tell the coalescer both at once.
                if matches!(
                    self.phase,
                    Phase::Entering { .. } | Phase::Confirming { .. } | Phase::Asking { .. }
                ) {
                    self.signal_declined_shown(now);
                }
                self.close(Close::TooSmall);
            }
        }
    }

    /// Host input ended (terminal EOF/EIO, or the guest closed its input): an open
    /// question is refused and no further prompt is shown (R23).
    pub(crate) fn input_ended(&mut self, now: Instant) {
        self.input_open = false;
        self.waiting.clear();
        // One signal for both halves: an interrupted question and a queue that will
        // never be asked are the same loss of the terminal.
        self.signals.push(PromptSignal::InputEnded {
            observed_at: now.into_std(),
        });
        if self.phase.owns_terminal() {
            self.close(Close::InputEnded);
        }
    }

    /// The hint route for one line, cloned for the facade's cancel-safe wait.
    pub(crate) fn hint_handle(&self, kind: HintKind) -> Option<crate::refusal::feed::HintRelay> {
        self.hints[kind.index()].route.clone()
    }

    /// Give one route back to the epilogue. `detach` then says whether that line
    /// fired but never reached the writer, so the epilogue prints exactly that case.
    #[cfg(test)]
    pub(crate) fn take_hint(&mut self, kind: HintKind) -> Option<crate::refusal::feed::HintRelay> {
        self.hints[kind.index()].route.take()
    }

    /// Epilogue dispatch for one line: validate the typed slot/pending ticket
    /// state, detach the route, and return only a still-owed line exactly once.
    /// A delivered or claimed slot is terminal and returns nothing; a replacement
    /// generation names its own destination from the fence.
    pub(crate) fn abandon_hint(&mut self, kind: HintKind) -> Option<String> {
        let slot = &mut self.hints[kind.index()];
        if matches!(
            slot.state,
            HintSlotState::Delivered { .. } | HintSlotState::Claimed
        ) {
            slot.route.take();
            return None;
        }
        slot.route.take().and_then(|route| route.take_owed_line())
    }

    /// One of the session's lines fired and is owed to the relay (R26).
    /// One of the session's lines fired and is owed to the relay (R26), stamped
    /// with the ticket generation the fence armed. A stale generation
    /// (cut/cancelled/committed/claimed) is rejected and queues nothing; a
    /// replacement generation re-arms and drops any queued stale frame. The same
    /// generation is idempotent (the once-flag lives in the route's consumption).
    pub(crate) fn hint_fired(&mut self, kind: HintKind, generation: u64, now: Instant) {
        let state = self.hints[kind.index()].state;
        match state {
            HintSlotState::Delivered { .. } | HintSlotState::Claimed => return,
            HintSlotState::Armed { generation: g } | HintSlotState::Queued { generation: g }
                if g == generation =>
            {
                return;
            }
            _ => {}
        }
        // Consume this generation on the route; `false` means a newer generation
        // is already armed (or this one is stale), so queue nothing.
        let armed = self.hints[kind.index()]
            .route
            .as_ref()
            .is_none_or(|route| route.consume(generation));
        if !armed {
            return;
        }
        // A replacement generation re-arms: drop any queued stale frame first.
        self.outbound.retain(|outbound| {
            !matches!(
            outbound,
            Outbound::Frame(OutputItem::Hint { kind: queued,.. }) if *queued == kind
                               )
        });
        self.hints[kind.index()].state = HintSlotState::Armed { generation };
        self.emit_hint_if_due();
        let _ = now;
    }

    // ------------------------------------------------------------- deadlines ---

    pub(crate) fn deadline(&self) -> Option<Instant> {
        match &self.phase {
            Phase::Idle { released_at } if !self.waiting.is_empty() && self.input_open => {
                released_at.map(|at| at + self.timings.release_gap)
            }
            Phase::Cutting { since, .. } => Some(*since + self.timings.cut),
            Phase::Entering {
                queued_at,
                close: None,
                ..
            } => Some(*queued_at + self.timings.prompt_timeout),
            Phase::Confirming {
                queued_at,
                written_at,
                close: None,
                ..
            } => Some(
                (*written_at + self.timings.cpr_wait).min(*queued_at + self.timings.prompt_timeout),
            ),
            Phase::Asking { visible_at, .. } => Some(*visible_at + self.timings.prompt_timeout),
            // A `Lingering` whose result frame has not been accepted yet still has the
            // deadline `granted` set; one with none (defensively) fires now.
            Phase::Lingering { until, .. } => Some(until.unwrap_or_else(Instant::now)),
            // `Granting` is bounded by the session loop's slot; `Restoring` by the
            // writer's confirmation.
            _ => None,
        }
    }

    /// Perform exactly the transition [`Self::deadline`] named (I5).
    pub(crate) fn handle_deadline(&mut self, now: Instant) {
        match self.phase.clone() {
            Phase::Idle { released_at } => {
                if released_at.is_some_and(|at| now >= at + self.timings.release_gap) {
                    self.maybe_start(now);
                }
            }
            Phase::Cutting { g, since } => {
                if now >= since + self.timings.cut {
                    // `begin_enter` cancels the tracker only once the takeover is
                    // certain: a decline sends no `CAN`, so cancelling here would
                    // leave the tracker at ground while the terminal is still inside
                    // the guest's sequence (M7/N3). A cut-cancelled unsent Enter is
                    // the typed `CancelledBeforeEnter`.
                    let _ = self.begin_enter(g, now, true);
                }
            }
            Phase::Entering { close: None, .. } => {
                self.close(Close::TimedOut);
            }
            Phase::Confirming {
                close: None,
                written_at,
                queued_at,
                ..
            } => {
                if now >= queued_at + self.timings.prompt_timeout {
                    self.close(Close::TimedOut);
                } else if now >= written_at + self.timings.cpr_wait {
                    // No reply: visibility is the write plus one wait, and the
                    // session stops asking.
                    self.cpr_answers = false;
                    self.become_visible(now);
                }
            }
            Phase::Asking { visible_at, .. } => {
                if now >= visible_at + self.timings.prompt_timeout {
                    self.unanswered_in_a_row = self.unanswered_in_a_row.saturating_add(1);
                    self.close(Close::TimedOut);
                }
            }
            Phase::Lingering { g, until } if until.is_none_or(|until| now >= until) => {
                self.queue_restore(g);
            }
            _ => {}
        }
    }

    // -------------------------------------------------------------- outbound ---

    pub(crate) fn take_outbound_if(
        &mut self,
        ready: impl Fn(&Outbound) -> bool,
    ) -> Option<Outbound> {
        // A `Grant` is not a terminal byte: while its slot is occupied it must not
        // hold back the frames behind it (M6), so only grants may be skipped.
        let index = self.outbound.iter().position(ready).filter(|index| {
            self.outbound
                .iter()
                .take(*index)
                .all(|item| matches!(item, Outbound::Grant(_)))
        })?;
        let item = self.outbound.remove(index)?;
        Some(item)
    }

    /// Guest exited: refuse any open question and return every frame still owed, in
    /// wire order, plus any grant the user already asked for.
    ///
    /// A queued grant is the user's answer, and the session's end does not cancel it
    /// (R29: an authorised grant may finish after its prompt closed). Dropping it
    /// here lost an `s`/`p` the user had given (finding 17).
    pub(crate) fn finish(&mut self) -> (Vec<OutputItem>, Vec<GrantRequest>) {
        self.release_reservations();
        let open = self.phase.owns_terminal();
        let mut owed: Vec<OutputItem> = Vec::new();
        let mut grants: Vec<GrantRequest> = Vec::new();
        for outbound in std::mem::take(&mut self.outbound) {
            match outbound {
                // A queued line keeps its kind through the tail: the writer resolves
                // that kind's bytes and marks the line delivered once they are
                // written, so a line the drain wrote is not owed to stderr again.
                Outbound::Frame(frame) => owed.push(frame),
                Outbound::Grant(request) => grants.push(request),
                Outbound::Nudge => {}
            }
        }
        let leave_queued = owed.iter().any(|frame| {
            matches!(
                frame,
                OutputItem::Takeover {
                    step: Step::Leave,
                    ..
                }
            )
        });
        let enter_known = matches!(
            self.phase,
            Phase::Entering { .. }
                | Phase::Confirming { .. }
                | Phase::Asking { .. }
                | Phase::Granting { .. }
                | Phase::Lingering { .. }
        );
        if open
            && enter_known
            && !leave_queued
            && let Some(modes) = self.screen
        {
            let (bytes, _) = screen::leave(&modes);
            owed.push(OutputItem::Takeover {
                generation: self.phase.generation().unwrap_or(self.generation),
                step: Step::Leave,
                bytes,
                validity: FrameValidity::new(),
            });
        }
        for frame in std::mem::take(&mut self.held) {
            self.vt.advance(&frame);
            owed.push(OutputItem::Data(frame));
        }
        self.held_bytes = 0;
        self.shown = None;
        self.screen = None;
        self.phase = Phase::Idle { released_at: None };
        (owed, grants)
    }

    /// #915: release the shown and waiting questions' own reservations back to
    /// `Owed` (affected only), so the final carrier never sees a stranded
    /// `Staged` attempt at session end.
    fn release_reservations(&self) {
        let Some(owner) = &self.owner else {
            return;
        };
        if let Some(item) = &self.shown
            && let Some(projection) = &item.projection
        {
            owner.withdraw_prompt(&item.entry_id, item.op, &projection.coverage);
        }
        for item in &self.waiting {
            if let Some(projection) = &item.projection {
                owner.withdraw_prompt(&item.entry_id, item.op, &projection.coverage);
            }
        }
    }

    // ---------------------------------------------------------------- redraws ---

    /// Draw the whole question with the status it now shows.
    ///
    /// One layout for initial display, status changes and count changes: a
    /// status-only redraw computed its rows from `StopTyping`, so at narrow widths it
    /// wrote over the `d`/`n` key lines or left "ready" on a screen whose guard had
    /// restarted (M2/N2). Redrawing every row costs one frame and cannot disagree
    /// with itself. A question that no longer fits closes (R25) instead of being
    /// skipped, so a display transition is never marked shown without being drawn.
    fn redraw_status(&mut self, status: Status) -> bool {
        self.status = status;
        let view = self.current_view();
        let Some(laid) = screen::layout_with(&view, self.size, status) else {
            self.close(Close::TooSmall);
            return false;
        };
        let bytes = screen::redraw(&laid);
        self.queue_redraw(bytes);
        true
    }

    /// A newer redraw replaces an unsent one (§6.3, N4).
    fn queue_redraw(&mut self, bytes: Vec<u8>) {
        let generation = match self.phase.generation() {
            Some(generation) => generation,
            None => return,
        };
        let validity = self
            .shown
            .as_ref()
            .map(|item| self.frame_validity(item))
            .unwrap_or_else(FrameValidity::new);
        if let Some(old) = self.active_redraw_validity.replace(validity.clone()) {
            old.invalidate();
        }
        if let Some(Outbound::Frame(OutputItem::Takeover {
            step: Step::Redraw,
            bytes: queued,
            validity: queued_validity,
            ..
        })) = self.outbound.back_mut()
        {
            *queued = bytes;
            *queued_validity = validity;
            return;
        }
        self.outbound
            .push_back(Outbound::Frame(OutputItem::Takeover {
                generation,
                step: Step::Redraw,
                bytes,
                validity,
            }));
    }

    fn redraw_question(&mut self) {
        let view = self.current_view();
        let Some(laid) = screen::layout_with(&view, self.size, self.status) else {
            return;
        };
        let bytes = screen::redraw(&laid);
        self.queue_redraw(bytes);
    }

    /// Redraw whatever the question is showing: the result while it is up (R20),
    /// otherwise the question with the status it has (R17).
    fn redraw_current(&mut self) {
        if self.result.is_some() {
            self.redraw_result();
        } else {
            self.redraw_question();
        }
    }

    fn redraw_result(&mut self) {
        let Some(result) = self.result.clone() else {
            return;
        };
        // The result is laid out from the terminal's geometry alone: it replaced the
        // whole screen, so it must not depend on whether the question (with a grown
        // waiting count) still fits. Requiring that is what left `Lingering` with no
        // frame — and therefore no deadline and no way out (M1/C-F1).
        let bytes = screen::result_frame(self.size, &result);
        self.queue_redraw(bytes);
    }

    /// The pump handed **the result frame** to the writer. The 1.5 s the user reads
    /// it for starts at that acceptance, not before (R20, M1/N2). Any other frame
    /// leaves the bound `granted` already set.
    pub(crate) fn frame_taken(&mut self, now: Instant) {
        if let Phase::Lingering { g, .. } = self.phase
            && !self.linger_started
        {
            self.linger_started = true;
            self.phase = Phase::Lingering {
                g,
                until: Some(now + self.timings.result_linger),
            };
        }
    }
}

/// The command that undoes what a grant did (R20).
fn undo_command(
    result: &crate::allowances::GrantResult,
    destination: &Allowance,
    scope: AllowanceScope,
) -> Option<String> {
    let destination = crate::config::escape_str(&destination.to_string());
    match result {
        crate::allowances::GrantResult::Applied { .. } => Some(match scope {
            AllowanceScope::Session | AllowanceScope::All => {
                format!("Undo: agent-vm access revoke {destination} --session-only")
            }
            AllowanceScope::Project => format!("Undo: agent-vm access revoke {destination}"),
        }),
        crate::allowances::GrantResult::NextLaunch { .. } => Some(format!(
            "Undo: agent-vm access revoke {destination} --project"
        )),
        // The demoted result applied session scope only; the record was not written.
        crate::allowances::GrantResult::AppliedNotRecorded { .. } => Some(format!(
            "Undo: agent-vm access revoke {destination} --session-only"
        )),
        crate::allowances::GrantResult::QueuedForBoot { scope, .. } => Some(match scope {
            AllowanceScope::Session | AllowanceScope::All => {
                format!("Undo: agent-vm access revoke {destination} --session-only")
            }
            AllowanceScope::Project => format!("Undo: agent-vm access revoke {destination}"),
        }),
        crate::allowances::GrantResult::Refused { .. } => None,
    }
}

fn lane_count(lanes: &LaneSet) -> u64 {
    lanes
        .name
        .ranges
        .iter()
        .chain(lanes.other.ranges.iter())
        .map(|range| {
            range
                .hi
                .get()
                .saturating_sub(range.lo.get())
                .saturating_add(1)
        })
        .sum()
}

/// Ordinals in `new` but not in `old`, preserving lane classification. Bounded by
/// the retained attempt cap; never fills holes.
fn lane_difference(new: &LaneSet, old: &LaneSet) -> LaneSet {
    let mut out = LaneSet::default();
    let mut add_range = |range: &crate::refusal::announcement::OrdRange, name: bool| {
        let mut n = range.lo.get();
        while n <= range.hi.get() {
            let ordinal = crate::refusal::announcement::Ordinal(n);
            if !old.contains(ordinal) {
                if name {
                    out.name.union_interval(ordinal, ordinal);
                } else {
                    out.other.union_interval(ordinal, ordinal);
                }
            }
            n += 1;
        }
    };
    for range in &new.name.ranges {
        add_range(range, true);
    }
    for range in &new.other.ranges {
        add_range(range, false);
    }
    out
}

#[cfg(test)]
mod tests;
