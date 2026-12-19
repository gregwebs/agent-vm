//! The in-terminal access prompt (`agent-vm#501` slice 3, reach A): eligibility,
//! the refusal baseline, the candidate rule, the grant task and the hint route.
//!
//! When a direct command resolved to `DirectIo::Pty` meets a network refusal, the
//! launcher asks about it in that same terminal: the guest's output is held (never
//! paused), host input goes to the question, and one deliberate key answers it. The
//! contract is [`crate::access_prompt::relay`] + `screen`; this module is what
//! `direct_pty` holds, and it owns everything that is not a byte sequence or a
//! phase:
//!
//! * **eligibility** (R2): the setting, `TERM`, and stdout being the *same*
//!   terminal as stdin, so `-t` with a redirected stdout never draws a prompt into a
//!   file;
//! * **the baseline** (R6): the per-entry count from the subscription's own
//!   snapshot, so only refusals that grow after subscribing prompt;
//! * **the candidate rule** (R4, R5, R7): `grantable_destination`, not answered,
//!   and the offer the grant path's own derivation gives;
//! * **the grant** (R19): [`crate::allowances::LiveAllowances::grant_unless_answered`],
//!   spawned and bounded, never cancelled;
//! * **the hint** (R26): the session's one-time line is routed to the relay's writer
//!   while this prompt owns the terminal.
//!
//! Reach A only: no `attach_with` launch, streaming path or catalog tool reaches
//! here, and nothing in this module can change what those forward.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::allowances::{AllowanceScope, FenceOutcome, LiveAllowances, fence_affected_handoff};
use crate::env_flag::{self, FlagValue};
use crate::refusal::announcement::{
    AnswerCommitOutcome, AnswerKind, ColdPromptState, DeclinedReason, DestinationReceiptKind,
    FrameGen, FrameTag, LaneSet, OpGen, Ordinal, Surface, ViewGen,
};
use crate::refusal::feed::{Hint, HintRelay, LiveRefusals};
use crate::refusal::{SessionId, Update};

/// The setting that turns the prompt off (R3).
pub(crate) const SETTING: &str = "AGENT_VM_NO_ACCESS_PROMPT";

/// The terminal geometry the prompt lays out against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Size {
    pub(crate) rows: u16,
    pub(crate) cols: u16,
}

pub(crate) mod guard;
pub(crate) mod input;
pub(crate) mod relay;
pub(crate) mod screen;
#[cfg(test)]
mod tmux_oracle;
pub(crate) mod vt;

#[cfg(test)]
pub(crate) mod prompt_test_gates {
    use crate::test_fixtures::gates::{SyncGate, SyncRegistry, arm_sync, hit_sync};
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        AnswerBeforeCommit,
        AnswerAfterCommit,
    }

    static GATES: SyncRegistry<Point> = Mutex::new(Vec::new());

    thread_local! {
        static TARGET: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub(crate) fn thread_target() -> String {
        format!("{:?}", std::thread::current().id())
    }

    pub(crate) fn arm(point: Point) -> Arc<SyncGate> {
        arm_sync(&GATES, point, Some(&thread_target()))
    }

    /// A worker thread spawned by the arming test carries its target.
    pub(crate) fn set_thread_target(target: String) {
        TARGET.with(|slot| *slot.borrow_mut() = Some(target));
    }

    pub(crate) fn hit(point: Point) {
        let target = TARGET
            .with(|slot| slot.borrow().clone())
            .unwrap_or_else(thread_target);
        hit_sync(&GATES, point, Some(&target));
    }
}

/// What the prompt needs from the session's live state. Built by
/// [`crate::session_control::LiveSession::prompt_feed`].
pub(crate) struct Feed {
    pub(crate) refusals: Arc<LiveRefusals>,
    pub(crate) allowances: Arc<LiveAllowances>,
    pub(crate) session: SessionId,
    /// ADR-0064's once-per-session line.
    pub(crate) hint: Arc<Hint>,
    /// The macOS-notifications-off line, which rides the same seam (#501 slice 4
    /// R6). Its own `Hint`, because answering a question claims the refusal line
    /// only.
    pub(crate) notifications_off: Arc<Hint>,
    /// Where the prompt's sequenced signals go, when this launch started a
    /// notifier (B1–B3). `None` is every launch that must not notify.
    pub(crate) signals: Option<crate::notify::SignalSink>,
}

/// The owner hooks the relay calls synchronously for affected (projected)
/// handoff/answer/withdrawal and cold-ledger receipts (#915).
///
/// Everything here runs under the live lock (and, for the answer fence, the
/// allowances state lock first) and never holds either across I/O/await. `None`
/// keeps the standalone relay unit tests on the byte-identical legacy path.
#[derive(Clone)]
pub(crate) struct Owner {
    pub(crate) refusals: Arc<LiveRefusals>,
    pub(crate) allowances: Arc<LiveAllowances>,
}

impl Owner {
    pub(crate) fn new(feed: &Feed) -> Self {
        Self {
            refusals: Arc::clone(&feed.refusals),
            allowances: Arc::clone(&feed.allowances),
        }
    }

    /// Draw the next Prompt op/frame generation for a new question (only when
    /// projection is active; otherwise sentinel zero).
    pub(crate) fn alloc_question(&self) -> (OpGen, FrameGen) {
        self.refusals.with_live(|session| {
            session.book_mut().map_or((OpGen(0), FrameGen(0)), |book| {
                (
                    book.next_op_gen(Surface::Prompt),
                    book.next_frame_gen(Surface::Prompt),
                )
            })
        })
    }

    /// Stage the shown question's coverage as `Reserved(fg)`. `false` means the
    /// coverage was already cut/excluded/answered (caller declines).
    pub(crate) fn stage_reserved(
        &self,
        row: &String,
        op: OpGen,
        fg: FrameGen,
        coverage: &LaneSet,
    ) -> bool {
        self.refusals.with_live(|session| {
            let Some(book) = session.book_mut() else {
                return true;
            };
            if book.has_reserved_frame(Surface::Prompt, op, fg) {
                return true;
            }
            if book.reserve_queued(Surface::Prompt, op, fg) {
                return true;
            }
            matches!(
                book.stage(Surface::Prompt, row, op, coverage, FrameTag::Reserved(fg),),
                crate::refusal::announcement::StageOutcome::Staged
            )
        })
    }

    /// The writer accepted the Enter frame into its queue: mark it past the
    /// pre-Enter ignore cancel boundary in the Book without promoting `Reserved`
    /// to `Visible` (the write ack's first-frame gate still owns that).
    pub(crate) fn enter_frame_accepted(&self, op: OpGen, fg: FrameGen) {
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.mark_enter_accepted(Surface::Prompt, op, fg);
            }
        });
    }

    /// Promote an already-reserved Prompt frame to `Visible` for a legacy
    /// question that has no projection gate to call [`Self::first_frame`].
    pub(crate) fn first_frame_written(&self, op: OpGen, fg: FrameGen) {
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.frame_written(Surface::Prompt, op, fg);
            }
        });
    }

    /// The first-frame raw/offer agreement gate: under the live lock,
    /// recheck the question's witness against the raw row (O(1) `by_id`); on
    /// agreement run `frame_written` (Reserved→Visible), else `release_frame`.
    /// `true` means the frame may proceed.
    pub(crate) fn first_frame(
        &self,
        row: &str,
        op: OpGen,
        fg: FrameGen,
        witness: Option<&crate::egress_policy::Allowance>,
    ) -> bool {
        self.refusals.with_live(|session| {
            let agreed = session.raw_offer_agrees(row, witness);
            let Some(book) = session.book_mut() else {
                return true;
            };
            if agreed && book.has_reserved_frame(Surface::Prompt, op, fg) {
                let written = book.frame_written(Surface::Prompt, op, fg);
                written > 0
            } else {
                book.release_frame(Surface::Prompt, op, fg);
                false
            }
        })
    }

    /// The authoritative-answer fence plus cut-vs-answer linearization
    /// (allowances state -> live lock). No raw/offer recheck happens here; that
    /// gate is first-frame only.
    pub(crate) fn commit_answer(
        &self,
        row: &String,
        op: OpGen,
        coverage: &LaneSet,
        scope: AllowanceScope,
        kind: AnswerKind,
        destinations: &[crate::egress_policy::Allowance],
    ) -> AnswerCommitOutcome {
        match fence_affected_handoff(&self.allowances, &self.refusals, destinations, |session| {
            let outcome = session
                .book_mut()
                .map_or(AnswerCommitOutcome::Committed, |book| {
                    book.commit_answer(Surface::Prompt, row, op, coverage, scope, kind)
                });
            if matches!(outcome, AnswerCommitOutcome::Committed)
                && let Some(book) = session.book_mut()
            {
                book.settle_answer_cross_surface(
                    Surface::Desktop,
                    row,
                    coverage,
                    Some(op),
                    scope,
                    kind,
                );
            }
            outcome
        }) {
            FenceOutcome::Answered => {
                // Authoritative answer/grant won before this affected handoff:
                // mark covered Prompt/Desktop attempts AlreadyAnswered and never
                // stage/post/grant again.
                self.refusals.with_live(|session| {
                    let ranges = coverage.ord_ranges();
                    if let Some(book) = session.book_mut() {
                        book.mark_already_answered(row, &ranges);
                    }
                    let ledger = session.cold_ledger_mut(Surface::Prompt);
                    ledger.record_answer(
                        row,
                        &ranges,
                        Some(op),
                        AllowanceScope::Session,
                        AnswerKind::AlreadyAnswered,
                        destinations.first().cloned(),
                    );
                    if let Some(destination) = destinations.first() {
                        ledger.record_destination(
                            DestinationReceiptKind::AlreadyAnswered,
                            destination.clone(),
                        );
                    }
                });
                AnswerCommitOutcome::AlreadyCommitted
            }
            FenceOutcome::Committed(outcome) => outcome,
        }
    }

    /// Prompt-only withdrawal: `Withdrawn` on the covered Prompt attempts, with
    /// the Desktop covered wait promoted to `Immediate` fallback. No
    /// answer/never/grant/hint claim is emitted by the owner.
    pub(crate) fn withdraw_prompt(&self, row: &String, op: OpGen, coverage: &LaneSet) {
        let ranges = coverage.ord_ranges();
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.withdraw_prompt(row, op, coverage);
            }
            // Record the exact Prompt-only withdrawal receipt; desktop debt is
            // untouched (its covered pending wait is promoted by the owner).
            session
                .cold_ledger_mut(Surface::Prompt)
                .record_withdrawn(row, &ranges);
            let _ = session.refresh_affected_presentation(
                Surface::Prompt,
                row,
                std::time::Instant::now(),
                crate::notify::coalesce::CUT_BACKSTOP,
            );
        });
    }

    /// Prompt pre-Enter ignore cancel: covered Prompt staged attempts become
    /// `Excluded { Ignore }` (never `Withdrawn`/`Owed`) and floor-aware release
    /// returns unnamed survivors to `Owed`. No withdrawal receipt is recorded.
    pub(crate) fn release_ignored_prompt(&self, row: &str, op: OpGen, coverage: &LaneSet) {
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.release_ignored_prompt(row, op, coverage);
            }
            let _ = session.refresh_affected_presentation(
                Surface::Prompt,
                row,
                std::time::Instant::now(),
                crate::notify::coalesce::CUT_BACKSTOP,
            );
        });
    }

    /// Release a closing Prompt op without withdrawal receipts: ignore-pending
    /// named attempts become `Excluded { Ignore }`, unnamed survivors `Owed`.
    pub(crate) fn release_prompt_op(&self, row: &str, op: OpGen) {
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.release_op(Surface::Prompt, op);
            }
            let _ = session.refresh_affected_presentation(
                Surface::Prompt,
                row,
                std::time::Instant::now(),
                crate::notify::coalesce::CUT_BACKSTOP,
            );
        });
    }

    /// Whether every Prompt attempt staged by `op` on `row` is named by the
    /// ignore floor/pending flag or already `Excluded { Ignore }`.
    pub(crate) fn prompt_op_solely_ignored(&self, row: &str, op: OpGen) -> bool {
        self.refusals.with_live(|session| {
            session
                .book()
                .is_some_and(|book| book.prompt_op_solely_ignored(row, op))
        })
    }

    /// Remaining unnamed staged coverage for one Prompt op, for mixed-question
    /// recomposition.
    pub(crate) fn prompt_op_remaining_coverage(&self, row: &str, op: OpGen) -> Option<LaneSet> {
        self.refusals.with_live(|session| {
            session
                .book()
                .and_then(|book| book.prompt_op_remaining_coverage(row, op))
        })
    }

    /// Stage the added coverage of a visible/queued redraw as `Reserved(fg)` and
    /// release any previous pending redraw reservation.
    pub(crate) fn stage_pending_redraw(
        &self,
        row: &String,
        op: OpGen,
        added: &LaneSet,
        previous: Option<(FrameGen, LaneSet)>,
    ) -> Option<FrameGen> {
        self.refusals.with_live(|session| {
            let book = session.book_mut()?;
            if let Some((old_fg, old_added)) = previous {
                book.release_frame(Surface::Prompt, op, old_fg);
                let _ = old_added;
            }
            if added.is_empty() {
                return None;
            }
            let fg = book.next_frame_gen(Surface::Prompt);
            book.stage_redraw(Surface::Prompt, row, op, fg, added);
            Some(fg)
        })
    }

    /// Accept a redraw frame (`Reserved(fg)` -> `Visible`) for only its added
    /// coverage; returns the ordinals it made visible.
    pub(crate) fn redraw_written(&self, row: &String, op: OpGen, fg: FrameGen) {
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.frame_written(Surface::Prompt, op, fg);
            }
            let _ = row;
        });
    }

    /// Release only a pending redraw reservation (returns its new attempts to
    /// `Owed`; never touches already `Visible` attempts).
    pub(crate) fn release_redraw(&self, op: OpGen, fg: FrameGen) {
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.release_frame(Surface::Prompt, op, fg);
            }
        });
    }

    /// Record one exact answer receipt under the live lock.
    pub(crate) fn record_answer(
        &self,
        id: &String,
        coverage: &LaneSet,
        op: Option<OpGen>,
        scope: AllowanceScope,
        kind: AnswerKind,
        destination: Option<crate::egress_policy::Allowance>,
    ) {
        let ranges = coverage.ord_ranges();
        self.refusals.with_live(|session| {
            session.cold_ledger_mut(Surface::Prompt).record_answer(
                id,
                &ranges,
                op,
                scope,
                kind,
                destination,
            );
            let _ = session.refresh_affected_presentation(
                Surface::Prompt,
                id,
                std::time::Instant::now(),
                crate::notify::coalesce::CUT_BACKSTOP,
            );
        });
    }

    /// Record one exact decline receipt under the live lock.
    pub(crate) fn record_declined(
        &self,
        id: &String,
        coverage: &LaneSet,
        op: Option<OpGen>,
        reason: DeclinedReason,
    ) {
        let ranges = coverage.ord_ranges();
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                book.decline_coverage(Surface::Prompt, id, coverage, reason);
            }
            session
                .cold_ledger_mut(Surface::Prompt)
                .record_declined(id, &ranges, op, reason);
            let _ = session.refresh_affected_presentation(
                Surface::Prompt,
                id,
                std::time::Instant::now(),
                crate::notify::coalesce::CUT_BACKSTOP,
            );
        });
    }

    /// Record one deduped destination receipt under the live lock.
    pub(crate) fn record_destination(
        &self,
        kind: DestinationReceiptKind,
        destination: crate::egress_policy::Allowance,
    ) {
        self.refusals.with_live(|session| {
            session
                .cold_ledger_mut(Surface::Prompt)
                .record_destination(kind, destination);
        });
    }

    /// Queue a typed incomplete notice once per session under the live lock.
    pub(crate) fn note_incomplete(&self, reason: crate::refusal::announcement::IncompleteReason) {
        self.refusals.with_live(|session| {
            session.note_incomplete(reason);
        });
    }

    /// Exact imported question identity for a legacy item activated into Book:
    /// the cold ledger carries the question's op/view_gen/coverage, and Book
    /// already owns the matching Staged state.
    pub(crate) fn imported_question(&self, row: &str, op: OpGen) -> Option<(ViewGen, LaneSet)> {
        self.refusals.with_live(|session| {
            if !session.projection_active() {
                return None;
            }
            let prompt = session.cold_ledger(Surface::Prompt).prompt.as_ref()?;
            prompt
                .questions
                .iter()
                .find(|question| question.row == row && question.op == op)
                .map(|question| (question.view_gen, question.coverage.clone()))
        })
    }

    /// Record the full shown+waiting prompt queue state under the live lock.
    /// The sparse fixed-declaration overlay refreshes only for rows whose queue
    /// disposition actually changed, so a lag/snapshot fold of unchanged state
    /// never performs a read-time derivation.
    pub(crate) fn record_prompt_state(&self, state: &ColdPromptState) {
        self.refusals.with_live(|session| {
            // Fixed-declaration rows derive their sparse overlay from exact
            // question occupancy; on an active Book the presentation is owned by
            // admission/cut/receipt seams (staging a question must not turn its
            // Presented row into Quiet and withdraw it).
            let fixed = !session.projection_active();
            let mut changed_ids: Vec<String> = Vec::new();
            let ledger = session.cold_ledger_mut(Surface::Prompt);
            if let Some(prompt) = &mut ledger.prompt {
                crate::refusal::announcement::counters::LEDGER_STATE_UPDATES.bump();
                let old_questions = prompt.questions.clone();
                prompt.questions = state.questions.clone();
                prompt.suppressed = state.suppressed.clone();
                prompt.settling = state.settling.clone();
                prompt.overflowed = state.overflowed.clone();
                prompt.input_open = state.input_open;
                prompt.cpr_answers = state.cpr_answers;
                if fixed && old_questions != prompt.questions {
                    let new_questions = &prompt.questions;
                    for question in old_questions.iter().chain(new_questions.iter()) {
                        let in_old = old_questions.contains(question);
                        let in_new = new_questions.contains(question);
                        if in_old != in_new && !changed_ids.contains(&question.row) {
                            changed_ids.push(question.row.clone());
                        }
                    }
                }
            }
            let now = std::time::Instant::now();
            for id in changed_ids {
                let _ = session.refresh_affected_presentation(
                    Surface::Prompt,
                    &id,
                    now,
                    crate::notify::coalesce::CUT_BACKSTOP,
                );
            }
        });
    }
}

/// An eligible PTY launch's prompt source (R2).
pub(crate) struct Source {
    feed: Feed,
    #[cfg(test)]
    route_hints: bool,
}

/// Read the setting once at the launch boundary and return the one warning a typo
/// deserves.
///
/// This is deliberately separate from eligibility: R3 requires the warning whether
/// or not the launch could ever draw a prompt (a catalog tool, `-T`, a redirected
/// stdout), so the caller reads it before it knows which I/O mode it has.
pub(crate) fn read_setting() -> (FlagValue, Option<String>) {
    let value = env_flag::read(SETTING);
    let warning = warning_for(&value);
    (value, warning)
}

/// Whether this launch may show the prompt at all (R2).
///
/// The same decision [`Source::for_pty_launch`] makes, exposed so the launch can
/// also choose the notifier's prompt trigger: a question that will never be asked
/// must not hold a banner back for the prompt's grace (B8).
pub(crate) fn can_prompt(setting: &FlagValue) -> bool {
    eligible(&Facts::measure(setting.clone())).is_ok()
}

impl Source {
    /// A source over an already-built feed. Production goes through
    /// [`Source::for_pty_launch`]; the full-loop tests build the feed themselves, so
    /// they can keep the `LiveRefusals` and inject a refusal after subscribing.
    #[cfg(test)]
    pub(crate) fn from_feed(feed: Feed) -> Self {
        Self {
            feed,
            route_hints: false,
        }
    }

    /// Test seam: route both hint lines to the PTY relay even without a tty.
    #[cfg(test)]
    pub(crate) fn with_routed_hints(mut self) -> Self {
        self.route_hints = true;
        self
    }

    /// Subscribe to this session's feeds and start idle. `timings` exists so a test
    /// can shrink every wait; production passes [`relay::Timings::default`].
    pub(crate) fn start(self, size: Size, timings: relay::Timings) -> Prompt {
        #[cfg(test)]
        if self.route_hints {
            return Prompt::start_with_routes(self.feed, size, timings);
        }
        Prompt::start(self.feed, size, timings)
    }

    /// The source, when this PTY launch may prompt. `setting` is the value
    /// [`read_setting`] already read at the launch boundary (R3: read once).
    pub(crate) fn for_pty_launch(feed: Option<Feed>, setting: FlagValue) -> Option<Self> {
        let eligible = can_prompt(&setting);
        feed.filter(|_| eligible).map(|feed| Self {
            feed,
            #[cfg(test)]
            route_hints: false,
        })
    }
}

/// The R3 warning: one launch notice naming the variable and the accepted values.
///
/// Returned whether or not the launch is otherwise eligible (N4): a typo must not be
/// hidden by `TERM=dumb`.
pub(crate) fn warning_for(setting: &FlagValue) -> Option<String> {
    setting.unrecognized().map(|value| {
        format!(
            "==> {SETTING}={} is not one of 1/true/yes/on or 0/false/no/off; the in-terminal prompt stays on",
            crate::config::escape_str(value)
        )
    })
}

/// Every fact eligibility reads, measured once.
pub(crate) struct Facts {
    setting: FlagValue,
    term: Option<String>,
    stdout_is_terminal: bool,
    same_terminal: bool,
}

impl Facts {
    fn measure(setting: FlagValue) -> Self {
        Self {
            setting,
            term: std::env::var("TERM").ok(),
            stdout_is_terminal: std::io::IsTerminal::is_terminal(&std::io::stdout()),
            same_terminal: same_terminal(),
        }
    }
}

/// Why this launch cannot prompt. Named so a debug log says which of R2's clauses
/// failed rather than only that one did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ineligible {
    SettingOff,
    NoTerm,
    DumbTerm,
    StdoutNotTerminal,
    DifferentTerminals,
}

/// R2's decision, as a pure function of the measured facts.
pub(crate) fn eligible(facts: &Facts) -> Result<(), Ineligible> {
    if facts.setting == FlagValue::On {
        return Err(Ineligible::SettingOff);
    }
    match facts.term.as_deref() {
        Some("") | None => return Err(Ineligible::NoTerm),
        Some("dumb") => return Err(Ineligible::DumbTerm),
        Some(_) => {}
    }
    if !facts.stdout_is_terminal {
        return Err(Ineligible::StdoutNotTerminal);
    }
    if !facts.same_terminal {
        return Err(Ineligible::DifferentTerminals);
    }
    Ok(())
}

/// Whether stdout is the **same** terminal as stdin, by `st_rdev`.
///
/// `-t` may resolve to a PTY with stdout redirected to a file; drawing a prompt
/// there would put launcher bytes in that file (R2).
fn same_terminal() -> bool {
    // SAFETY: `fstat` only writes into the two `stat` values, both of which are live
    // locals of the right type, and each names a descriptor this process owns.
    unsafe {
        let mut input: libc::stat = std::mem::zeroed();
        let mut output: libc::stat = std::mem::zeroed();
        if libc::fstat(libc::STDIN_FILENO, &mut input) != 0 {
            return false;
        }
        if libc::fstat(libc::STDOUT_FILENO, &mut output) != 0 {
            return false;
        }
        input.st_dev == output.st_dev && input.st_rdev == output.st_rdev
    }
}

/// What one refusal amounts to for the prompt (§7.2's `candidate`).
///
/// Four outcomes rather than `Option`: "this session already answered it" is a real
/// answer and must not be reported as "the prompt could not ask" (B3), so the two
/// reach the notifier as different signals.
pub(crate) enum CandidateOutcome {
    Offer(relay::Candidate),
    /// R4: `agent-vm access allow <ID>` would refuse it.
    NotGrantable,
    /// R5: this session already granted the destination.
    AlreadyAnswered(crate::egress_policy::Allowance),
    /// R7: the grant path offers nothing here (a host proxy is in use).
    Unofferable,
}

/// One refusal worth asking about (§7.2's `candidate`).
fn candidate_for(
    entry: &crate::refusal::RefusalEntry,
    allowances: &LiveAllowances,
) -> CandidateOutcome {
    // R4: exactly what `agent-vm access allow <ID>` would accept.
    let Ok(destination) = crate::allowances::grantable_destination(entry) else {
        return CandidateOutcome::NotGrantable;
    };
    // R5: never re-ask what this session already answered.
    if allowances.answered(&destination) {
        return CandidateOutcome::AlreadyAnswered(destination);
    }
    // R5/R7: the same derivation a grant uses; a host proxy in use offers nothing.
    let Ok(offer) = allowances.offer(&destination) else {
        return CandidateOutcome::Unofferable;
    };
    let port = match &entry.key.destination {
        crate::refusal::Destination::Address { port, .. }
        | crate::refusal::Destination::Host { port, .. } => *port,
        crate::refusal::Destination::DnsName { .. } => None,
    };
    CandidateOutcome::Offer(relay::Candidate {
        entry_id: entry.id.clone(),
        // Already escaped to printable ASCII by the table that renders it (R24:
        // the prompt names the destination exactly as `access` does).
        cell: screen::Cell::from_table(entry.destination_cell()),
        count: entry.count,
        offer,
        port,
        destination,
        projection: None,
    })
}

/// One affected (projected) row's candidate derivation (#915).
///
/// The presentation already carries the witness/raw [`OfferAuthority`]; only an
/// `actionable` destination whose `LiveAllowances::offer` succeeds may prompt.
/// Every mismatch — witness grantable while raw rejects (forward), raw grantable
/// while only the witness survives (reverse), or capped — is `NotGrantable`
/// (Prompt declines, no question).
fn candidate_for_presented(
    presented: &crate::refusal::announcement::PresentedRow,
    view_gen: ViewGen,
    coverage: LaneSet,
    allowances: &LiveAllowances,
) -> CandidateOutcome {
    let Some(destination) = &presented.authority.actionable else {
        return CandidateOutcome::NotGrantable;
    };
    if allowances.answered(destination) {
        return CandidateOutcome::AlreadyAnswered(destination.clone());
    }
    let Ok(offer) = allowances.offer(destination) else {
        return CandidateOutcome::Unofferable;
    };
    let port = match &presented.row.key.destination {
        crate::refusal::Destination::Address { port, .. }
        | crate::refusal::Destination::Host { port, .. } => *port,
        crate::refusal::Destination::DnsName { .. } => None,
    };
    CandidateOutcome::Offer(relay::Candidate {
        entry_id: presented.row.id.clone(),
        cell: screen::Cell::from_table(presented.row.destination_cell()),
        count: presented.row.count,
        offer,
        port,
        destination: destination.clone(),
        projection: Some(relay::Projection {
            view_gen,
            coverage,
            witness: presented.authority.witness.clone(),
            wait: crate::refusal::announcement::WaitDisposition::Immediate,
        }),
    })
}

/// The outcome of one spawned grant.
pub(crate) enum GrantOutcome {
    Settled(crate::allowances::PromptGrant),
    /// The 40 s wait expired; the task was left running (never aborted).
    Unconfirmed,
    /// The task panicked or was cancelled by runtime shutdown.
    Lost(String),
}

pub(crate) struct GrantDone {
    pub(crate) generation: u64,
    pub(crate) outcome: GrantOutcome,
}

/// One feed event, one per loop turn.
#[allow(clippy::large_enum_variant)] // one event per turn; boxing would allocate per turn
pub(crate) enum FeedEvent {
    Answered(Result<String, broadcast::error::RecvError>),
    #[allow(dead_code)]
    Refusal(Result<Update, broadcast::error::RecvError>),
    Hint {
        kind: relay::HintKind,
        generation: u64,
    },
    /// A typed announcement event (cut/withdraw/affected update) or lag: the
    /// prompt reconciles its live question against the owner's sparse overlay.
    Presentation,
    /// One ordered typed announcement event carried for exact replay.
    Announcement(crate::refusal::announcement::PublishedEvent),
    /// The replacement snapshot cutoff at its exact `rev`/`epoch`/`pub_seq`.
    Reconcile(crate::refusal::announcement::TypedSnapshot),
    /// The typed reader lagged; normal uninterrupted recovery resnapshots.
    AnnouncementLagged(u64),
}

/// The prompt a PTY session owns. Every method is synchronous except
/// [`Prompt::next_feed_event`].
pub(crate) struct Prompt {
    relay: relay::Relay,
    feed: Feed,
    answers: broadcast::Receiver<String>,
    /// Ordered typed announcements reader: every raw update, cut and
    /// withdrawal arrives here in `pub_seq` order for exact replay/reconcile.
    announcements: crate::refusal::announcement::Reader,
    announcements_open: bool,
    /// R6: entry id → count, from the subscription's own snapshot.
    baseline: HashMap<String, u64>,
    /// Last exact projected view generation consumed per affected row, so a
    /// rebased retry (display count resets while admitted ordinals advance) is
    /// never suppressed by the legacy cumulative-count baseline.
    presented_views: HashMap<String, ViewGen>,
    /// Highest applied `(view_gen, cuts_epoch)` per affected row, so replay and
    /// snapshot reconciliation never reapply older presentations.
    applied_versions: HashMap<String, (ViewGen, crate::refusal::announcement::Epoch)>,
    /// Last typed reader position consumed by this prompt, for move-only
    /// `ReaderProgress` capture.
    reader_rev: crate::refusal::announcement::Revision,
    reader_pub_seq: crate::refusal::announcement::PubSeq,
    /// A feed half that reported `Closed` cannot happen while the session's `Arc`s
    /// live, but a closed receiver would be ready for ever and spin the loop, so a
    /// closed half is parked instead.
    answers_open: bool,
    /// The refusal hint's wait is generation-aware: the relay's route
    /// parks once delivered/claimed and re-opens for a replacement generation, so
    /// no flag is needed. The notifications-off line is still a once-flag.
    notifications_off_open: bool,
    /// Where the relay's sequenced signals go (B1–B3).
    signals: Option<crate::notify::SignalSink>,
}

impl Prompt {
    /// Subscribe, redirect both hints, baseline the snapshot and start idle.
    pub(crate) fn start(feed: Feed, size: Size, timings: relay::Timings) -> Self {
        Self::build(feed, size, timings, stderr_is_stdout_terminal())
    }

    /// The same, with both hint routes taken as if stderr were this terminal.
    ///
    /// `cargo test` has no terminal on stdout and stderr, so [`Prompt::start`] cannot
    /// route a hint there. The hint seam's delivery — which line the writer writes
    /// and whether the eplogue still owes it — is only reachable with a route.
    #[cfg(test)]
    pub(crate) fn start_with_routes(feed: Feed, size: Size, timings: relay::Timings) -> Self {
        Self::build(feed, size, timings, true)
    }

    fn build(feed: Feed, size: Size, timings: relay::Timings, route_hints: bool) -> Self {
        let (typed_read, announcements) = feed
            .refusals
            .subscribe_announcements(Surface::Prompt, crate::refusal::announcement::Start::First);
        let snapshot = typed_read.snapshot.raw.clone();
        // The announced counts, for the same reason the signals below use them: a
        // row that is all ignored has announced nothing, and baselining its full
        // count would let a later announced attempt look already announced.
        let baseline = snapshot
            .entries
            .iter()
            .map(|entry| (entry.id.clone(), entry.announced_count()))
            .collect();
        let initial_versions: HashMap<String, (ViewGen, crate::refusal::announcement::Epoch)> =
            typed_read.snapshot.surfaces[Surface::Prompt.index()]
                .rows
                .iter()
                .map(|(id, entry)| (id.clone(), (entry.view_gen, entry.cuts_epoch)))
                .collect();
        let answers = feed.allowances.subscribe_answers();
        // Both lines are routed only when stderr is the same terminal the prompt
        // draws on; elsewhere today's stderr line is already right.
        let (hint, notifications_off) = if route_hints {
            (
                Some(feed.hint.redirect()),
                Some(feed.notifications_off.redirect()),
            )
        } else {
            (None, None)
        };
        let signals = feed.signals.clone();
        let owner = Owner::new(&feed);
        let mut prompt = Self {
            relay: relay::Relay::new_with_owner(
                feed.session.as_str().to_owned(),
                size,
                timings,
                hint,
                notifications_off,
                Some(owner),
            ),
            feed,
            answers,
            announcements,
            announcements_open: true,
            baseline,
            presented_views: HashMap::new(),
            applied_versions: initial_versions,
            reader_rev: typed_read.snapshot.rev,
            reader_pub_seq: typed_read.snapshot.pub_seq,
            answers_open: true,
            notifications_off_open: true,
            signals,
        };
        // R6/B1: the snapshot is the baseline, so a refusal that existed before this
        // subscription (a retry of an older entry) can never become a question — or
        // a banner. Every entry is named, not only the ones the prompt can see.
        //
        // An entry with nothing announced is not named at all (ADR-0088): there is
        // no announced count to baseline, and `Baselined { count: 0 }` would tell
        // the notifier a zero was seen.
        let now = Instant::now();
        for entry in &snapshot.entries {
            let announced = entry.announced_count();
            if announced > 0 {
                prompt.relay.baseline(&entry.id, announced, now);
            }
        }
        prompt
    }

    /// Whether a prompt takeover frame is still queued for the writer.
    #[cfg(test)]
    pub(crate) fn has_queued_takeover(&self) -> bool {
        self.relay.has_queued_takeover()
    }

    /// Test seam driving the production relay withdrawal path.
    #[cfg(test)]
    pub(crate) fn retire_for_test(&mut self, entry_id: &str, now: Instant) {
        self.relay.retire(entry_id, now);
        self.record_cold();
    }

    /// Test access to the relay phase name (asking/restoring/granting/...).
    #[cfg(test)]
    pub(crate) fn phase_name_for_test(&self) -> &'static str {
        self.relay.phase_name()
    }

    /// Test access to the prompt's live refusals handle.
    #[cfg(test)]
    pub(crate) fn feed_refusals(&self) -> Arc<LiveRefusals> {
        Arc::clone(&self.feed.refusals)
    }

    /// Reconcile the relay's live questions against the owner's exact sparse
    /// presentation under the live lock (never a latest-by-ID read adapter; read only
    /// the rows the relay already holds). A Quiet/Incomplete row retires its question
    /// with no offer/post; a Presented change recomposes the question with its exact
    /// coverage/witness. Used before pump/deadline/input/finish and on typed cuts.
    pub(crate) fn reconcile(&mut self, now: Instant) {
        let ids = self.relay.active_ids();
        if ids.is_empty() {
            return;
        }
        let mut entries: Vec<(String, Option<crate::refusal::announcement::PresentedEntry>)> =
            Vec::new();
        self.feed.refusals.with_live(|session| {
            for id in &ids {
                entries.push((
                    id.clone(),
                    session.surface_presentation(Surface::Prompt, id).cloned(),
                ));
            }
        });
        let mut changed = false;
        for (id, entry) in entries {
            let Some(presented_entry) = entry else {
                // Activated cold question on a legacy row: adopt the imported
                // identity from the cold ledger so later handoff/answer commits
                // against the Book state instead of restaging it.
                if let Some((op, destination)) = self.relay.unadopted_item(&id) {
                    let owner = Owner::new(&self.feed);
                    if let Some((view_gen, coverage)) = owner.imported_question(&id, op)
                        && self.relay.adopt_imported_projection(
                            &id,
                            view_gen,
                            coverage,
                            destination,
                        )
                    {
                        changed = true;
                    }
                }
                continue;
            };
            use crate::refusal::announcement::RowPresentation;
            match &presented_entry.presentation {
                RowPresentation::Presented(presented) => {
                    let view_gen = presented_entry.view_gen;
                    if self
                        .relay
                        .item_view_gen(&id)
                        .is_some_and(|current| current == view_gen)
                    {
                        continue;
                    }
                    match candidate_for_presented(
                        presented,
                        view_gen,
                        presented_entry.coverage.clone(),
                        &self.feed.allowances,
                    ) {
                        CandidateOutcome::Offer(candidate) => {
                            if self.relay.reconcile_affected(
                                &id,
                                candidate,
                                view_gen,
                                presented_entry.coverage.clone(),
                                now,
                            ) {
                                changed = true;
                            }
                        }
                        CandidateOutcome::AlreadyAnswered(destination) => {
                            let count = presented.row.count;
                            self.relay.already_answered(&id, count, &destination, now);
                            changed = true;
                        }
                        CandidateOutcome::NotGrantable | CandidateOutcome::Unofferable => {
                            if self.relay.has_handed_off(&id) {
                                // Already handed off to the writer: a later raw
                                // drift is not a second raw-agreement gate; the
                                // visible question stays answerable and submit
                                // renders its refusal result.
                                continue;
                            }
                            // A capped row is not asked; withdraw the question.
                            self.relay.retire(&id, now);
                            changed = true;
                        }
                    }
                }
                RowPresentation::Quiet { id, reason, .. } => {
                    if *reason == crate::refusal::announcement::QuietReason::Ignored {
                        self.relay.ignore_quiet(id, now);
                    } else {
                        self.relay.retire(id, now);
                    }
                    changed = true;
                }
                RowPresentation::Incomplete { id, reason, .. } => {
                    self.relay.retire(id, now);
                    Owner::new(&self.feed).note_incomplete(*reason);
                    changed = true;
                }
                RowPresentation::Legacy(_) => {}
            }
        }
        if changed {
            self.record_cold();
        }
    }

    /// Apply one exact carried presentation for the Prompt surface (from a live
    /// lookup or a typed `PublishedEvent`/snapshot), guarded by its
    /// `(view_gen, cuts_epoch)` so replay and reconciliation never regress.
    fn apply_exact_presentation(
        &mut self,
        presented_entry: &crate::refusal::announcement::PresentedEntry,
        now: Instant,
    ) -> bool {
        use crate::refusal::announcement::RowPresentation;
        let id = match &presented_entry.presentation {
            RowPresentation::Presented(presented) => presented.row.id.clone(),
            RowPresentation::Quiet { id, .. } => id.clone(),
            RowPresentation::Incomplete { id, .. } => id.clone(),
            RowPresentation::Legacy(_) => return false,
        };
        let version = (presented_entry.view_gen, presented_entry.cuts_epoch);
        if self
            .applied_versions
            .get(&id)
            .is_some_and(|applied| version <= *applied)
        {
            return false;
        }
        self.applied_versions.insert(id.clone(), version);
        match &presented_entry.presentation {
            RowPresentation::Presented(presented) => {
                let count = presented.row.count;
                let view_gen = presented_entry.view_gen;
                self.presented_views
                    .insert(presented.row.id.clone(), view_gen);
                match candidate_for_presented(
                    presented,
                    presented_entry.view_gen,
                    presented_entry.coverage.clone(),
                    &self.feed.allowances,
                ) {
                    CandidateOutcome::Offer(candidate) => self.relay.offer(candidate, now),
                    CandidateOutcome::AlreadyAnswered(destination) => {
                        Owner::new(&self.feed).record_destination(
                            DestinationReceiptKind::AlreadyAnswered,
                            destination.clone(),
                        );
                        self.relay
                            .already_answered(&presented.row.id, count, &destination, now);
                    }
                    CandidateOutcome::NotGrantable | CandidateOutcome::Unofferable => {
                        Owner::new(&self.feed).record_declined(
                            &presented.row.id,
                            &presented_entry.coverage,
                            None,
                            DeclinedReason::NotGrantable,
                        );
                        self.relay.cannot_offer(&presented.row.id, count, now);
                    }
                }
            }
            RowPresentation::Quiet { id, reason, .. } => {
                self.presented_views.remove(id);
                if *reason == crate::refusal::announcement::QuietReason::Ignored {
                    self.relay.ignore_quiet(id, now);
                } else {
                    self.relay.retire(id, now);
                }
            }
            RowPresentation::Incomplete { id, reason, .. } => {
                self.presented_views.remove(id);
                self.relay.retire(id, now);
                Owner::new(&self.feed).note_incomplete(*reason);
            }
            RowPresentation::Legacy(_) => {}
        }
        self.record_cold();
        true
    }

    /// Apply one carried `RowChange` to the Prompt's exact question state (only
    /// the Prompt surface), folding it through the same presentation path.
    fn apply_row_change(&mut self, change: crate::refusal::announcement::RowChange, now: Instant) {
        if change.surface != Surface::Prompt {
            return;
        }
        let id = change.id.clone();
        let raw_count = self
            .feed
            .refusals
            .with_live(|session| session.raw_entry_by_id(&id).map(|entry| entry.count));
        if let Some(count) = raw_count {
            self.observe_count(&id, count);
        }
        let entry = crate::refusal::announcement::PresentedEntry {
            presentation: change.presentation,
            view_gen: change.view_gen,
            cuts_epoch: change.epoch,
            coverage: change.coverage,
            provenance: change.provenance,
        };
        self.apply_exact_presentation(&entry, now);
    }

    fn observe_count(&self, id: &str, count: u64) {
        let observed_id = id.to_owned();
        self.feed.refusals.with_live(|session| {
            session
                .cold_ledger_mut(Surface::Prompt)
                .observe(&observed_id, Ordinal(count));
        });
    }

    /// Consume one ordered `PublishedEvent` through the Prompt's normal exact
    /// presentation path. `Update.affected` changes are applied in order and the
    /// raw row is folded only when it has no affected change on this surface.
    fn handle_announcement(
        &mut self,
        event: crate::refusal::announcement::PublishedEvent,
        now: Instant,
    ) {
        use crate::refusal::announcement::{EventPayload, Revision};
        let rev = match &event.payload {
            EventPayload::Update { raw, .. } => raw.rev,
            EventPayload::CutBatch { rev, .. } => rev.get(),
            EventPayload::Withdraw { rev, .. } => rev.get(),
            EventPayload::IgnoreBatch { rev, .. } => rev.get(),
        };
        self.reader_rev = self.reader_rev.max(Revision(rev));
        self.reader_pub_seq = self.reader_pub_seq.max(event.pub_seq);
        match event.payload {
            EventPayload::Update { raw, affected } => {
                let mut affected_ids = std::collections::HashSet::new();
                for change in affected {
                    if change.surface == Surface::Prompt {
                        affected_ids.insert(change.id.clone());
                    }
                    self.apply_row_change(change, now);
                }
                if let Some(entry) = raw.entry.as_deref()
                    && !affected_ids.contains(&entry.id)
                {
                    self.consider(entry, now);
                }
            }
            EventPayload::CutBatch { changes, .. } => {
                for change in changes {
                    self.apply_row_change(change, now);
                }
                self.reconcile(now);
            }
            EventPayload::Withdraw {
                surface, changes, ..
            } => {
                if surface == Surface::Prompt {
                    for change in changes {
                        self.apply_row_change(change, now);
                    }
                    self.reconcile(now);
                }
            }
            EventPayload::IgnoreBatch { changes, .. } => {
                for change in changes {
                    self.apply_row_change(change, now);
                }
                self.reconcile(now);
            }
        }
    }

    /// Reconcile a replacement snapshot at its own `rev`/`epoch`/`pub_seq`:
    /// fold only sparse Prompt presentations newer than what replay applied.
    fn apply_snapshot_reconcile(
        &mut self,
        snapshot: &crate::refusal::announcement::TypedSnapshot,
        now: Instant,
    ) {
        self.reader_rev = snapshot.rev;
        self.reader_pub_seq = snapshot.pub_seq;
        let mut rows: Vec<(String, crate::refusal::announcement::PresentedEntry)> = snapshot
            .surfaces[Surface::Prompt.index()]
        .rows
        .iter()
        .map(|(id, entry)| (id.clone(), entry.clone()))
        .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (_id, entry) in rows {
            self.apply_exact_presentation(&entry, now);
        }
    }

    /// Normal uninterrupted lag recovery: fold the fresh snapshot as the new
    /// baseline and consume its exact presentations, without any incomplete
    /// notice (a repaired lag is complete).
    fn recover_from_snapshot(
        &mut self,
        snapshot: &crate::refusal::announcement::TypedSnapshot,
        now: Instant,
    ) {
        self.reader_rev = snapshot.rev;
        self.reader_pub_seq = snapshot.pub_seq;
        for entry in &snapshot.raw.entries {
            self.consider(entry, now);
        }
        let mut rows: Vec<(String, crate::refusal::announcement::PresentedEntry)> = snapshot
            .surfaces[Surface::Prompt.index()]
        .rows
        .iter()
        .map(|(id, entry)| (id.clone(), entry.clone()))
        .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (_id, entry) in rows {
            self.apply_exact_presentation(&entry, now);
        }
        self.baseline = snapshot
            .raw
            .entries
            .iter()
            .filter(|entry| entry.announced_count() > 0)
            .map(|entry| (entry.id.clone(), entry.announced_count()))
            .collect();
    }

    /// Capture this Prompt's move-only replacement progress at its consumed
    /// checkpoint and owner-bound surface.
    #[allow(dead_code)]
    pub(crate) fn reader_progress(&self) -> crate::refusal::announcement::ReaderProgress {
        let checkpoint = crate::refusal::announcement::ReaderCheckpoint {
            rev: self.reader_rev,
            pub_seq: self.reader_pub_seq,
        };
        self.feed.refusals.progress_at(Surface::Prompt, checkpoint)
    }

    /// Controlled replacement of the Prompt's typed announcement reader. Intact
    /// unread events become an ordered replay followed by snapshot reconciliation;
    /// actual lag returns typed `UnreadUpdatesLost` and a fresh complete reader.
    #[allow(dead_code)]
    pub(crate) fn replace_reader(
        &mut self,
        progress: crate::refusal::announcement::ReaderProgress,
    ) -> crate::refusal::announcement::ConsumerReplacement {
        let old = std::mem::take(&mut self.announcements);
        match self.feed.refusals.replace_reader(progress, old) {
            crate::refusal::announcement::ReplacementOutcome::Complete { snapshot, reader } => {
                self.announcements = reader;
                self.announcements_open = true;
                crate::refusal::announcement::ConsumerReplacement::Complete { snapshot }
            }
            crate::refusal::announcement::ReplacementOutcome::Incomplete {
                snapshot,
                reader,
                reason,
            } => {
                self.announcements = reader;
                self.announcements_open = true;
                crate::refusal::announcement::ConsumerReplacement::Incomplete { snapshot, reason }
            }
        }
    }

    /// Fold one refusal in: baseline it, or ask about it.
    ///
    /// The entry is taken as [`crate::refusal::RefusalEntry::as_announced`] sees it,
    /// so an ignored attempt never advances the watermark, never offers a question
    /// and never creates one (ADR-0088): the counts this seam compares, queues and
    /// signals are all announced counts.
    fn consider(&mut self, entry: &crate::refusal::RefusalEntry, now: Instant) {
        // #915: record the observed admitted ordinal under the live lock. The
        // raw row count is the admitted ordinal; observation is never
        // baseline and never discharge.
        let observed_id = entry.id.clone();
        let observed_ordinal = Ordinal(entry.count);
        self.feed.refusals.with_live(|session| {
            session
                .cold_ledger_mut(Surface::Prompt)
                .observe(&observed_id, observed_ordinal);
        });

        // #915: consume the exact presentation. A `Legacy` (absent)
        // row takes the raw path byte-for-byte; `Presented` uses witness facts and
        // offer authority; `Quiet` withdraws with no offer/post; `Incomplete`
        // offers/posts nothing (its once notice is).
        let presentation = self.feed.refusals.with_live(|session| {
            session
                .surface_presentation(Surface::Prompt, &entry.id)
                .cloned()
        });
        if let Some(presented_entry) = &presentation {
            self.apply_exact_presentation(presented_entry, now);
            return;
        }

        // Legacy raw path, byte-identical.
        let entry = entry.as_announced();
        let entry = entry.as_ref();
        let previous = self.baseline.get(&entry.id).copied().unwrap_or(0);
        if entry.count <= previous {
            return;
        }
        self.baseline.insert(entry.id.clone(), entry.count);
        match candidate_for(entry, &self.feed.allowances) {
            CandidateOutcome::Offer(candidate) => self.relay.offer(candidate, now),
            // R5: this session already answered the destination, so the attempt is
            // disposed of as an answer (B3).
            CandidateOutcome::AlreadyAnswered(destination) => {
                self.relay
                    .already_answered(&entry.id, entry.count, &destination, now);
            }
            // R4/R7: nothing can be granted here, so nothing is asked.
            CandidateOutcome::NotGrantable | CandidateOutcome::Unofferable => {
                self.relay.cannot_offer(&entry.id, entry.count, now);
            }
        }
        self.record_cold();
    }

    /// Mirror the relay's full shown+waiting prompt state into the owner's cold
    /// ledger under the live lock (#915).
    fn record_cold(&mut self) {
        let state = self.relay.cold_prompt_state();
        Owner::new(&self.feed).record_prompt_state(&state);
    }

    /// Hand every signal the relay emitted since the last call to the notifier.
    ///
    /// The vector is **always** taken: a launch with no notifier (macOS opt-out,
    /// Linux, SSH, root, a missing helper) would otherwise keep every transition of
    /// the whole session, and the prompt never reads them again. The send is
    /// non-blocking (R12), so no prompt frame waits on a helper.
    pub(crate) fn drain_signals(&mut self) {
        let signals = self.relay.drain_signals();
        let Some(sink) = self.signals.clone() else {
            return;
        };
        for signal in signals {
            sink.signal(signal);
        }
    }

    /// Re-check every destination the relay still holds against the session's own
    /// answer set, closing only those actually answered.
    fn recheck_answers(&mut self, now: Instant) {
        for destination in self.relay.pending_destinations() {
            if self.feed.allowances.answered(&destination) {
                self.relay.answered(&destination, now);
            }
        }
    }
    /// The generation of the takeover in progress (0 when idle): a lost grant task
    /// is reported against it.
    pub(crate) fn generation(&self) -> u64 {
        self.relay.generation()
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.relay.deadline()
    }

    pub(crate) fn handle_deadline(&mut self, now: Instant) {
        self.reconcile(now);
        self.relay.handle_deadline(now);
        self.record_cold();
        self.trace_phase();
    }

    /// Cancel-safe: answers, then refusals, then the hint, each of which consumes
    /// nothing when the future is dropped. Polled at the lowest priority.
    pub(crate) async fn next_feed_event(&mut self) -> FeedEvent {
        // The hint handles are cloned from the relay so the four waits borrow
        // disjoint things: a `select!` over `self` twice would not compile, and none
        // of these receivers consumes anything when its future is dropped.
        let refusal_hint = self.relay.hint_handle(relay::HintKind::Refusal);
        let notifications_off = self.relay.hint_handle(relay::HintKind::NotificationsOff);
        tokio::select! {
            biased;
            answer = recv_or_park(self.answers_open, &mut self.answers) => FeedEvent::Answered(answer),
        announcement = reader_or_park(self.announcements_open, &mut self.announcements) => {
        match announcement {
        crate::refusal::announcement::ReaderNext::Event(event) => {
        FeedEvent::Announcement(event)
           }
        crate::refusal::announcement::ReaderNext::Reconcile(snapshot) => {
        FeedEvent::Reconcile(snapshot)
           }
        crate::refusal::announcement::ReaderNext::Lagged(skipped) => {
        FeedEvent::AnnouncementLagged(skipped)
           }
        crate::refusal::announcement::ReaderNext::Closed => {
        self.announcements_open = false;
        FeedEvent::Presentation
           }
           }
           }
        generation = wait_for_hint(refusal_hint) => FeedEvent::Hint {
        kind: relay::HintKind::Refusal,
                       generation,
        },
        generation = wait_for_hint(if self.notifications_off_open { notifications_off } else { None }) => {
        FeedEvent::Hint {
        kind: relay::HintKind::NotificationsOff,
                       generation,
           }
            }
        }
    }

    /// Fold one feed event in.
    pub(crate) fn handle_feed(&mut self, event: FeedEvent, now: Instant) {
        match event {
            FeedEvent::Answered(Ok(destination)) => {
                if let Ok(destination) = crate::egress_policy::Allowance::parse(&destination) {
                    self.relay.answered(&destination, now);
                } else {
                    // An answer this build cannot spell is one it cannot name: re-check
                    // the answer set instead of assuming every question was answered.
                    self.recheck_answers(now);
                }
                self.record_cold();
                self.trace_phase();
            }
            FeedEvent::Answered(Err(error)) => {
                if matches!(error, broadcast::error::RecvError::Closed) {
                    self.answers_open = false;
                }
                // Lagged or closed: the wakeup list is incomplete, so re-check each
                // open destination against the handler's own `answered()`. Closing a
                // question on a guess would tell the user it was answered when it was
                // not (finding 18).
                self.recheck_answers(now);
                self.record_cold();
                self.trace_phase();
            }
            FeedEvent::Refusal(Ok(update)) => {
                if let Some(entry) = update.entry.as_deref() {
                    self.consider(entry, now);
                }
                self.trace_phase();
            }
            FeedEvent::Refusal(Err(_error)) => {
                // R6's lag rule: compare a fresh snapshot with the baseline, then the
                // snapshot becomes the baseline.
                let snapshot = self.feed.refusals.snapshot();
                for entry in &snapshot.entries {
                    self.consider(entry, now);
                }
                self.baseline = snapshot
                    .entries
                    .iter()
                    .filter(|entry| entry.announced_count() > 0)
                    .map(|entry| (entry.id.clone(), entry.announced_count()))
                    .collect();
                self.trace_phase();
            }
            FeedEvent::Announcement(event) => {
                self.handle_announcement(event, now);
                self.trace_phase();
            }
            FeedEvent::Reconcile(snapshot) => {
                self.apply_snapshot_reconcile(&snapshot, now);
                self.trace_phase();
            }
            FeedEvent::AnnouncementLagged(skipped) => {
                let _ = skipped;
                let snapshot = self.feed.refusals.snapshot_typed_for(Surface::Prompt);
                self.recover_from_snapshot(&snapshot, now);
                self.trace_phase();
            }
            FeedEvent::Hint { kind, generation } => {
                if kind == relay::HintKind::NotificationsOff {
                    self.notifications_off_open = false;
                }
                self.relay.hint_fired(kind, generation, now);
            }
            FeedEvent::Presentation => {
                self.reconcile(now);
                self.trace_phase();
            }
        }
    }

    /// Visibility was decided: the loop must flush the terminal's input and report
    /// the reader's read-start counter before any further input is classified.
    pub(crate) fn wants_input_flush(&self) -> bool {
        self.relay.wants_input_flush()
    }

    pub(crate) fn input_flushed(&mut self, epoch: u64, now: Instant) {
        self.relay.input_flushed(epoch, now);
        self.record_cold();
        self.trace_phase();
    }

    /// Spawn the conditional grant, bounded by the socket's own mutation timeout.
    /// The task is never aborted: a grant the user authorized may finish after its
    /// prompt closed (R29).
    pub(crate) fn start_grant(
        &self,
        request: relay::GrantRequest,
    ) -> tokio::task::JoinHandle<GrantDone> {
        let allowances = Arc::clone(&self.feed.allowances);
        let refusals = Arc::clone(&self.feed.refusals);
        let generation = self.relay.generation();
        let now_ms = crate::refusal::feed::now_ms();
        tokio::spawn(async move {
            let task = tokio::spawn(async move {
                allowances
                    .grant_unless_answered(&refusals, &request.entry_id, request.scope, now_ms)
                    .await
            });
            let outcome = match tokio::time::timeout(PROMPT_GRANT_WAIT, task).await {
                Ok(Ok(grant)) => GrantOutcome::Settled(grant),
                Ok(Err(error)) => GrantOutcome::Lost(format!("{error}")),
                Err(_) => GrantOutcome::Unconfirmed,
            };
            GrantDone {
                generation,
                outcome,
            }
        })
    }

    pub(crate) fn guest_output(&mut self, bytes: Vec<u8>, now: Instant) {
        self.reconcile(now);
        self.relay.guest_output(bytes, now);
        self.trace_phase();
    }

    pub(crate) fn may_receive_guest_output(&self) -> bool {
        self.relay.may_receive_guest_output()
    }

    pub(crate) fn wants_host_input(&self) -> bool {
        self.relay.wants_host_input()
    }

    pub(crate) fn host_input(
        &mut self,
        chunk: relay::HostChunk,
        now: Instant,
    ) -> relay::InputRoute {
        self.reconcile(now);
        let route = self.relay.host_input(chunk, now);
        self.record_cold();
        self.trace_phase();
        route
    }

    pub(crate) fn take_outbound_if(
        &mut self,
        ready: impl Fn(&relay::Outbound) -> bool,
    ) -> Option<relay::Outbound> {
        self.relay.take_outbound_if(ready)
    }

    /// The hint route for one line, for the pump's delivery wrapper: the relay
    /// validates the ticket generation and marks the line written when the writer
    /// accepts its frame (M9).
    pub(crate) fn hint_route(&self, kind: relay::HintKind) -> Option<HintRelay> {
        self.relay.hint_route(kind)
    }

    /// The pump handed one outbound item to the writer. Only a result frame cares:
    /// its 1.5 s starts now (R20).
    pub(crate) fn frame_taken(&mut self, now: Instant) {
        self.relay.frame_taken(now);
    }

    pub(crate) fn written(&mut self, generation: u64, now: Instant) {
        self.relay.written(generation, now);
        self.record_cold();
        self.trace_phase();
    }

    /// The writer accepted this prompt frame into its queue (its held delivery
    /// completed); an accepted Enter stays in flight and waits for the real ack.
    pub(crate) fn frame_accepted(&mut self, generation: u64, step: relay::Step) {
        self.relay.frame_accepted(generation, step);
        self.record_cold();
    }

    /// The typed cancellation outcome for the session loop, if a
    /// cut/exclusion/answer removed an unsent Enter.
    pub(crate) fn take_cancelled_before_enter(&mut self) -> Option<relay::CancelledBeforeEnter> {
        self.relay.take_cancelled_before_enter()
    }

    pub(crate) fn granted(&mut self, done: GrantDone, now: Instant) {
        match done.outcome {
            GrantOutcome::Settled(grant) => self.relay.granted(done.generation, grant, now),
            GrantOutcome::Unconfirmed => self.relay.grant_unconfirmed(done.generation, now),
            GrantOutcome::Lost(reason) => {
                tracing::debug!(
                    target: "agent_vm::access_prompt",
                    generation = done.generation,
                    reason,
                    "the prompt's grant task ended without a result"
                );
                self.relay.grant_unconfirmed(done.generation, now);
            }
        }
        self.trace_phase();
    }

    pub(crate) fn resized(&mut self, size: Size, now: Instant) {
        self.reconcile(now);
        self.relay.resized(size, now);
        self.record_cold();
        self.trace_phase();
    }

    pub(crate) fn input_ended(&mut self, now: Instant) {
        self.reconcile(now);
        self.relay.input_ended(now);
        self.record_cold();
        self.trace_phase();
    }

    /// Guest exited: refuse any open question and return the owed frames in wire
    /// order.
    pub(crate) fn finish(&mut self, now: Instant) -> Vec<relay::OutputItem> {
        self.reconcile(now);
        let (owed, grants) = self.relay.finish();
        // A grant the user already answered is not cancelled by the session ending:
        // its task keeps running, and a project record it writes late is stated by
        // R29. The handle is dropped; the task is detached on purpose.
        for request in grants {
            drop(self.start_grant(request));
        }
        self.record_cold();
        self.trace_phase();
        owed
    }

    /// Every end, from the epilogue: hand on any signal the loop has not drained,
    /// detach both hint routes and return the lines still owed to stderr (at most
    /// two, one per kind). Writes nothing itself. Validates the retained typed
    /// pending ticket/question state at dispatch, so a stale generation names
    /// nothing, a replacement names only the current ticket, and a delivered or
    /// claimed line is never repeated.
    pub(crate) fn abandon(&mut self) -> Vec<String> {
        self.drain_signals();
        let mut owed = Vec::new();
        for kind in relay::HintKind::ALL {
            if let Some(line) = self.relay.abandon_hint(kind) {
                owed.push(line);
            }
        }
        owed
    }

    fn trace_phase(&self) {
        tracing::debug!(
            target: "agent_vm::access_prompt",
            phase = self.relay.phase_name(),
            generation = self.relay.generation(),
            held_bytes = self.relay.held_bytes(),
            waiting = self.relay.waiting_len(),
            "access prompt"
        );
    }
}

/// One feed half's next event, parked while that half is closed.
async fn recv_or_park<T: Clone>(
    open: bool,
    receiver: &mut broadcast::Receiver<T>,
) -> Result<T, broadcast::error::RecvError> {
    if open {
        receiver.recv().await
    } else {
        std::future::pending().await
    }
}

/// One typed announcement reader's next item, parked while closed.
async fn reader_or_park(
    open: bool,
    reader: &mut crate::refusal::announcement::Reader,
) -> crate::refusal::announcement::ReaderNext {
    if open {
        reader.next().await
    } else {
        std::future::pending().await
    }
}

async fn wait_for_hint(hint: Option<crate::refusal::feed::HintRelay>) -> u64 {
    match hint {
        Some(hint) => hint.fired().await,
        None => std::future::pending().await,
    }
}

/// Whether stderr is the **same** terminal as stdout.
///
/// That is the condition for routing the hint through the relay's writer: a hint on
/// a different terminal (or a file) must go where it went before, or the user would
/// look at the wrong screen for it.
fn stderr_is_stdout_terminal() -> bool {
    if !std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        return false;
    }
    // SAFETY: `fstat` only writes into the two `stat` values, both live locals of
    // the right type, and each names a descriptor this process owns.
    unsafe {
        let mut error: libc::stat = std::mem::zeroed();
        let mut output: libc::stat = std::mem::zeroed();
        if libc::fstat(libc::STDERR_FILENO, &mut error) != 0 {
            return false;
        }
        if libc::fstat(libc::STDOUT_FILENO, &mut output) != 0 {
            return false;
        }
        error.st_dev == output.st_dev && error.st_rdev == output.st_rdev
    }
}

/// How long a spawned grant may take before the prompt calls it unconfirmed: the
/// socket's own mutation bound, named once.
pub(crate) const PROMPT_GRANT_WAIT: Duration = crate::session_control::MUTATION_TIMEOUT;

#[cfg(test)]
mod tests;
