//! The launch gate for pending content pins (#736 phase 5).
//!
//! A project config may name a `trust = false` source. `config::load` refuses
//! such a load with the typed [`UnapprovedSources`], whose `Display` is the
//! non-interactive advice (R8). This module is the one place that may turn that
//! refusal into a review, a question, and one store commit — and it does so only
//! under the whole eligibility conjunction (D3/B3):
//!
//! * the load failed with exactly that typed refusal,
//! * the real CLI preflight accepted the argv as a launch
//!   ([`crate::cli::LaunchRoute`]) — never `doctor`, help, version, a built-in or
//!   `config …`,
//! * and [`crate::config_pins::prompt::StdTerminal::detect`] found this
//!   process's own foreground terminal.
//!
//! `config approve` and `config edit` reach the same commit from a dispatched
//! verb instead of a launch, and each re-verifies the revision it is willing to
//! approve. [`review_and_commit_typed`] keeps the transaction's result as values
//! (`ReviewedOutcome`, `CommitDone`) so `config edit` can say what **this
//! invocation** recorded rather than inferring it from a later pin read;
//! [`review_and_commit`] and [`commit_reviewed`] collapse them for the launch
//! gate and `config approve`, whose messages are unchanged.
//!
//! Everything else returns the phase-4 refusal unchanged, so the refusal text
//! and every exit code stay exactly as they were.
//!
//! # One question, one commit, one reload
//!
//! The pending candidates are the bytes the load already read and hashed, so the
//! hash R8 named and the diff the user reads are the same read. The baseline for
//! that diff is the store's recorded active digest under `read_for_diff`'s shared
//! lock (B7), never the pre-lock inspection's `PendingReason`: the locked read is
//! given the keys and their candidates, and derives each baseline from the
//! manifest it reads. An approval commits
//! every reviewed candidate in one locked [`PinStore::update`]; the reload then
//! happens **once**. If the source changed again meanwhile, the reload returns the
//! same typed refusal and this module does not prompt a second time: the R8 text
//! is the answer.
//!
//! # A warning is not a failure
//!
//! [`CommitOutcome::warnings`] describe work that happened *after* the commit
//! point (lock-header finalization, the bounded snapshot sweep): the approvals
//! are on disk. They are printed and the launch continues, so the launch never
//! disagrees with what the store already recorded.
//!
//! # The active baseline
//!
//! [`record_active`] marks the approvals a launch actually used as the keys'
//! active digest. It runs only for a dispatch [`crate::cli::Dispatch::is_launch`]
//! and only after a successful parse, and it is best effort: a failure is
//! reported and never turns a successful launch into an error. It is not part of
//! approval — `Current::mark_active` never recreates a missing key or digest — so
//! it cannot widen what the user approved.
//!
//! [`ActiveUpdates`] carries the store observation the **load** made, and the
//! recorder commits against exactly that generation (R12). A reset or a replaced
//! store between load and recorder is then a no-op — nothing is recorded into a
//! store this launch never read — rather than an activation of a digest a fresh
//! observation happens to approve.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};

use crate::cli::LaunchRoute;
use crate::config::{self, ConfigPaths, ConfigReport};
use crate::config_pins::prompt::{ApprovalTerminal, Outcome, Reviewed, StdTerminal};
use crate::config_pins::store::{
    ApprovalCandidate, CommitBatch, CommitOutcome, DiffRequest, ObservedStore, PinStore,
    ReceiptKind, WriteError,
};
use crate::config_pins::{
    ContentHash, InspectedStatus, PinKey, ReviewBatch, UnapprovedSources, diff,
};

/// What one interactive review decided.
///
/// `Approved` carries nothing: the receipts and warnings were already printed
/// after the commit, and the caller's only remaining duty is the single reload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Interactive {
    /// The commit (or a concurrent approval) settled every pending source.
    Approved,
    /// Nothing was left to ask about: every candidate was approved by another
    /// writer between the load and the diff.
    NothingLeft,
    /// A review crossed an interactive cap, so no part of it was shown and no
    /// question was asked.
    Truncated(diff::TooLarge),
    Declined,
    NoAnswer,
}

/// What one review/commit transaction actually did, as values.
///
/// `config edit` reports what **this invocation** recorded, so it cannot infer
/// that from a later pin read: a peer approval or a removal can change the store
/// afterwards, and a receipt that failed to print is not evidence about whether
/// the approvals were written. [`review_and_commit`] collapses this back to
/// [`Interactive`] for the launch gate and `config approve`, whose messages are
/// unchanged.
pub(crate) enum ReviewedOutcome {
    /// Nothing needed approval: no pending sources, or every candidate was
    /// already approved by a concurrent writer.
    NothingToReview,
    /// At least one diff crossed an interactive cap. Nothing was shown, nothing
    /// was asked, and nothing was recorded.
    TooLarge(diff::TooLarge),
    /// Exactly `recorded` candidates were committed. A receipt failure happened
    /// **after** the commit point, so the approvals are on disk either way.
    Approved {
        recorded: usize,
        receipt: Option<anyhow::Error>,
    },
    /// The operator declined, so nothing was recorded.
    Declined,
    /// End of input before any answer, so nothing was recorded.
    NoAnswer,
    /// The commit itself failed before recording anything.
    Failed(anyhow::Error),
}

/// Which verbs the pending approvals could make dispatchable, for the route
/// preflight (B3).
///
/// A load that succeeded, or failed with anything but a pending pinned source,
/// reaches no prompt at all, so the classification is irrelevant there and the
/// widest answer is the honest one.
pub(crate) fn verb_candidates(config: &Result<ConfigReport>) -> crate::cli::VerbCandidates<'_> {
    let Err(error) = config else {
        return crate::cli::VerbCandidates::AnyPendingSource;
    };
    match error.downcast_ref::<UnapprovedSources>() {
        Some(unapproved) => unapproved.verb_candidates(),
        None => crate::cli::VerbCandidates::AnyPendingSource,
    }
}

/// The gate between `config::load` and `cli::parse_from`.
///
/// A load that succeeded is returned untouched: no store is opened, no lock is
/// created and no pin state is written. A load that failed with anything but a
/// pending pinned source is returned untouched for the same reason. Only the
/// full conjunction reaches a prompt.
pub(crate) fn gate(
    config: Result<ConfigReport>,
    route: Option<LaunchRoute>,
    paths: Option<&ConfigPaths>,
) -> Result<ConfigReport> {
    let mut terminal = StdTerminal::detect();
    gate_with(
        config,
        route,
        paths,
        terminal
            .as_mut()
            .map(|terminal| terminal as &mut dyn ApprovalTerminal),
        &mut std::io::stderr(),
        now_ms(),
    )
}

/// [`gate`] with the two ambient facts supplied: the terminal and the clock.
///
/// `terminal` is the result of [`StdTerminal::detect`] itself — `None` is "no
/// eligible terminal", not "no terminal was checked" — so the eligibility
/// conjunction is testable without a TTY and without any way for a test to
/// prompt on the test harness's own terminal.
pub(crate) fn gate_with(
    config: Result<ConfigReport>,
    route: Option<LaunchRoute>,
    paths: Option<&ConfigPaths>,
    terminal: Option<&mut dyn ApprovalTerminal>,
    render: &mut dyn Write,
    now_ms: i64,
) -> Result<ConfigReport> {
    let unapproved: UnapprovedSources = match config {
        Ok(report) => return Ok(report),
        // Anything that is not a pin refusal keeps its own text and status:
        // `?` re-raises the same error, still downcastable to what it was.
        Err(error) => error.downcast::<UnapprovedSources>()?,
    };
    // The refusal is returned unchanged — byte for byte, exit code for exit
    // code — whenever the conjunction does not hold: no launch route, no
    // project to record in, or no eligible foreground terminal. Nothing below
    // this point runs for `doctor`, help, help/version, a built-in, `config …`
    // or an ordinary refusal.
    let (Some(_route), Some(paths), Some(terminal)) = (route, paths, terminal) else {
        return Err(anyhow::Error::new(unapproved));
    };
    let Some(project) = paths.project.as_ref() else {
        return Err(anyhow::Error::new(unapproved));
    };

    let store = PinStore::new(project.clone());
    let decided = review_and_commit(&store, &unapproved.batch(), terminal, render, now_ms)?;
    let project_config = unapproved.project_config().to_path_buf();
    match decided {
        // One reload, and only after the commit point: the bytes the launch will
        // use are read from disk rather than taken from the approval.
        Interactive::Approved | Interactive::NothingLeft => config::load(paths),
        // A source that changed again between the review and the reload is
        // refused by that reload itself; prompting again in the same invocation
        // would ask a second question for one launch.
        declined => Err(anyhow!(
            "{}",
            refusal_for(&project_config, &declined, unapproved.pending().len())
                .expect("a non-approved outcome has a refusal")
        )),
    }
}

/// The one sentence a non-approved review reports, so `config approve` and the
/// launch gate cannot drift apart.
pub(crate) fn refusal_for(
    project_config: &std::path::Path,
    decided: &Interactive,
    pending_count: usize,
) -> Option<String> {
    let subject = crate::one_line::quoted_path(project_config);
    match decided {
        Interactive::Approved | Interactive::NothingLeft => None,
        Interactive::Declined => Some(format!(
            "config: {subject}: the pinned source {} not approved; nothing was recorded",
            if pending_count == 1 {
                "change was"
            } else {
                "changes were"
            },
        )),
        Interactive::NoAnswer => Some(format!(
            "config: {subject}: no answer was read (end of input); nothing was approved"
        )),
        Interactive::Truncated(too_large) => Some(format!(
            "config: {subject}: the review of {} is too large to approve interactively ({}); nothing was approved",
            crate::one_line::quoted_path(too_large.key.as_path()),
            too_large.cap.clause(),
        )),
    }
}

/// Review `batch` on `terminal`, commit exactly what was shown, and report what
/// happened. The one review/commit path for the launch gate, `config approve`
/// and `config edit`.
///
/// The store is a parameter so a test can drive the real transaction with a
/// commit-time fault injected; production always passes a store for the review's
/// own project.
pub(crate) fn review_and_commit(
    store: &PinStore,
    batch: &ReviewBatch<'_>,
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
    now_ms: i64,
) -> Result<Interactive> {
    match review_and_commit_typed(store, batch, terminal, render, now_ms) {
        ReviewedOutcome::NothingToReview => Ok(Interactive::NothingLeft),
        ReviewedOutcome::TooLarge(too_large) => Ok(Interactive::Truncated(too_large)),
        ReviewedOutcome::Approved {
            receipt: None, ..
        } => Ok(Interactive::Approved),
        ReviewedOutcome::Approved {
            receipt: Some(error),
            ..
        } => Err(error),
        ReviewedOutcome::Failed(error) => Err(error),
        ReviewedOutcome::Declined => Ok(Interactive::Declined),
        ReviewedOutcome::NoAnswer => Ok(Interactive::NoAnswer),
    }
}

/// [`review_and_commit`] with the transaction result kept as values, so a caller
/// that must say what this invocation recorded can branch on it.
pub(crate) fn review_and_commit_typed(
    store: &PinStore,
    batch: &ReviewBatch<'_>,
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
    now_ms: i64,
) -> ReviewedOutcome {
    let project_config = crate::one_line::quoted_path(batch.project_config);
    let Some(observed) = batch.observed else {
        return ReviewedOutcome::Failed(anyhow!(
            "internal: a pending pinned source without a store observation"
        ));
    };
    // The keys and the candidates, never the digests the inspection's reason
    // named: another launch can activate a different approved digest before this
    // read, and the review must describe the baseline the locked manifest
    // records. A first-use key has no baseline and reviews against empty; a
    // baseline whose snapshot is genuinely gone is reported as unavailable.
    let requests: Vec<DiffRequest<'_>> = batch
        .pending
        .iter()
        .map(|source| DiffRequest {
            key: source.key(),
            candidate: source.candidate(),
        })
        .collect();
    let state = match store.read_for_diff(&observed, &requests) {
        Ok(state) => state,
        Err(problem) => {
            return ReviewedOutcome::Failed(anyhow!("config: {project_config}: {}", problem.line()));
        }
    };

    let outcome = match crate::config_pins::prompt::run(batch.pending, &state, terminal, render) {
        Ok(outcome) => outcome,
        Err(error) => return ReviewedOutcome::Failed(anyhow::Error::new(error)),
    };
    match outcome {
        Outcome::NothingToReview => ReviewedOutcome::NothingToReview,
        Outcome::TooLarge(too_large) => ReviewedOutcome::TooLarge(too_large),
        Outcome::Declined => ReviewedOutcome::Declined,
        Outcome::NoAnswer => ReviewedOutcome::NoAnswer,
        Outcome::Approved(reviewed) => {
            match commit_reviewed_typed(store, batch, &reviewed, render, now_ms) {
                CommitDone::Failed(error) => ReviewedOutcome::Failed(error),
                CommitDone::Recorded {
                    recorded,
                    receipt,
                } => ReviewedOutcome::Approved { recorded, receipt },
            }
        }
    }
}

/// One commit's result: what was recorded, and whether the receipt could be
/// printed afterwards.
pub(crate) enum CommitDone {
    /// Nothing was recorded; the error is the commit's own refusal.
    Failed(anyhow::Error),
    /// `recorded` candidates are on disk. `receipt` is the failure that happened
    /// after the commit point, if any.
    Recorded {
        recorded: usize,
        receipt: Option<anyhow::Error>,
    },
}

/// Commit one answered review, without asking anything.
///
/// `--expect` decides its batch from the inspection alone and calls this; the
/// interactive path calls it with the set the operator was shown. Both commit
/// through the same [`CommitBatch`] and the same revision fence.
pub(crate) fn commit_reviewed(
    store: &PinStore,
    batch: &ReviewBatch<'_>,
    reviewed: &Reviewed,
    render: &mut dyn Write,
    now_ms: i64,
) -> Result<()> {
    match commit_reviewed_typed(store, batch, reviewed, render, now_ms) {
        CommitDone::Failed(error) => Err(error),
        CommitDone::Recorded {
            receipt: None, ..
        } => Ok(()),
        CommitDone::Recorded {
            receipt: Some(error),
            ..
        } => Err(error),
    }
}

/// [`commit_reviewed`] with "recorded, but the receipt failed" kept as a value.
pub(crate) fn commit_reviewed_typed(
    store: &PinStore,
    batch: &ReviewBatch<'_>,
    reviewed: &Reviewed,
    render: &mut dyn Write,
    now_ms: i64,
) -> CommitDone {
    let project_config = crate::one_line::quoted_path(batch.project_config);
    let Some(observed) = batch.observed else {
        return CommitDone::Failed(anyhow!(
            "internal: a pending pinned source without a store observation"
        ));
    };
    // One transaction: the reviewed candidates and nothing else, the witnesses
    // this review saw as already approved, the already-approved-but-inactive
    // keys this load used, and every declared key protected so the commit can
    // never evict a live one.
    let decision = commit_batch(batch, reviewed);
    let committed = match store.update_fenced(
        &observed,
        &decision,
        batch.revision.as_ref(),
        now_ms,
    ) {
        Ok(committed) => committed,
        Err(error) => {
            return CommitDone::Failed(anyhow!("config: {project_config}: {}", error.line()));
        }
    };
    // Counted from the receipts, not from the requested batch: a candidate a peer
    // approved between the review and the commit is reported as "already
    // approved", and this run must not claim it recorded that one.
    let recorded = committed
        .receipts
        .iter()
        .filter(|receipt| receipt.kind == ReceiptKind::Approved)
        .count();
    CommitDone::Recorded {
        recorded,
        receipt: print_commit(render, batch.entries, &committed)
            .err()
            .map(|error| {
                // The commit point has passed, so this can never be reported as
                // "nothing was approved".
                anyhow!(
                    "config: {project_config}: the pinned source approvals were recorded, but \
                     their receipts could not be printed ({error})"
                )
            }),
    }
}

/// The one batch one review commits.
///
/// `approve` is exactly `reviewed.approved`: a candidate that was not shown has
/// no consent, even when the inspection's pending list still names it. An
/// already-approved digest goes into `activate`, which
/// [`CommitBatch`]'s own state machine re-verifies under the lock instead of
/// recording it as a fresh approval (#739 findings 1 and 2).
fn commit_batch(batch: &ReviewBatch<'_>, reviewed: &Reviewed) -> CommitBatch {
    let mut approve = Vec::with_capacity(reviewed.approved.len());
    for (key, hash) in &reviewed.approved {
        let Some(source) = batch
            .pending
            .iter()
            .find(|source| source.key() == key && source.hash == *hash)
        else {
            continue;
        };
        approve.push(ApprovalCandidate {
            key: key.clone(),
            hash: *hash,
            bytes: source.candidate().to_vec(),
            activate: true,
        });
    }
    let mut activate: Vec<(PinKey, ContentHash)> = reviewed.witnesses.clone();
    // An approved digest that is not the key's active one becomes active
    // through this launch (R6): no fresh consent, but the baseline moves.
    activate.extend(batch.entries.iter().filter_map(|entry| match entry.status {
        InspectedStatus::Approved { active: false } => Some((entry.key.clone(), entry.hash)),
        InspectedStatus::Approved { active: true } | InspectedStatus::Pending(_) => None,
    }));
    CommitBatch {
        approve,
        activate,
        retained_keys: batch.all_declared_keys.iter().cloned().collect(),
    }
}

/// Print one committed transaction's receipts and every warning it reported.
///
/// Built as one transcript so a broken terminal cannot leave the receipts half
/// written; the caller reports a failed write as "recorded, but not printed".
fn print_commit(
    render: &mut dyn Write,
    entries: &[crate::config_pins::InspectedSource],
    committed: &CommitOutcome,
) -> std::io::Result<()> {
    let mut transcript = String::new();
    for receipt in &committed.receipts {
        let action = match receipt.kind {
            ReceiptKind::Approved => "approved",
            ReceiptKind::AlreadyApproved => "already approved",
        };
        let path = diff::escape_review_line(receipt.key.as_str().as_bytes());
        match entries.iter().find(|entry| entry.key == receipt.key) {
            Some(entry) => transcript.push_str(&format!(
                "==> {action} {} {path} {}\n",
                entry.alias, receipt.hash
            )),
            None => transcript.push_str(&format!("==> {action} {path} {}\n", receipt.hash)),
        }
    }
    for warning in &committed.warnings {
        transcript.push_str(&format!("==> warning: {warning}\n"));
    }
    render.write_all(transcript.as_bytes())?;
    render.flush()
}

/// One project's approved digests that this launch used but that are not
/// recorded as the keys' active ones, plus the store observation the load made.
///
/// The observation travels with the updates because recording fences on the
/// generation the launch actually read (R12): a reset between the load and the
/// recorder must make the recording a no-op, never a write into a store this
/// launch never read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActiveUpdates {
    observed: ObservedStore,
    updates: Vec<(PinKey, ContentHash)>,
    retained_keys: Vec<PinKey>,
}

impl ActiveUpdates {
    /// The keys this launch used an inactive digest for, in the order the launch
    /// read them: exactly what a failed recording leaves unrecorded (D10).
    fn describe(&self) -> String {
        self.updates
            .iter()
            .map(|(key, _)| diff::escape_review_line(key.as_str().as_bytes()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The updates a loaded report implies, or `None` when there are none.
    ///
    /// `None` is what keeps the common launch from opening the store: a load
    /// whose pins are already active records nothing. Only pins the load
    /// *approved* are captured — a trusted source has no pin, and a pending one
    /// never reaches a successful load.
    pub(crate) fn of(report: &ConfigReport) -> Option<Self> {
        // No store was read, so there is nothing this load could record into.
        let observed = report.pins_observed()?;
        let mut updates = Vec::new();
        let mut retained_keys = Vec::new();
        for entry in report.sources().entries() {
            let Some(pin) = entry.pin() else {
                continue;
            };
            retained_keys.push(pin.key().clone());
            if !pin.active() {
                updates.push((pin.key().clone(), pin.hash()));
            }
        }
        if updates.is_empty() {
            return None;
        }
        Some(Self {
            observed,
            updates,
            retained_keys,
        })
    }
}

/// Record this launch's active approvals, best effort.
///
/// The caller must have established that the dispatch is a launch: doctor, help,
/// version and every built-in must not create or update pin state. Nothing here
/// approves anything, so a failure cannot widen an approval.
///
/// D10: recording may never delay a launch. It takes `pins.lock` for at most the
/// store's one-second recording budget, and a busy store is an error the caller
/// prints and moves past: there is no retry here, because the launch has already
/// decided to boot.
pub(crate) fn record_active(paths: Option<&ConfigPaths>, updates: &ActiveUpdates) -> Result<()> {
    let project = paths
        .and_then(|paths| paths.project.as_ref())
        .ok_or_else(|| anyhow!("this project has no source pin store"))?;
    let store = PinStore::new(project.clone());
    let batch = CommitBatch {
        approve: Vec::new(),
        activate: updates.updates.clone(),
        retained_keys: updates.retained_keys.clone(),
    };
    // The load's own observation, never a fresh one: a store reset or replaced
    // between the load and here is a generation the launch never read.
    match store.update_recording(&updates.observed, &batch, now_ms()) {
        Ok(_) => Ok(()),
        // Activation is not an approval: a reset in that window, or a peer's
        // eviction, removed a digest this launch used, so there is nothing left
        // to record and the store published nothing. That is the no-op this
        // best-effort recording is allowed to be, not a failed recording.
        Err(WriteError::BatchStale | WriteError::ResetConflict) => Ok(()),
        Err(error) => Err(anyhow!("{}", error.line())),
    }
}

/// The report for a failed best-effort recording. One line, never fatal, naming
/// the keys whose active digest was not recorded (D10).
pub(crate) fn record_active_warning(error: &anyhow::Error, updates: &ActiveUpdates) -> String {
    format!(
        "warning: the source pin approvals this launch used could not be recorded as active for \
         {} ({error:#}); every approval stands and the launch continues",
        updates.describe()
    )
}

/// Epoch milliseconds, the store's only clock. A pre-epoch clock reads as `0`,
/// which orders every approval before any later one.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
