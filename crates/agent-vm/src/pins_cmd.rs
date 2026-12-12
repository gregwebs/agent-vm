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
use crate::config::{self, ConfigPaths, ConfigReport, DeclaredSlot, LoadFailure};
use crate::config_pins::prompt::{ApprovalTerminal, Outcome, Reviewed, StdTerminal};
use crate::config_pins::store::{
    ApprovalCandidate, CommitBatch, CommitOutcome, DiffRequest, ObservedStore, PinStore,
    ReceiptKind, WriteError,
};
use crate::config_pins::{
    ContentHash, InspectedStatus, PendingSource, PinRecordKey, PinSubjectDisplay, ReviewBatch,
    UnapprovedSources, diff,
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
pub(crate) fn verb_candidates(
    config: &std::result::Result<ConfigReport, LoadFailure>,
) -> crate::cli::VerbCandidates<'_> {
    let Err(failure) = config else {
        return crate::cli::VerbCandidates::AnyPendingSource;
    };
    match failure.error().downcast_ref::<UnapprovedSources>() {
        Some(unapproved) => unapproved.verb_candidates(),
        None => crate::cli::VerbCandidates::AnyPendingSource,
    }
}

/// The gate between `config::load` and `cli::parse_from`.
///
/// A load that succeeded is returned untouched: no store is opened, no lock is
/// created and no pin state is written. A load that failed with anything but a
/// pending pinned source is returned untouched for the same reason, keeping its
/// `dockerfile` classification. Only the full conjunction reaches a prompt.
pub(crate) fn gate(
    config: std::result::Result<ConfigReport, LoadFailure>,
    route: Option<LaunchRoute>,
    paths: Option<&ConfigPaths>,
) -> std::result::Result<ConfigReport, LoadFailure> {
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
///
/// Every refusal this gate returns keeps the classification the load produced:
/// a project that declares a Dockerfile and whose *source* consent was never
/// obtained is still a project whose Dockerfile setup and bare `image pull` must
/// not fall back from (R20/R21).
pub(crate) fn gate_with(
    config: std::result::Result<ConfigReport, LoadFailure>,
    route: Option<LaunchRoute>,
    paths: Option<&ConfigPaths>,
    terminal: Option<&mut dyn ApprovalTerminal>,
    render: &mut dyn Write,
    now_ms: i64,
) -> std::result::Result<ConfigReport, LoadFailure> {
    let (unapproved, slot): (UnapprovedSources, Option<DeclaredSlot>) = match config {
        Ok(report) => return Ok(report),
        // Anything that is not a pin refusal keeps its own text, its status and
        // its classification: this re-raises the same error, still downcastable
        // to what it was.
        Err(LoadFailure::Classified { error, slot }) => match error.downcast::<UnapprovedSources>()
        {
            Ok(unapproved) => (unapproved, Some(slot)),
            Err(error) => return Err(LoadFailure::Classified { error, slot }),
        },
        Err(LoadFailure::Unclassified(error)) => match error.downcast::<UnapprovedSources>() {
            Ok(unapproved) => (unapproved, None),
            Err(error) => return Err(LoadFailure::Unclassified(error)),
        },
    };
    let refused = |error: anyhow::Error| match slot {
        Some(slot) => LoadFailure::Classified { error, slot },
        None => LoadFailure::Unclassified(error),
    };
    // The refusal is returned unchanged — byte for byte, exit code for exit
    // code — whenever the conjunction does not hold: no launch route, no
    // project to record in, or no eligible foreground terminal. Nothing below
    // this point runs for `doctor`, help, help/version, a built-in, `config …`
    // or an ordinary refusal.
    let (Some(_route), Some(paths), Some(terminal)) = (route, paths, terminal) else {
        return Err(refused(anyhow::Error::new(unapproved)));
    };
    let Some(project) = paths.project.as_ref() else {
        return Err(refused(anyhow::Error::new(unapproved)));
    };

    let store = PinStore::new(project.clone());
    let decided = review_and_commit(&store, &unapproved.batch(), terminal, render, now_ms)
        .map_err(refused)?;
    let project_config = unapproved.project_config().to_path_buf();
    match decided {
        // One reload, and only after the commit point: the bytes the launch will
        // use are read from disk rather than taken from the approval.
        Interactive::Approved | Interactive::NothingLeft => config::load_for_dispatch(paths),
        // A source that changed again between the review and the reload is
        // refused by that reload itself; prompting again in the same invocation
        // would ask a second question for one launch.
        declined => Err(refused(anyhow!(
            "{}",
            refusal_for(&project_config, &declined, unapproved.pending())
                .expect("a non-approved outcome has a refusal")
        ))),
    }
}

/// The one sentence a non-approved review reports, so `config approve` and the
/// launch gate cannot drift apart.
pub(crate) fn refusal_for(
    project_config: &std::path::Path,
    decided: &Interactive,
    pending: &[PendingSource],
) -> Option<String> {
    let subject = crate::one_line::quoted_path(project_config);
    // One noun for the kind of pinned files this review held: a project with
    // only sources keeps its `pinned source` wording, and a mixed review must
    // not call the Dockerfile a source.
    let noun = pinned_noun(pending.iter().map(|source| source.subject.is_dockerfile()));
    match decided {
        Interactive::Approved | Interactive::NothingLeft => None,
        Interactive::Declined => Some(format!(
            "config: {subject}: the pinned {noun} {} not approved; nothing was recorded",
            if pending.len() == 1 {
                "change was"
            } else {
                "changes were"
            },
        )),
        Interactive::NoAnswer => Some(format!(
            "config: {subject}: no answer was read (end of input); nothing was approved"
        )),
        Interactive::Truncated(too_large) => Some(format!(
            "config: {subject}: the review of {} ({}) is too large to approve interactively ({}); nothing was approved",
            too_large.subject.quoted_path(),
            too_large.subject.alias(),
            too_large.cap.clause(),
        )),
    }
}

/// `source`, `dockerfile` or `file`, from the kinds one review showed.
fn pinned_noun(kinds: impl Iterator<Item = bool>) -> &'static str {
    let (mut sources, mut dockerfiles) = (false, false);
    for is_dockerfile in kinds {
        if is_dockerfile {
            dockerfiles = true;
        } else {
            sources = true;
        }
    }
    match (sources, dockerfiles) {
        (true, true) => "file",
        (false, true) => "dockerfile",
        _ => "source",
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
        ReviewedOutcome::Approved { receipt: None, .. } => Ok(Interactive::Approved),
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
            return ReviewedOutcome::Failed(anyhow!(
                "config: {project_config}: {}",
                problem.line()
            ));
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
                CommitDone::Recorded { recorded, receipt } => {
                    ReviewedOutcome::Approved { recorded, receipt }
                }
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
        CommitDone::Recorded { receipt: None, .. } => Ok(()),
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
    let committed = match crate::project_config_writer::ProjectConfigStore::commit_fenced_pins(
        store,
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
    let kinds: Vec<bool> = batch
        .pending
        .iter()
        .map(|source| source.subject.is_dockerfile())
        .collect();
    CommitDone::Recorded {
        recorded,
        receipt: print_commit(render, batch.entries, &committed)
            .err()
            .map(|error| {
                // The commit point has passed, so this can never be reported as
                // "nothing was approved".
                if recorded == 0 {
                    peer_won_receipt_failure(&project_config.to_string(), &error)
                } else {
                    recorded_receipt_failure(&project_config.to_string(), &kinds, &error)
                }
            }),
    }
}

/// The failure of a receipt that followed a commit **this** invocation made: the
/// approvals are on disk, and the sentence must say so.
fn recorded_receipt_failure(
    project_config: &str,
    kinds: &[bool],
    error: &std::io::Error,
) -> anyhow::Error {
    let noun = pinned_noun(kinds.iter().copied());
    anyhow!(
        "config: {project_config}: the pinned {noun} approvals were recorded, but their receipts \
         could not be printed ({error})"
    )
}

/// The failure of a receipt after a commit that recorded **nothing** because a
/// peer approved the same candidates first. Reporting "the approvals were
/// recorded" would claim this invocation's consent for a peer's decision.
fn peer_won_receipt_failure(project_config: &str, error: &std::io::Error) -> anyhow::Error {
    anyhow!(
        "config: {project_config}: another approval was recorded while this one was reviewed, so \
         this invocation recorded nothing, and the receipt could not be printed ({error})"
    )
}

/// The one batch one review commits.
///
/// `approve` is exactly `reviewed.approved`: a candidate that was not shown has
/// no consent, even when the inspection's pending list still names it. An
/// already-approved digest goes into `witness`, which [`CommitBatch`]'s own state
/// machine re-verifies under the lock instead of recording it as a fresh approval
/// (#739 findings 1 and 2) and never makes active (ADR-0087 R16).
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
    // An approved **source** digest that is not the key's active one becomes
    // active through this launch (R6): no fresh consent, but the baseline moves.
    // A Dockerfile record is not a source: only `BootPlan::prepare_runtime`, after
    // materialization, moves it (R16), so `config approve` cannot activate an
    // already-approved Dockerfile without a launch.
    let activate: Vec<(PinRecordKey, ContentHash)> = batch
        .entries
        .iter()
        .filter(|entry| !entry.subject.is_dockerfile())
        .filter_map(|entry| match entry.status {
            InspectedStatus::Approved { active: false } => Some((entry.key.clone(), entry.hash)),
            InspectedStatus::Approved { active: true } | InspectedStatus::Pending(_) => None,
        })
        .collect();
    CommitBatch {
        approve,
        activate,
        witness: reviewed.witnesses.clone(),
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
        // The alias and the escaped lexical candidate path, both from the read
        // that produced the receipt: never the store key, which has no
        // user-facing spelling.
        match entries.iter().find(|entry| entry.key == receipt.key) {
            Some(entry) => {
                let path =
                    diff::escape_review_line(entry.display_path.as_os_str().as_encoded_bytes());
                transcript.push_str(&format!(
                    "==> {action} {} {path} {}\n",
                    entry.subject.alias(),
                    receipt.hash
                ));
            }
            None => transcript.push_str(&format!(
                "==> {action} {} {}\n",
                receipt.key.path().as_str(),
                receipt.hash
            )),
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
    updates: Vec<(PinSubjectDisplay, ContentHash)>,
    retained_keys: Vec<PinRecordKey>,
}

impl ActiveUpdates {
    /// The pinned files this launch used an inactive digest for, in the order the
    /// launch read them: exactly what a failed recording leaves unrecorded (D10).
    fn describe(&self) -> String {
        self.updates
            .iter()
            .map(|(subject, _)| format!("{} {}", subject.alias(), subject.escaped_path()))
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
                let Some(file) = entry.tier().path() else {
                    continue;
                };
                updates.push((
                    PinSubjectDisplay::new(
                        crate::config_pins::PinAlias::Source(entry.alias().clone()),
                        file.to_path_buf(),
                        pin.key().clone(),
                    ),
                    pin.hash(),
                ));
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
        witness: Vec::new(),
        activate: updates
            .updates
            .iter()
            .map(|(subject, hash)| (subject.key().clone(), *hash))
            .collect(),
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

/// One already-approved-but-inactive Dockerfile digest this launch may record as
/// active (ADR-0087 R16).
///
/// Constructed only by [`crate::config_pins::ApprovedDockerfile::inactive_update`],
/// and recorded only by [`record_dockerfile_active_in`], whose only caller is
/// `BootPlan::prepare_runtime` — after runtime-state materialization and only for
/// a launch. It carries the approval's full observation and its digest, never a
/// project revision: active recording is not consent (R17).
#[derive(Clone, Debug)]
pub(crate) struct DockerfileActiveUpdate {
    observed: ObservedStore,
    store: crate::project_config::ProjectTierPaths,
    subject: PinSubjectDisplay,
    hash: ContentHash,
    retained_keys: Vec<PinRecordKey>,
}

impl DockerfileActiveUpdate {
    pub(crate) fn new(
        observed: ObservedStore,
        store: crate::project_config::ProjectTierPaths,
        subject: PinSubjectDisplay,
        hash: ContentHash,
        retained_keys: std::collections::BTreeSet<PinRecordKey>,
    ) -> Self {
        Self {
            observed,
            store,
            subject,
            hash,
            retained_keys: retained_keys.into_iter().collect(),
        }
    }

    fn describe(&self) -> String {
        format!("{} {}", self.subject.alias(), self.subject.escaped_path())
    }
}

/// Record one approved-but-inactive Dockerfile digest as the key's active one,
/// best effort (R16/R17).
///
/// Stale or reset is the existing silent no-op — nothing is recorded into a store
/// this launch never read. Any other failure is one warning line and the launch
/// continues; a build that fails afterwards does not undo a completed recording.
pub(crate) fn record_dockerfile_active_in(update: &DockerfileActiveUpdate) -> Result<()> {
    let store = PinStore::new(update.store.clone());
    let batch = CommitBatch {
        approve: Vec::new(),
        witness: Vec::new(),
        activate: vec![(update.subject.key().clone(), update.hash)],
        retained_keys: update.retained_keys.clone(),
    };
    match store.update_recording(&update.observed, &batch, now_ms()) {
        Ok(_) => Ok(()),
        Err(WriteError::BatchStale | WriteError::ResetConflict) => Ok(()),
        Err(error) => Err(anyhow!("{}", error.line())),
    }
}

/// The one-line warning a failed Dockerfile active recording prints. Never fatal.
pub(crate) fn record_dockerfile_active_warning(
    error: &anyhow::Error,
    update: &DockerfileActiveUpdate,
) -> String {
    format!(
        "warning: the dockerfile pin approval this launch used could not be recorded as active \
         for {} ({error:#}); the approval stands and the launch continues",
        update.describe()
    )
}

/// The project Dockerfile's approved pin, and how this invocation obtained it
/// (S5).
///
/// A commit **this** invocation made already activated its candidate inside that
/// commit (R16), so the launch owes it no second recording even if a peer made
/// another approved digest active before the post-commit reread. The reread still
/// supplies the approved bytes and the full observation; only the activation
/// decision comes from how the approval was obtained.
pub(crate) struct DockerfileConsent {
    approved: crate::config_pins::ApprovedDockerfile,
    /// Whether this invocation's own commit recorded (and activated) the
    /// approval, as opposed to carrying a peer's or a pre-existing one.
    fresh: bool,
}

impl std::fmt::Debug for DockerfileConsent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DockerfileConsent")
            .field("fresh", &self.fresh)
            .finish_non_exhaustive()
    }
}

impl DockerfileConsent {
    fn carried(approved: crate::config_pins::ApprovedDockerfile) -> Self {
        Self {
            approved,
            fresh: false,
        }
    }

    fn fresh(approved: crate::config_pins::ApprovedDockerfile) -> Self {
        Self {
            approved,
            fresh: true,
        }
    }

    /// R16/S5: the one active recording this launch may make. `None` for a fresh
    /// commit; otherwise the approval's own observation decides.
    pub(crate) fn inactive_update(&self) -> Option<DockerfileActiveUpdate> {
        if self.fresh {
            return None;
        }
        self.approved.inactive_update()
    }

    /// The approved pin, for the tests that assert on what the gate produced.
    #[cfg(test)]
    pub(crate) fn approved(&self) -> &crate::config_pins::ApprovedDockerfile {
        &self.approved
    }

    /// The approved pin the recipe holds. The launch has already taken its
    /// activation decision by then.
    pub(crate) fn into_approved(self) -> crate::config_pins::ApprovedDockerfile {
        self.approved
    }
}

/// The project Dockerfile's launch gate (ADR-0087 D3/D7).
///
/// One lookup decides it. An already-approved digest is returned with its own
/// observation and **no** active write: a fresh consent commit activates its
/// candidate inside the commit, and an already-inactive approval is recorded only
/// by `BootPlan::prepare_runtime` after materialization (R16). Every other outcome
/// is a refusal that ends with this load's complete exact-set advice (R13).
pub(crate) fn approve_dockerfile_with(
    dockerfile: &crate::config_pins::ProjectDockerfile,
    terminal: Option<&mut dyn ApprovalTerminal>,
    render: &mut dyn Write,
    now_ms: i64,
) -> Result<DockerfileConsent> {
    use crate::config_pins::dockerfile::DockerfilePin;

    let unapproved = match dockerfile.check()? {
        DockerfilePin::Approved(approved) => return Ok(DockerfileConsent::carried(approved)),
        DockerfilePin::Pending(unapproved) => *unapproved,
    };
    // No eligible foreground terminal: the refusal is the answer, and nothing has
    // been written, asked, created or recorded.
    let Some(terminal) = terminal else {
        return Err(unapproved.refusal());
    };
    let store = PinStore::new(unapproved.store().clone());
    // S5: this invocation's own commit activates its candidate, so the reread
    // below must not be read as "this digest is inactive, record it".
    let outcome = review_and_commit_typed(&store, &unapproved.batch(), terminal, render, now_ms);
    let fresh = match &outcome {
        ReviewedOutcome::Approved { recorded, .. } => *recorded > 0,
        _ => false,
    };
    match outcome {
        // A receipt failure after a commit this invocation made: the consent is on
        // disk either way, so the build does not proceed and the sentence says so.
        ReviewedOutcome::Approved {
            receipt: Some(error),
            ..
        } => Err(error),
        // One re-check, never a second question (ADR-0077 D3's "reload once"): the
        // bytes stay the ones the load read; only the approval is re-read.
        ReviewedOutcome::Approved { receipt: None, .. } | ReviewedOutcome::NothingToReview => {
            match dockerfile.check()? {
                DockerfilePin::Approved(approved) if fresh => {
                    Ok(DockerfileConsent::fresh(approved))
                }
                DockerfilePin::Approved(approved) => Ok(DockerfileConsent::carried(approved)),
                DockerfilePin::Pending(again) => Err(again.refusal()),
            }
        }
        // A commit that failed before recording, and a failure reading the answer
        // (the terminal went away mid-question): both record nothing, so both end
        // with the same recovery advice.
        ReviewedOutcome::Failed(error) => Err(anyhow!("{error:#}\n{}", unapproved.launch_advice())),
        // Decline, EOF, foreground loss and an oversized review all report the
        // same sentence the source gate uses, with the Dockerfile's noun, plus the
        // complete exact-set advice this load's inventory names (R13).
        other => {
            let decided = match other {
                ReviewedOutcome::TooLarge(too_large) => Interactive::Truncated(too_large),
                ReviewedOutcome::Declined => Interactive::Declined,
                ReviewedOutcome::NoAnswer => Interactive::NoAnswer,
                ReviewedOutcome::Approved { .. }
                | ReviewedOutcome::NothingToReview
                | ReviewedOutcome::Failed(_) => {
                    unreachable!("every other outcome is handled above")
                }
            };
            let sentence = refusal_for(
                unapproved.project_config(),
                &decided,
                unapproved.batch().pending,
            )
            .unwrap_or_else(|| {
                "the dockerfile review was not approved; nothing was recorded".to_owned()
            });
            Err(anyhow!("{sentence}\n{}", unapproved.launch_advice()))
        }
    }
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
