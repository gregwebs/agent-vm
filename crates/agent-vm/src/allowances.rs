//! The project allowance record, read side: one facade over one authority file.
//!
//! `$HOME/.config/agent-vm/allowances.json` holds **project allowances** — egress
//! authority bound to one project's path identity (CONTEXT.md). This module is
//! its whole read side: the launch takes [`for_launch`]'s view into the one
//! policy computation, `agent-vm access` asks [`ProjectAllowances::covers`] which
//! refusals a record names, and `agent-vm doctor` prints [`doctor_section`].
//! PR 2's writer and runtime `apply` land behind this same facade.
//!
//! Three functions, one query and three accessors are the entire interface. That
//! is the deletion test: without this module the schema, the trust measurement,
//! the reopen rule, damage classification, the coverage table and all of the
//! wording would reappear in `run.rs`, `access_cmd.rs` and `doctor.rs`.
//!
//! # Three levels, kept apart (ADR-0065 P5)
//!
//! * **Recorded** — a usable record for this project names the entry's
//!   destination. This is [`ProjectAllowances::covers`]: pure, syntactic, and the
//!   only level this release computes.
//! * **Admissible** — the runtime's own evaluator would admit the flow under a
//!   policy containing that record. Never computed in production; it exists as
//!   the tests' oracle.
//! * **Applied** — this session's runtime had the record in force. Unknowable
//!   here, which is why the ACTION cell says "not confirmed for this session"
//!   rather than claiming the session allowed anything.
//!
//! `covers` errs towards *not recorded* wherever it cannot be exact, and every
//! conservative negative has a named test. It is deliberately not a mirror of
//! the runtime's destination predicate: it compares destinations only
//! like-for-like, which is what makes the claim shrink-only.
//!
//! # A broken store never fails a launch
//!
//! Every state other than `Absent` produces exactly one notice, and every one of
//! them leaves the launch with its configured authority. The two launch
//! refusals that exist are the guard's (ADR-0065 E1/E2), not this module's.

mod apply;
mod coverage;
mod listing;
mod store;

#[cfg(test)]
pub(crate) use apply::handoff_test_gates;
#[cfg(test)]
pub(crate) use apply::resolve_entry_for_tests;
/// The live allowance controller: one policy computation, one confirmed swap.
pub(crate) use apply::{
    AllowanceNoticeSubmitter, FenceOutcome, GrantResult, LiveAllowances, Offer, PolicyUpdater,
    PromptGrant, RemovedRecord, ReportStream, RevokeRecordOutcome, RevokeRecordScope, RevokeResult,
    SessionAllowancesSnapshot, UnconfirmedReason, WireAllowance, demoted_sentence,
    fence_affected_handoff,
};
#[cfg(test)]
pub(crate) use apply::{GrantRefusalReason, NextLaunchReason};
#[cfg(test)]
pub(crate) use apply::{RevokeEvent, WriterKind};
#[cfg(test)]
use coverage::wire_protocol;
pub(crate) use coverage::{
    AllowanceScope, CannotAllow, Coverage, Grantable, GrantableAttempt, grantable_attempt,
    grantable_destination,
};
/// The live allowance controller: one policy computation, one confirmed swap.
pub(crate) use listing::{
    AllowanceRow, AllowanceStatus, SessionAnswer, SilentReason, SilentSession,
};

/// The store's file name, spelled once: the guard measures the same file this
/// module reads, so a rename cannot leave one of them looking at a path that no
/// longer exists.
pub(crate) use store::FILE;
/// The store's record bound, shared with the live next-launch answer set.
pub(crate) use store::MAX_RECORDS;
/// The writer's refusal, displayed as the same one-line text on every write path.
pub(crate) use store::WriteError;
/// The writer's handle, opaque outside this facade: no caller can name a path
/// into the host configuration directory or inspect a [`store::Store`].
pub(crate) use store::{StoreHandle, StoreIdentity};

use std::path::{Path, PathBuf};

use crate::authority_manifest::refusal_clause;
use crate::egress_grammar::AllowanceError;
use crate::egress_policy::Allowance;
use crate::image_pin::ProjectId;
use crate::project::ProjectDir;
use anyhow::anyhow;

/// How many unusable destinations the one warning names before it counts the
/// rest. Three is enough to identify a typo or a stale spelling; the rest are a
/// number, because a hand-edited file can hold thousands (ADR-0065 §5.3).
const NAMED_UNUSABLE: usize = 3;

/// One usable record: a canonical destination and when it was recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectAllowance {
    destination: Allowance,
    recorded_ms: i64,
}

impl ProjectAllowance {
    pub(crate) fn destination(&self) -> &Allowance {
        &self.destination
    }

    pub(crate) fn recorded_ms(&self) -> i64 {
        self.recorded_ms
    }
}

/// One project's usable records, deduplicated by parsed value, in file order.
///
/// This is D7's set: the facade hands the policy computation a set and the
/// computation merges it, so neither side names the other's authority type.
#[derive(Debug, Default)]
pub(crate) struct ProjectAllowances {
    entries: Vec<ProjectAllowance>,
}

impl ProjectAllowances {
    /// Test-only since the live controller adopts whole records; kept as the
    /// set's own view so a test can name what it holds without reaching into it.
    #[cfg(test)]
    pub(crate) fn destinations(&self) -> impl Iterator<Item = &Allowance> {
        self.entries.iter().map(ProjectAllowance::destination)
    }

    /// The whole records, for the live controller's boot adoption: it needs the
    /// record's timestamp as well as its destination, and only the records this
    /// launch actually adopted (B1).
    pub(crate) fn entries(&self) -> &[ProjectAllowance] {
        &self.entries
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// A set built from spellings: the seam `network`'s and `access`'s tests
    /// use to hand the policy computation records without a file. Test-only,
    /// because a production caller must never assemble a set the schema did not
    /// check.
    #[cfg(test)]
    pub(crate) fn for_tests(spellings: &[&str]) -> Self {
        let mut entries: Vec<ProjectAllowance> = Vec::new();
        for text in spellings {
            let destination = Allowance::parse(text).expect(text);
            if !entries.iter().any(|held| held.destination == destination) {
                entries.push(ProjectAllowance {
                    destination,
                    recorded_ms: 0,
                });
            }
        }
        Self { entries }
    }
}

/// One live session's in-memory allowance: a destination and when it was granted.
/// Never written to disk (R5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionAllowance {
    destination: Allowance,
    granted_ms: i64,
}

impl SessionAllowance {
    pub(crate) fn new(destination: Allowance, granted_ms: i64) -> Self {
        Self {
            destination,
            granted_ms,
        }
    }

    pub(crate) fn destination(&self) -> &Allowance {
        &self.destination
    }

    pub(crate) fn granted_ms(&self) -> i64 {
        self.granted_ms
    }
}

/// Everything one command learned about the store, ready to render.
///
/// The notice is part of the value rather than something the caller derives, so
/// no caller can reveal a store problem twice or in two words.
#[derive(Debug)]
pub(crate) struct ProjectView {
    /// Where a `--project` grant is written. Carried with the view so the file it
    /// read and the file it writes are one path (Ruling 1, B3).
    store: StoreHandle,
    file: Option<PathBuf>,
    allowances: ProjectAllowances,
    notice: Option<String>,
}

/// Test-only host store handle for fixtures that need a real `$HOME` store.
/// Production reaches the store through `ProjectView::store_handle()` after
/// [`crate::session_egress::SessionEgress::boot`] reads it.
#[cfg(test)]
pub(crate) fn host_store_handle() -> StoreHandle {
    StoreHandle::host()
}

#[cfg(test)]
thread_local! {
    static FORGET_STOP_HOOK: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_forget_stopped_for_tests(message: Option<&str>) {
    FORGET_STOP_HOOK.with(|slot| *slot.borrow_mut() = message.map(str::to_owned));
}

/// The project's write handle: identity, path and store in one value.
///
/// The launcher and the CLI share this so both write through the same resolved
/// store and report failures with the same [`WriteError`] line.
#[derive(Clone, Debug)]
pub(crate) struct ProjectRecord {
    store: StoreHandle,
    id: ProjectId,
    path: PathBuf,
    #[cfg(test)]
    writer_gate: Option<std::sync::Arc<apply::WriterGate>>,
    #[cfg(test)]
    stop_forget: Option<String>,
}

impl ProjectRecord {
    pub(crate) fn new(store: StoreHandle, project: &ProjectDir) -> Self {
        Self {
            store,
            id: ProjectId::of(project),
            path: project.path().to_owned(),
            #[cfg(test)]
            writer_gate: None,
            #[cfg(test)]
            stop_forget: None,
        }
    }

    pub(crate) fn store_identity(&self) -> Option<StoreIdentity> {
        self.store.identity()
    }

    /// Store one project allowance, off the runtime's worker threads.
    ///
    /// The path, not its text, goes to the writer: the UTF-8 gate (R8) lives in
    /// `record_path` so a non-UTF-8 project is refused before anything is locked.
    /// The blocking write waits on a filesystem lock, so it must not hold a
    /// runtime worker (Ruling 4, M3).
    pub(crate) async fn record(
        &self,
        destination: &Allowance,
        recorded_ms: i64,
    ) -> Result<ProjectAllowance, WriteError> {
        let store = self.store.clone();
        let id = self.id.as_str().to_owned();
        let path = self.path.clone();
        let written = destination.clone();
        #[cfg(test)]
        let gate = self.writer_gate.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            let gated = gate
                .as_ref()
                .is_some_and(|gate| gate.enter(apply::WriterKind::Record));
            let result = store.record_path(&id, &path, &written, recorded_ms);
            #[cfg(test)]
            if gated && let Some(gate) = &gate {
                gate.finish(apply::WriterKind::Record);
            }
            result
        })
        .await
        .map_err(|error| WriteError::Stopped(error.to_string()))??;
        Ok(ProjectAllowance {
            destination: destination.clone(),
            recorded_ms: outcome.recorded_ms(),
        })
    }

    /// Synchronous counterpart of [`Self::record`] for the Tokio-free
    /// `access allow` command (#879).
    pub(crate) fn record_blocking(
        &self,
        destination: &Allowance,
        recorded_ms: i64,
    ) -> Result<ProjectAllowance, WriteError> {
        let id = self.id.as_str().to_owned();
        let outcome = self
            .store
            .record_path(&id, &self.path, destination, recorded_ms)?;
        Ok(ProjectAllowance {
            destination: destination.clone(),
            recorded_ms: outcome.recorded_ms(),
        })
    }

    /// Synchronous counterpart of [`Self::forget`] for `access revoke` (#879).
    pub(crate) fn forget_blocking(&self, destination: &Allowance) -> Result<bool, WriteError> {
        #[cfg(test)]
        if let Some(message) = &self.stop_forget {
            return Err(WriteError::Stopped(message.clone()));
        }
        #[cfg(test)]
        if let Some(message) = FORGET_STOP_HOOK.with(|slot| slot.borrow().clone()) {
            return Err(WriteError::Stopped(message));
        }
        let id = self.id.as_str().to_owned();
        let outcome = self.store.forget(&id, destination)?;
        Ok(matches!(outcome, store::ForgetOutcome::Removed))
    }

    /// Delete one project allowance, off the runtime's worker threads.
    /// `Ok(true)` means a record was removed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn forget(&self, destination: &Allowance) -> Result<bool, WriteError> {
        #[cfg(test)]
        if let Some(message) = &self.stop_forget {
            return Err(WriteError::Stopped(message.clone()));
        }
        #[cfg(test)]
        if let Some(message) = FORGET_STOP_HOOK.with(|slot| slot.borrow().clone()) {
            return Err(WriteError::Stopped(message));
        }
        let store = self.store.clone();
        let id = self.id.as_str().to_owned();
        let destination = destination.clone();
        #[cfg(test)]
        let gate = self.writer_gate.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            let gated = gate
                .as_ref()
                .is_some_and(|gate| gate.enter(apply::WriterKind::Forget));
            let result = store.forget(&id, &destination);
            #[cfg(test)]
            if gated && let Some(gate) = &gate {
                gate.finish(apply::WriterKind::Forget);
            }
            result
        })
        .await
        .map_err(|error| WriteError::Stopped(error.to_string()))??;
        Ok(matches!(outcome, store::ForgetOutcome::Removed))
    }
}

impl ProjectView {
    pub(crate) fn store_handle(&self) -> StoreHandle {
        self.store.clone()
    }

    pub(crate) fn store_identity(&self) -> Option<StoreIdentity> {
        self.store.identity()
    }

    pub(crate) fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    pub(crate) fn allowances(&self) -> &ProjectAllowances {
        &self.allowances
    }

    /// Escaped, one line, with no `warning: ` prefix: the caller owns that
    /// framing, and it differs per command.
    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// An empty view: a command with no store.
    ///
    /// `access ignores` reads adoption and never a grant tier, so it builds this
    /// instead of opening `allowances.json` — a damaged store must not change or
    /// silence a listing that never asked it anything.
    pub(crate) fn empty() -> Self {
        Self {
            store: StoreHandle::without_a_store(),
            file: None,
            allowances: ProjectAllowances::default(),
            notice: None,
        }
    }

    /// A view with records and, optionally, a notice: the seam `access`'s tests
    /// use to render a covered row without a file.
    #[cfg(test)]
    pub(crate) fn for_tests(spellings: &[&str], recorded_ms: i64, notice: Option<&str>) -> Self {
        let mut allowances = ProjectAllowances::for_tests(spellings);
        for entry in &mut allowances.entries {
            entry.recorded_ms = recorded_ms;
        }
        Self {
            store: StoreHandle::without_a_store(),
            file: Some(PathBuf::from("/home/a/.config/agent-vm/allowances.json")),
            allowances,
            notice: notice.map(str::to_owned),
        }
    }

    /// A view at a temporary directory, with a handle that writes to the same
    /// place it read: the seam every writer test uses.
    #[cfg(test)]
    pub(crate) fn at_dir_for_tests(dir: &Path, project: &ProjectId) -> Self {
        let store = store::Store::at(dir);
        let mut view = from_read(store.read(), store.file(), project);
        view.store = StoreHandle::at_for_tests(dir);
        view
    }
}

/// The launch's view: this project's recorded allowances, or why there are none.
pub(crate) fn for_launch(project: &ProjectDir) -> ProjectView {
    host_view(&ProjectId::of(project))
}

/// The same view for a command that has only the identity.
pub(crate) fn host_view(project: &ProjectId) -> ProjectView {
    let (store, host_error) = host_store();
    view(store.as_ref(), host_error, project)
}

fn host_store() -> (Option<store::Store>, Option<anyhow::Error>) {
    match store::Store::host() {
        Ok(store) => (store, None),
        Err(error) => (None, Some(error)),
    }
}

/// One read, one classification, one notice at most.
fn view(
    store: Option<&store::Store>,
    host_error: Option<anyhow::Error>,
    project: &ProjectId,
) -> ProjectView {
    let Some(store) = store else {
        // `$HOME` unset is not a problem to report: no user config is read at
        // all then (ADR-0038), so there is nothing to be wrong with. The writer
        // handle still carries the resolved reason, without a second HOME lookup.
        let (store, notice) = match host_error {
            None => (StoreHandle::home_unset(), None),
            Some(error) => (
                StoreHandle::invalid_home(&error),
                Some(format!(
                    "project allowances not read: {}",
                    crate::one_line::text(&format!("{error:#}"))
                )),
            ),
        };
        return ProjectView {
            store,
            file: None,
            allowances: ProjectAllowances::default(),
            notice,
        };
    };
    let mut view = from_read(store.read(), store.file(), project);
    view.store = StoreHandle::of(store);
    view
}

/// The classification turned into a view. Separate from [`view`] so a test can
/// drive every read state without a filesystem, which is what keeps the wording
/// and the selection testable on their own.
fn from_read(read: store::Read, file: PathBuf, project: &ProjectId) -> ProjectView {
    let (allowances, notice) = match read {
        store::Read::Absent => (ProjectAllowances::default(), None),
        store::Read::Current { records, .. } => {
            let (allowances, unusable) = select(&records, project);
            let notice = unusable_notice(&file, &unusable);
            (allowances, notice)
        }
        store::Read::Newer { v, .. } => (
            ProjectAllowances::default(),
            Some(format!(
                "project allowances not applied: {} was written by a newer agent-vm (version {v}); this version applies none of it",
                crate::one_line::quoted_path(&file)
            )),
        ),
        store::Read::NotUsed(problem) => (
            ProjectAllowances::default(),
            Some(problem_notice(&file, &problem)),
        ),
    };
    ProjectView {
        // Attached by `view`, which holds the store; a test's `from_read` view
        // writes only through `at_dir_for_tests`.
        store: StoreHandle::without_a_store(),
        file: Some(file),
        allowances,
        notice,
    }
}

/// This project's usable records and the spellings that did not parse.
///
/// A record for another project is neither: it is not an error and not ours
/// (ADR-0065 P2), which is what makes a moved or copied project inherit nothing.
fn select(
    records: &[store::StoredRecord],
    project: &ProjectId,
) -> (ProjectAllowances, Vec<(String, AllowanceError)>) {
    let mut entries: Vec<ProjectAllowance> = Vec::new();
    let mut unusable: Vec<(String, AllowanceError)> = Vec::new();
    for record in records
        .iter()
        .filter(|record| record.project == project.as_str())
    {
        match Allowance::parse(&record.destination) {
            Ok(destination) => {
                // Canonical value, not text: `10.0.0.5` and `10.0.0.5/32` are
                // one allowance, exactly as `resolve` deduplicates them.
                if !entries.iter().any(|held| held.destination == destination) {
                    entries.push(ProjectAllowance {
                        destination,
                        recorded_ms: record.recorded_ms,
                    });
                }
            }
            Err(error) => {
                if !unusable.iter().any(|(text, _)| text == &record.destination) {
                    unusable.push((record.destination.clone(), error));
                }
            }
        }
    }
    (ProjectAllowances { entries }, unusable)
}

/// The one warning for records this build cannot parse.
fn unusable_notice(file: &Path, unusable: &[(String, AllowanceError)]) -> Option<String> {
    let (first, rest) = unusable.split_first()?;
    let named: Vec<String> = std::iter::once(first)
        .chain(rest.iter())
        .take(NAMED_UNUSABLE)
        .map(|(text, error)| format!("\"{}\" ({error})", crate::config::escape_str(text)))
        .collect();
    let mut sentence = format!(
        "{} project allowance(s) in {} not applied: {}",
        unusable.len(),
        crate::one_line::quoted_path(file),
        named.join(", ")
    );
    if unusable.len() > NAMED_UNUSABLE {
        sentence.push_str(&format!(" and {} more", unusable.len() - NAMED_UNUSABLE));
    }
    Some(sentence)
}

/// The one warning for a file that exists but is not in force (ADR-0065 §5.3).
fn problem_notice(file: &Path, problem: &store::Problem) -> String {
    let file = crate::one_line::quoted_path(file);
    match problem {
        store::Problem::Damaged(damage) => format!(
            "project allowances not applied: {file} could not be used ({}); this version does not repair it — move it aside to start over",
            damage.clause()
        ),
        store::Problem::Untrusted(refusal) => format!(
            "project allowances not applied: {file} {}; a guest or another account may have written it, so review it before removing it",
            refusal_clause(refusal)
        ),
        store::Problem::Unreadable(error) => {
            format!("project allowances not applied: {file} could not be read ({error})")
        }
        store::Problem::Unsettled => format!(
            "project allowances not applied: {file} changed while being read; the next launch reads it again"
        ),
    }
}

#[cfg(test)]
mod tests;

// ---------------------------------------------------------------------------
// `agent-vm doctor`
// ---------------------------------------------------------------------------

/// The doctor section and, when the store is not in use, the error that makes
/// doctor exit nonzero *after* printing every later section.
///
/// `doctor` reports what is on the host rather than what a launch would do, so
/// this reads the same one store the launch reads and names every state —
/// including the ones that are not this build's fault. A store this build cannot
/// use is a failure to report; a newer file, an unparseable destination and an
/// orphan are facts, not failures.
pub(crate) fn doctor_section(project: Option<&ProjectDir>) -> (String, Option<anyhow::Error>) {
    let (store, host_error) = host_store();
    doctor_section_from(
        store.as_ref().map(store::Store::file),
        store.as_ref().map(store::Store::read),
        host_error,
        project.map(ProjectId::of),
    )
}

/// The classification turned into a section. Separate from [`doctor_section`] so
/// a test can drive every read state, `Unsettled` included, without a writer to
/// race: the state and the failure it returns are one decision, and a mutant
/// that printed the notice without the failure would otherwise survive.
fn doctor_section_from(
    file: Option<PathBuf>,
    read: Option<store::Read>,
    host_error: Option<anyhow::Error>,
    project: Option<ProjectId>,
) -> (String, Option<anyhow::Error>) {
    let mut section = String::from("==> project allowances\n");
    let (Some(file), Some(read)) = (file, read) else {
        match host_error {
            // No `$HOME` means no user config is read at all (ADR-0038), so
            // there is no store to be wrong — but a user who set `$HOME` to
            // something unusable needs to know why nothing was read.
            None => section.push_str("file: not checked ($HOME is not set)"),
            Some(error) => {
                section.push_str(&format!(
                    "file: not read ({})",
                    crate::one_line::text(&format!("{error:#}"))
                ));
                return (
                    section,
                    Some(anyhow!(
                        "project allowance store not read; see project allowances section"
                    )),
                );
            }
        }
        return (section, None);
    };
    let path = crate::one_line::path(&file);
    let failure = |section: String| {
        (
            section,
            Some(anyhow!(
                "project allowance store is not in use; see project allowances section"
            )),
        )
    };
    match read {
        store::Read::Absent => {
            section.push_str(&format!("file: {path} (absent; nothing recorded)"));
            (section, None)
        }
        store::Read::NotUsed(problem) => {
            let state = match &problem {
                store::Problem::Damaged(damage) => {
                    format!("could not be used ({})", damage.clause())
                }
                store::Problem::Untrusted(refusal) => refusal_clause(refusal),
                store::Problem::Unreadable(error) => format!("could not be read ({error})"),
                store::Problem::Unsettled => {
                    section.push_str(&format!(
                        "file: {path} (changed while being read; not used)"
                    ));
                    return failure(section);
                }
            };
            section.push_str(&format!("file: {path} (not used: {state})"));
            failure(section)
        }
        store::Read::Current { records, mode } => {
            section.push_str(&format!(
                "file: {path} (version 1, mode {mode:04o}{})",
                mode_clause(mode)
            ));
            describe_records(&mut section, &records, project.as_ref());
            (section, None)
        }
        store::Read::Newer { v, records } => {
            section.push_str(&format!(
                "file: {path} (written by a newer agent-vm, version {v}; not applied)"
            ));
            // Counted from the records this build could read: a newer file's
            // extra fields must not hide the sizes of the tables it holds.
            describe_records(&mut section, &records, project.as_ref());
            (section, None)
        }
    }
}

/// What the file's mode means for a reader, in the two cases worth saying. Only
/// the group/other bits are a warning; anything else is simply not what
/// agent-vm would write.
fn mode_clause(mode: u32) -> &'static str {
    if mode & 0o044 != 0 {
        "; group- or other-readable, agent-vm writes 0600"
    } else if mode != 0o600 {
        "; agent-vm writes 0600"
    } else {
        ""
    }
}

/// `this project`, `other projects`, `orphaned` and `unknown`, in one pass over
/// the records.
fn describe_records(
    section: &mut String,
    records: &[store::StoredRecord],
    project: Option<&ProjectId>,
) {
    let ours: Vec<&store::StoredRecord> = records
        .iter()
        .filter(|record| project.is_some_and(|project| record.project == project.as_str()))
        .collect();
    section.push_str(&format!("\nthis project: {}", ours.len()));
    for record in &ours {
        match Allowance::parse(&record.destination) {
            Ok(destination) => section.push_str(&format!(
                "\n  {}  recorded {}",
                crate::config::escape_str(&destination.to_string()),
                recorded_at(record.recorded_ms)
            )),
            Err(error) => section.push_str(&format!(
                "\n  {}  not applied: {error}",
                crate::config::escape_str(&record.destination)
            )),
        }
    }

    // Every project that is not this one, in file order, with its own count.
    let mut others: Vec<(&str, usize)> = Vec::new();
    for record in records {
        if project.is_some_and(|project| record.project == project.as_str()) {
            continue;
        }
        match others.iter_mut().find(|(path, _)| *path == record.path) {
            Some((_, count)) => *count += 1,
            None => others.push((record.path.as_str(), 1)),
        }
    }
    section.push_str(&format!("\nother projects: {}", others.len()));
    let mut orphaned = 0usize;
    let mut unknown = 0usize;
    for (path, count) in &others {
        let allowances = plural(*count);
        // Follow the link: a recorded path replaced by a symlink to a live
        // directory still names a project that exists, so calling it gone would
        // be a false statement about the host. A link whose target is missing is
        // an orphan; one that cannot be inspected at all (a loop, a permission
        // failure) is *unknown*, never asserted gone.
        match std::fs::metadata(path) {
            Ok(metadata) if metadata.is_dir() => {
                section.push_str(&format!(
                    "\n  {} ({allowances})",
                    crate::one_line::path(Path::new(path))
                ));
            }
            Ok(_) => {
                orphaned += 1;
                section.push_str(&format!(
                    "\n  orphaned: {} ({allowances})",
                    crate::one_line::path(Path::new(path))
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                // An intermediate component that became a file answers
                // `NotADirectory`, which is the same fact as a missing path.
                orphaned += 1;
                section.push_str(&format!(
                    "\n  orphaned: {} ({allowances})",
                    crate::one_line::path(Path::new(path))
                ));
            }
            Err(error) => {
                unknown += 1;
                section.push_str(&format!(
                    "\n  unknown: {} ({:?})",
                    crate::one_line::path(Path::new(path)),
                    error.kind()
                ));
            }
        }
    }
    if orphaned > 0 {
        section.push_str(&format!(
            "\norphaned: {orphaned} project path(s) no longer exist"
        ));
    }
    if unknown > 0 {
        section.push_str(&format!(
            "\nunknown: {unknown} project path(s) could not be checked"
        ));
    }
}

fn plural(count: usize) -> String {
    format!("{count} allowance(s)")
}

/// `YYYY-MM-DD HH:MMZ` in UTC: a record's timestamp does not need seconds, and
/// one rendering serves `doctor` and the `access` ACTION cell.
pub(crate) fn recorded_at(ms: i64) -> String {
    let seconds = ms.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = crate::utc::civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}Z")
}
