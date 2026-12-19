//! The launcher's live allowance controller: session-scope grants, the policy
//! swap that confirms them, and a revoke that only forgets what the runtime
//! confirmed.
//!
//! One policy computation, one writer: every live change derives its policy
//! through [`crate::network::LivePolicyPlan::derive_for`] — the same
//! `EgressAuthority::set_recorded` + `EgressAuthority::policy` the launch used —
//! and only then asks the runtime for a revision. Nothing here constructs a rule.
//!
//! # In memory, and only in memory
//!
//! A [`SessionAllowance`] lives in this struct's `session` table and vanishes at
//! teardown. It is never written to `allowances.json`, `refusals.json` or any
//! other file (R5). A confirmed `--project` grant is written through the facade
//! *after* the runtime confirms it, so a socket that cannot answer leaves the
//! store untouched (R9).
//!
//! # Three states of one entry
//!
//! * `revision: None` — accepted before the runtime attached. The CLI says so,
//!   and the locked attach/flush transition either promotes it or drops it with
//!   a notice.
//! * `revision: Some(1)` — adopted from the project record at boot.
//! * `revision: Some(rev >= 2)` — confirmed by a live swap.

#[cfg(test)]
use std::future::Future as _;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::egress_policy::Allowance;
use crate::network::{LivePolicyPlan, LivePolicyPrecondition};
use crate::project::ProjectDir;
use crate::refusal::RefusalEntry;
use crate::refusal::feed::LiveRefusals;

use super::store::StoreHandle;
use super::{
    AllowanceScope, ProjectAllowance, ProjectRecord, SessionAllowance, grantable_destination,
};

/// The runtime's policy-replacement call, as the launcher holds it.
pub(crate) type PolicyUpdater = Arc<
    dyn Fn(microsandbox::NetworkPolicy) -> BoxFuture<'static, microsandbox::MicrosandboxResult<u64>>
        + Send
        + Sync,
>;

/// One nonblocking sink for controller-generated allowance warnings. Production
/// detaches stderr through [`crate::session_control::notice`]; tests record the
/// submission at the same seam.
pub(crate) type AllowanceNoticeSubmitter = Arc<dyn Fn(&str) + Send + Sync>;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// How many live entries one session may hold.
///
/// The store bounds itself (`MAX_RECORDS`, `MAX_BYTES`); the live tables had no
/// bound at all, and every entry is a rule in the policy handed to the runtime.
/// Cheap defence in depth with the store's own precedent (CODING_STANDARDS,
/// Configuration and Constants): a grant past this is refused, never dropped.
const MAX_LIVE_ALLOWANCES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockWho {
    Revoke,
    Prompt,
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) enum RevokeEvent {
    LockPending,
    Deleted,
    Completed(RevokeRecordOutcome),
}

#[cfg(test)]
pub(crate) struct RevokeRecordProbe {
    pub(crate) events: tokio::sync::mpsc::UnboundedReceiver<RevokeEvent>,
    pub(crate) deleted: Arc<AtomicBool>,
    pub(crate) completed: tokio::sync::watch::Receiver<Option<RevokeRecordOutcome>>,
}

#[cfg(test)]
pub(crate) struct PromptLockPendingObserver {
    receiver: tokio::sync::mpsc::UnboundedReceiver<()>,
}

#[cfg(test)]
impl PromptLockPendingObserver {
    pub(crate) async fn wait(&mut self) -> bool {
        self.receiver.recv().await.is_some()
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriterKind {
    Record,
    Forget,
}

#[cfg(test)]
pub(super) struct WriterGate {
    target: WriterKind,
    consumed: AtomicBool,
    entered_tx: tokio::sync::watch::Sender<bool>,
    released: (Mutex<bool>, std::sync::Condvar),
    finished_tx: tokio::sync::mpsc::UnboundedSender<WriterKind>,
}

#[cfg(test)]
impl std::fmt::Debug for WriterGate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WriterGate")
    }
}

#[cfg(test)]
impl WriterGate {
    pub(super) fn enter(&self, kind: WriterKind) -> bool {
        if kind == self.target && !self.consumed.swap(true, Ordering::SeqCst) {
            let _ = self.entered_tx.send(true);
            let (lock, condvar) = &self.released;
            let mut released = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            while !*released {
                released = condvar
                    .wait(released)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            true
        } else {
            false
        }
    }

    pub(super) fn finish(&self, kind: WriterKind) {
        let _ = self.finished_tx.send(kind);
    }

    fn release(&self) {
        let (lock, condvar) = &self.released;
        let mut released = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *released = true;
        condvar.notify_all();
    }
}

#[cfg(test)]
pub(crate) struct WriterGateHandle {
    gate: Arc<WriterGate>,
    entered_rx: tokio::sync::watch::Receiver<bool>,
    finished_rx: tokio::sync::mpsc::UnboundedReceiver<WriterKind>,
}

#[cfg(test)]
impl WriterGateHandle {
    pub(crate) async fn wait_entered(&mut self) {
        let _ = self.entered_rx.wait_for(|entered| *entered).await;
    }

    pub(crate) fn release(&self) {
        self.gate.release();
    }

    pub(crate) async fn wait_finished(&mut self, kind: WriterKind) -> bool {
        loop {
            match self.finished_rx.recv().await {
                Some(seen) if seen == kind => return true,
                Some(_) => continue,
                None => return false,
            }
        }
    }
}

#[cfg(test)]
impl Drop for WriterGateHandle {
    fn drop(&mut self) {
        self.release();
    }
}

/// Why a grant became a next-launch record instead of a live swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum NextLaunchReason {
    /// The runtime is older than `network_policy_update`.
    RuntimeUnsupported,
    /// The destination would add a TLS-intercepted port the launch did not fix.
    InterceptedPortsFixedAtLaunch,
    /// The session has ended, so a late authorized prompt answer records the
    /// project allowance for the next launch and cannot change this session.
    SessionEnding,
}

/// Why a grant was refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum GrantRefusalReason {
    HostProxyInUse,
    InterceptedPortsFixedAtLaunch,
    /// The request names no destination, its spelling is not an allowance, or
    /// the named refusal does not exist in this session or cannot become one.
    NotAllowable {
        message: String,
    },
    /// The runtime failed operationally: neither memory nor the store changed.
    RuntimeFailed {
        message: String,
    },
    /// The store write failed.
    Store {
        message: String,
    },
    /// This session already holds the maximum number of live allowances.
    Full {
        limit: usize,
    },
    /// This session is ending: its teardown has begun, so nothing may change its
    /// policy any more (#501 slice 4 B5, F1).
    ///
    /// The gate is taken under the operation lock, before the final record is
    /// written, so a grant either committed *before* the record said the session
    /// ended or is refused after it. Without it, a concurrent `access allow` could
    /// commit into a session whose persisted record already claimed it was over, and
    /// the next launch would read a record that never described what happened.
    SessionEnding,
}

/// What one `grant` did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum GrantResult {
    Applied {
        destination: String,
        revision: u64,
        recorded_ms: i64,
    },
    /// The runtime confirmed the swap, but the store write failed: the entry stays
    /// in force in the sandbox, demoted in memory to session scope (Ruling 2, N2).
    AppliedNotRecorded {
        destination: String,
        revision: u64,
        recorded_ms: i64,
        message: String,
    },
    /// Recorded for the next launch; nothing changed in this session.
    NextLaunch {
        destination: String,
        recorded_ms: i64,
        reason: NextLaunchReason,
    },
    /// Accepted before the runtime was attached; `flush_queued` decides.
    QueuedForBoot {
        destination: String,
        scope: AllowanceScope,
        recorded_ms: i64,
    },
    Refused {
        reason: GrantRefusalReason,
    },
}

/// What one refusal's grant can offer, from the same derivation a grant uses
/// (#501 slice 3 R7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    /// The launch accepts the destination live: `s` and `p` both work.
    SessionOrProject,
    /// The launch fixed its TLS-intercepted ports at boot, so only a record for
    /// the next launch can admit the destination (#491).
    ProjectNextLaunch,
}

/// What the access prompt's conditional grant did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PromptGrant {
    Reached(GrantResult),
    /// Another surface (a CLI `access allow`, an earlier prompt) answered the
    /// destination first, under this handler's own operation lock. Nothing was
    /// granted, so a queued `p` can never promote a CLI `s` (R19).
    AnsweredElsewhere,
}

/// Why a revoke could not be confirmed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum UnconfirmedReason {
    /// The runtime is older than `network_policy_update`.
    RuntimeUnsupported { message: String },
    /// The sandbox does not exist yet (`SessionEgress::boot < create`).
    SandboxStarting,
    /// The runtime failed operationally.
    RuntimeFailed { message: String },
    /// The narrowed policy could not be expressed, so nothing was sent.
    PolicyNotDerivable { clause: String },
    /// The session is still applying its queued boot grants, so a swap now would
    /// carry allowances the queue has not confirmed (ADR-0066 B03).
    BootPending,
    /// The session has ended (ordinary settlement closed the mutation gate) or
    /// its scheduled attach was abandoned, so this session no longer admits
    /// live mutations.
    SessionEnding,
}

impl RevokeResult {
    /// The v2-v4 wire form of this result. Older launchers use a closed
    /// `UnconfirmedReason` decoder, so a session-ending refusal carries its
    /// precise sentence in the existing generic runtime-failure variant.
    pub(crate) fn for_wire(self) -> Self {
        match self {
            Self::Unconfirmed {
                destination,
                scope,
                reason: UnconfirmedReason::SessionEnding,
            } => Self::Unconfirmed {
                destination,
                scope,
                reason: UnconfirmedReason::RuntimeFailed {
                    message: UnconfirmedReason::SessionEnding.line(),
                },
            },
            other => other,
        }
    }
}

impl UnconfirmedReason {
    /// One escaped sentence, for a terminal. The caller owns the framing.
    pub(crate) fn line(&self) -> String {
        let text = match self {
            Self::RuntimeUnsupported { message } => format!(
                "this runtime cannot replace its network policy ({message})"
            ),
            Self::SandboxStarting => {
                "the sandbox is still starting, so it cannot apply the change yet".to_owned()
            }
            Self::RuntimeFailed { message } => {
                format!("the runtime could not apply the change ({message})")
            }
            Self::PolicyNotDerivable { clause } => {
                format!("the narrowed policy cannot be expressed ({clause})")
            }
            Self::BootPending => {
                "the session is still applying its queued allowances; nothing changed — retry in a moment"
                    .to_owned()
            }
            Self::SessionEnding => {
                "this session has ended, so it can no longer change its policy; relaunch it and revoke the destination again"
                    .to_owned()
            }
        };
        crate::one_line::text(&text).to_string()
    }
}

/// What one `revoke` did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RevokeResult {
    Revoked {
        destination: String,
        scope: AllowanceScope,
        /// The revision the runtime confirmed, or `None` when nothing was sent
        /// (a queued entry that was never in force). A claim of a revision nobody
        /// observed is exactly what A-m01 forbids.
        revision: Option<u64>,
        /// The destination is still in force from the other table or from this
        /// launch's configured authority.
        still_effective: bool,
    },
    /// Nothing in the requested scope named the destination. `still_effective`
    /// says whether the other scope — or this launch's own `--allow-egress` /
    /// `[network]` authority, which a revoke cannot remove — still admits it.
    NotInSession {
        destination: String,
        /// The scope that was asked for, so the sentence can name it.
        scope: AllowanceScope,
        /// The last confirmed revision, if this session ever had one.
        revision: Option<u64>,
        still_effective: bool,
    },
    /// Nothing in memory changed; the caller must say so and exit non-zero.
    Unconfirmed {
        destination: String,
        scope: AllowanceScope,
        reason: UnconfirmedReason,
    },
}

/// The durable-removal scope of a v5 `revoke-record`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RevokeRecordScope {
    Project,
    All,
}

impl RevokeRecordScope {
    pub(crate) fn parse(text: Option<&str>) -> Option<Self> {
        match text {
            None => Some(Self::All),
            Some(text) => text
                .parse::<AllowanceScope>()
                .ok()
                .and_then(Self::from_scope),
        }
    }

    pub(crate) fn from_scope(scope: AllowanceScope) -> Option<Self> {
        match scope {
            AllowanceScope::Project => Some(Self::Project),
            AllowanceScope::All => Some(Self::All),
            AllowanceScope::Session => None,
        }
    }

    pub(crate) fn allowance_scope(self) -> AllowanceScope {
        match self {
            Self::Project => AllowanceScope::Project,
            Self::All => AllowanceScope::All,
        }
    }
}

impl std::fmt::Display for RevokeRecordScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Project => "project",
            Self::All => "all",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RemovedRecord {
    Removed,
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RevokeRecordOutcome {
    RecordRefused {
        message: String,
    },
    Stopped {
        message: String,
    },
    Completed {
        removed: RemovedRecord,
        result: RevokeResult,
    },
}

impl RevokeRecordOutcome {
    pub(crate) fn for_wire(self) -> Self {
        match self {
            Self::Completed { removed, result } => Self::Completed {
                removed,
                result: result.for_wire(),
            },
            other => other,
        }
    }
}

/// One allowance as the socket and the listing render it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WireAllowance {
    pub(crate) destination: Allowance,
    pub(crate) granted_ms: i64,
    pub(crate) revision: Option<u64>,
    pub(crate) not_recorded_error: Option<String>,
}

/// One session's active allowances, as `agent-vm access allowances` reads them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionAllowancesSnapshot {
    pub(crate) session: Vec<WireAllowance>,
    pub(crate) project: Vec<WireAllowance>,
}

/// One active entry: the allowance, its confirmed revision and, for a demoted
/// `--project` grant, why it is not recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveEntry {
    allowance: SessionAllowance,
    /// `Some(1)` for boot-adopted project records; `Some(rev)` (`rev >= 2`) for
    /// confirmed live swaps; `None` only for grants queued before `follow`.
    revision: Option<u64>,
    not_recorded_error: Option<String>,
}

impl ActiveEntry {
    /// An entry the runtime confirmed at `revision`.
    fn confirmed(
        allowance: SessionAllowance,
        revision: u64,
        not_recorded_error: Option<String>,
    ) -> Self {
        Self {
            allowance,
            revision: Some(revision),
            not_recorded_error,
        }
    }

    /// An entry accepted but not applied yet (`revision: None`).
    fn queued(allowance: SessionAllowance) -> Self {
        Self {
            allowance,
            revision: None,
            not_recorded_error: None,
        }
    }

    fn destination(&self) -> &Allowance {
        self.allowance.destination()
    }

    fn wire(&self) -> WireAllowance {
        WireAllowance {
            destination: self.allowance.destination().clone(),
            granted_ms: self.allowance.granted_ms(),
            revision: self.revision,
            not_recorded_error: self.not_recorded_error.clone(),
        }
    }
}

pub(crate) struct State {
    record: ProjectRecord,
    /// Immutable boot baseline: configured ∪ adopted, built once in
    /// [`LiveAllowances::new`]. While a boot queue is pending no accepted swap
    /// can exist (`queued_for_boot` blocks every swap), so a failed or ended
    /// flush can only restore this revision-1 plan.
    baseline: LivePolicyPlan,
    /// Current derived plan, including active `session ∪ project` entries.
    plan: LivePolicyPlan,
    /// The policy `plan` derived. Kept beside the plan so the locked flush body
    /// can hand it to the runtime without recomputing under a lock.
    policy: microsandbox::NetworkPolicy,
    updater: Option<PolicyUpdater>,
    /// `Some(1)` once the runtime attached; `Some(rev)` after a swap.
    policy_revision: Option<u64>,
    queued_for_boot: bool,
    session: Vec<ActiveEntry>,
    project: Vec<ActiveEntry>,
    /// Every destination a grant in this session recorded for the next launch,
    /// in canonical spelling. Sticky and never evicted: it is by design not a
    /// mirror after a revoke (a later serialized revoke does not clear it), and
    /// forgetting an answer would re-ask a destination the user already allowed.
    /// Bounded by the store's own record bound, at which point every unheld
    /// destination counts as answered.
    next_launch: Vec<Allowance>,
}

/// What one `revoke` needs from the state under one lock, so the tables can be
/// proposed on a copy and only committed once the runtime answers.
struct Snapshot {
    updater: Option<PolicyUpdater>,
    session: Vec<ActiveEntry>,
    project: Vec<ActiveEntry>,
    plan: LivePolicyPlan,
    revision: Option<u64>,
    queued_for_boot: bool,
}

impl State {
    fn entries(&self) -> impl Iterator<Item = &ActiveEntry> {
        self.session.iter().chain(self.project.iter())
    }

    fn any_queued(&self) -> bool {
        self.entries().any(|entry| entry.revision.is_none())
    }

    fn combined(&self) -> Vec<Allowance> {
        let mut combined: Vec<Allowance> = Vec::new();
        for entry in self.entries() {
            if !combined.contains(entry.destination()) {
                combined.push(entry.destination().clone());
            }
        }
        combined
    }
}

/// The shared ordering state: abandonment is serialized with irrevocable
/// admission of an updater dispatch, a new mutation, updater installation, or
/// one notice batch. The lock is never held across `op_lock`, SDK calls, or
/// notice delivery.
struct Admission {
    abandoned: bool,
}

/// The live allowance controller one session owns behind an `Arc`.
pub(crate) struct LiveAllowances {
    /// Serializes this launcher's own `grant`, `grant_unless_answered`,
    /// `revoke`, `revoke_record` and boot flush, so two of them cannot derive
    /// from the same plan or record and commit out of order (first writer wins).
    ///
    /// Lock order is `op_lock` then the store file lock. Durable
    /// `revoke_record_locked` forgets the project record and revokes live entries
    /// under this one lock in a controller-owned task, so a connection abort
    /// cannot drop the guard while the blocking writer runs. That guarantee is
    /// limited to connection cancellation while the runtime is alive; runtime
    /// shutdown may drop the async task and guard while the store's own flock and
    /// atomic replace still order individual writes. A v2 grant handler aborted
    /// after its blocking record write entered can let that write outlive the
    /// handler's guard and land after a later v5 revoke; that predecessor case is
    /// explicitly excluded.
    op_lock: AsyncMutex<()>,
    #[cfg(test)]
    revoke_events: Mutex<Option<tokio::sync::mpsc::UnboundedSender<RevokeEvent>>>,
    #[cfg(test)]
    revoke_deleted: Arc<AtomicBool>,
    #[cfg(test)]
    revoke_completed: tokio::sync::watch::Sender<Option<RevokeRecordOutcome>>,
    #[cfg(test)]
    prompt_lock_pending: Mutex<Option<tokio::sync::mpsc::UnboundedSender<()>>>,
    /// Set under `op_lock` when the session's teardown begins, and read under it by
    /// every grant: the one gate that makes "no mutation commits after the final
    /// record" true rather than likely (B5, F1).
    ending: std::sync::atomic::AtomicBool,
    /// Wake signal for abandonment. The authoritative fence is `admission`;
    /// this only wakes attach work still waiting on a gate or `op_lock`.
    abandoned: tokio::sync::watch::Sender<bool>,
    /// The one ordering point serializing abandonment with admission of an
    /// updater dispatch, a new session-local mutation, updater installation, or
    /// one notice batch.
    admission: Mutex<Admission>,
    state: Mutex<State>,
    /// A wakeup only: every grant that left an allowance behind sends its
    /// canonical destination, so the prompt can drop the question it belongs to
    /// without polling. Correctness is [`LiveAllowances::answered`] and the
    /// conditional grant, never this channel.
    answers: tokio::sync::broadcast::Sender<String>,
    /// Test-only pause before a no-dispatch project store write, so a test can
    /// abandon the session while the write is still unadmitted.
    #[cfg(test)]
    write_gate: Mutex<Option<WriteGate>>,
    /// Test-only pause before an external `grant` acquires `op_lock`, to prove
    /// admission on the two sides of the attach cutover.
    #[cfg(test)]
    admission_gate: Mutex<Option<AdmissionGate>>,
    /// Test-only pause before an updater dispatch is admitted.
    #[cfg(test)]
    dispatch_gate: Mutex<Option<PauseGate>>,
    /// Test-only pause before a notice batch is admitted.
    #[cfg(test)]
    submission_gate: Mutex<Option<PauseGate>>,
    /// Test-only pause before the scheduled attach installs its updater.
    #[cfg(test)]
    install_gate: Mutex<Option<PauseGate>>,
    /// Test-only pause after a project store write completes, before the
    /// post-write admission check and live-table commit.
    #[cfg(test)]
    store_gate: Mutex<Option<PauseGate>>,
    /// Test-only pause before live-branch updater dispatch admission.
    #[cfg(test)]
    grant_dispatch_gate: Mutex<Option<PauseGate>>,
}

/// How many answer wakeups a subscriber may fall behind before it is told it
/// lagged. Small because a lagging subscriber re-checks `answered()` instead.
const ANSWER_BUFFER: usize = 16;

impl LiveAllowances {
    pub(crate) fn new(
        project: &ProjectDir,
        store: StoreHandle,
        baseline: LivePolicyPlan,
        adopted: &[ProjectAllowance],
    ) -> Arc<Self> {
        let policy = baseline.policy();
        let (answers, _) = tokio::sync::broadcast::channel(ANSWER_BUFFER);
        let (abandoned, _) = tokio::sync::watch::channel(false);
        let project_entries = adopted
            .iter()
            .map(|allowance| ActiveEntry {
                allowance: SessionAllowance::new(
                    allowance.destination().clone(),
                    allowance.recorded_ms(),
                ),
                revision: Some(1),
                not_recorded_error: None,
            })
            .collect();
        #[cfg(test)]
        let (revoke_completed, _) = tokio::sync::watch::channel(None);
        Arc::new(Self {
            op_lock: AsyncMutex::new(()),
            #[cfg(test)]
            revoke_events: Mutex::new(None),
            #[cfg(test)]
            revoke_deleted: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            revoke_completed,
            #[cfg(test)]
            prompt_lock_pending: Mutex::new(None),
            ending: std::sync::atomic::AtomicBool::new(false),
            abandoned,
            admission: Mutex::new(Admission { abandoned: false }),
            answers,
            state: Mutex::new(State {
                record: ProjectRecord::new(store, project),
                baseline: baseline.clone(),
                plan: baseline,
                policy,
                updater: None,
                policy_revision: None,
                queued_for_boot: false,
                session: Vec::new(),
                project: project_entries,
                next_launch: Vec::new(),
            }),
            #[cfg(test)]
            write_gate: Mutex::new(None),
            #[cfg(test)]
            admission_gate: Mutex::new(None),
            #[cfg(test)]
            dispatch_gate: Mutex::new(None),
            #[cfg(test)]
            submission_gate: Mutex::new(None),
            #[cfg(test)]
            install_gate: Mutex::new(None),
            #[cfg(test)]
            store_gate: Mutex::new(None),
            #[cfg(test)]
            grant_dispatch_gate: Mutex::new(None),
        })
    }

    /// Attach the runtime under the state lock, for split-seam tests only.
    ///
    /// Production attaches through [`Self::attach_and_flush`], which takes
    /// `op_lock` once. This seam lets a test construct the pending window
    /// (`updater: Some, queued_for_boot: true`) deterministically. Returns whether
    /// a queued grant is waiting for the locked flush body.
    #[cfg(test)]
    pub(crate) fn attach_updater(&self, updater: PolicyUpdater) -> bool {
        let mut state = lock(&self.state);
        state.policy_revision = Some(state.policy_revision.unwrap_or(1));
        state.updater = Some(updater);
        state.queued_for_boot
    }

    /// Apply every queued grant or drop it with warnings, assuming `op_lock` is
    /// held.
    ///
    /// The queue recheck is load-bearing: a delayed flush whose queued entries
    /// were revoked or settled leaves a no-op, so it cannot call the updater
    /// again or roll back an accepted swap. While a queue is pending
    /// `queued_for_boot` blocks every accepted swap, so a failed still-pending
    /// flush can only restore the immutable boot baseline (revision 1).
    async fn flush_queued_locked(&self) -> Vec<String> {
        if self.attachment_abandoned() {
            return Vec::new();
        }
        let (updater, policy) = {
            let mut state = lock(&self.state);
            if !state.any_queued() {
                state.queued_for_boot = false;
                return Vec::new();
            }
            (state.updater.clone(), state.policy.clone())
        };
        let Some(updater) = updater else {
            return Vec::new();
        };
        #[cfg(test)]
        self.pause_at_dispatch_gate().await;
        if !self.admit_irrevocable() {
            return Vec::new();
        }
        match updater(policy).await {
            Ok(revision) => {
                let mut state = lock(&self.state);
                state.policy_revision = Some(revision);
                state.queued_for_boot = false;
                for entry in state.session.iter_mut() {
                    if entry.revision.is_none() {
                        entry.revision = Some(revision);
                    }
                }
                for entry in state.project.iter_mut() {
                    if entry.revision.is_none() {
                        entry.revision = Some(revision);
                    }
                }
                Vec::new()
            }
            Err(error) => {
                let reason = crate::one_line::text(&format!("{error:#}")).to_string();
                let mut warnings = Vec::new();
                let mut state = lock(&self.state);
                for (in_project, entry) in state
                    .session
                    .iter()
                    .map(|entry| (false, entry))
                    .chain(state.project.iter().map(|entry| (true, entry)))
                    .filter(|(_, entry)| entry.revision.is_none())
                    .collect::<Vec<_>>()
                {
                    let destination = crate::config::escape_str(&entry.destination().to_string());
                    warnings.push(if in_project {
                        format!(
                            "warning: queued allowance {destination} was not applied to this session ({reason}); the project grant was recorded when queued; future launches use the current store"
                        )
                    } else {
                        format!(
                            "warning: queued session allowance {destination} was not applied to this session ({reason}); no project record was written"
                        )
                    });
                }
                state.session.retain(|entry| entry.revision.is_some());
                state.project.retain(|entry| entry.revision.is_some());
                state.plan = state.baseline.clone();
                state.policy = state.baseline.policy();
                state.queued_for_boot = false;
                warnings
            }
        }
    }

    /// Test-only unlocked wrapper around the locked flush body, so split-seam
    /// tests and mutation controls can drive a delayed flush.
    #[cfg(test)]
    pub(crate) async fn flush_queued(&self) -> Vec<String> {
        let _op = self.op_lock.lock().await;
        self.flush_queued_locked().await
    }

    /// Attach the runtime and drain any boot queue as one controller-owned
    /// transition serialized with grants/revokes by `op_lock`.
    ///
    /// `ending`, abandonment and updater installation are checked at the shared
    /// ordering point, so an abandoned attach installs no updater and an in-flight
    /// grant queues before this sees the queue while a fresh derivable grant after
    /// this swaps live. Warnings are submitted through the shared nonblocking seam
    /// after the state mutex is released and before `op_lock` is released, so
    /// teardown cannot pass settlement before them.
    pub(crate) async fn attach_and_flush(
        &self,
        updater: PolicyUpdater,
        submit: &AllowanceNoticeSubmitter,
    ) {
        let _op = tokio::select! {
            biased;
            _ = self.wait_attachment_abandoned() => return,
            op = self.op_lock.lock() => op,
        };
        if self.attachment_abandoned() {
            return;
        }
        if self.ending() {
            let warnings = self.drop_queued_for_ended_locked();
            self.submit_warnings(submit, warnings).await;
            return;
        }
        #[cfg(test)]
        self.pause_at_install_gate().await;
        let installed = {
            let admission = lock(&self.admission);
            if admission.abandoned {
                false
            } else {
                let mut state = lock(&self.state);
                state.policy_revision = Some(state.policy_revision.unwrap_or(1));
                state.updater = Some(updater);
                true
            }
        };
        if !installed {
            return;
        }
        let warnings = self.flush_queued_locked().await;
        self.submit_warnings(submit, warnings).await;
    }

    /// Abandon the scheduled attach transition without waiting on `op_lock`.
    ///
    /// Serialized at `admission` with updater installation/dispatch, new
    /// session-local mutations, and notice batches. Cancels attach work still
    /// waiting on a gate or `op_lock`, fences a new updater dispatch, and
    /// suppresses late warning submission. A swap already admitted to the runtime
    /// is left to return; this cannot undo it.
    pub(crate) fn abandon_attachment(&self) {
        let changed = {
            let mut admission = lock(&self.admission);
            if admission.abandoned {
                false
            } else {
                admission.abandoned = true;
                true
            }
        };
        if changed {
            self.abandoned.send_replace(true);
        }
    }

    pub(crate) fn attachment_abandoned(&self) -> bool {
        lock(&self.admission).abandoned
    }

    /// Admit one irrevocable side effect (updater dispatch, mutation commit, or
    /// notice batch) at the shared ordering point. The caller releases the
    /// admission lock before awaiting SDK work or invoking notice callbacks.
    fn admit_irrevocable(&self) -> bool {
        !lock(&self.admission).abandoned
    }

    /// Admit a project store write that has no prior admitted SDK dispatch,
    /// under the shared ordering point and separately from the later live-table
    /// commit. A socket request that loses to abandonment is refused without
    /// writing; an authorized prompt answer may still record once for the next
    /// launch.
    fn admit_undispatched_write(&self, authorized: bool) -> bool {
        let abandoned = lock(&self.admission).abandoned;
        authorized || !abandoned
    }

    /// Submit one warning batch if it is admitted before abandonment. Once
    /// admitted, the whole batch is submitted even if abandonment happens during
    /// the nonblocking delivery callbacks.
    async fn submit_warnings(&self, submit: &AllowanceNoticeSubmitter, warnings: Vec<String>) {
        if warnings.is_empty() {
            return;
        }
        #[cfg(test)]
        self.pause_at_submission_gate().await;
        if !self.admit_irrevocable() {
            return;
        }
        for warning in warnings {
            submit(&warning);
        }
    }

    /// Resolve once this session's scheduled attach has been abandoned.
    pub(crate) async fn wait_attachment_abandoned(&self) {
        let mut receiver = self.abandoned.subscribe();
        let _ = receiver.wait_for(|abandoned| *abandoned).await;
    }

    /// Close the mutation gate and settle any pending boot queue under one
    /// `op_lock` acquisition, so ordinary teardown owns settlement when it wins
    /// the lock before the scheduled attach task runs.
    pub(crate) async fn end_mutations_and_settle(&self, submit: &AllowanceNoticeSubmitter) {
        let _op = self.op_lock.lock().await;
        self.ending.store(true, std::sync::atomic::Ordering::SeqCst);
        let warnings = self.drop_queued_for_ended_locked();
        self.submit_warnings(submit, warnings).await;
    }

    /// Drop every queued entry with one ended-before-application warning each,
    /// assuming `op_lock` is held. Idempotent: the second caller finds an empty
    /// queue and does nothing.
    ///
    /// Restores `plan`/`policy` to the boot baseline only when it actually
    /// discarded a queue; otherwise a successful live swap's current plan is
    /// left unchanged. Adopted and confirmed entries are untouched, so unattached
    /// egress rows stay coherent without entries that no longer exist.
    fn drop_queued_for_ended_locked(&self) -> Vec<String> {
        let mut state = lock(&self.state);
        let had_queue = state.any_queued();
        if !had_queue {
            return Vec::new();
        }
        let mut warnings = Vec::new();
        for (in_project, entry) in state
            .session
            .iter()
            .map(|entry| (false, entry))
            .chain(state.project.iter().map(|entry| (true, entry)))
            .filter(|(_, entry)| entry.revision.is_none())
        {
            let destination = crate::config::escape_str(&entry.destination().to_string());
            warnings.push(if in_project {
                format!(
                    "warning: queued allowance {destination} was not applied to this session: the session ended before it could be applied; the project grant was recorded when queued; future launches use the current store"
                )
            } else {
                format!(
                    "warning: queued session allowance {destination} was not applied to this session: the session ended before it could be applied; no project record was written"
                )
            });
        }
        state.session.retain(|entry| entry.revision.is_some());
        state.project.retain(|entry| entry.revision.is_some());
        state.plan = state.baseline.clone();
        state.policy = state.baseline.policy();
        state.queued_for_boot = false;
        warnings
    }

    /// Grant one destination, to this session and optionally the project.
    ///
    /// This is one of the socket entry points, so it reads the ending gate under
    /// `op_lock` (B5, F1): a mutation arriving from *outside* after the teardown
    /// began must not commit, or a record that says the session ended could be
    /// followed by a change it never described. [`LiveAllowances::revoke`] reads the
    /// same gate, while [`LiveAllowances::grant_unless_answered`] deliberately
    /// skips it — that is the session's own answer, given while its question was up.
    pub(crate) async fn grant(
        &self,
        destination: Option<&str>,
        scope: AllowanceScope,
        now_ms: i64,
    ) -> GrantResult {
        #[cfg(test)]
        self.pause_before_grant_admission().await;
        let _op = self.op_lock.lock().await;
        if self.ending() || self.attachment_abandoned() {
            return self.ended_refusal();
        }
        let Some(text) = destination else {
            return GrantResult::Refused {
                reason: GrantRefusalReason::NotAllowable {
                    message: "the request names no destination".to_owned(),
                },
            };
        };
        let destination = match Allowance::parse(text) {
            Ok(destination) => destination,
            Err(error) => {
                return GrantResult::Refused {
                    reason: GrantRefusalReason::NotAllowable {
                        message: format!("{error}"),
                    },
                };
            }
        };
        self.grant_locked(&destination, scope, now_ms, false).await
    }

    /// Whether the gate is closed. Read under `op_lock` by the two socket entry
    /// points, [`Self::grant`] and [`Self::revoke`]; [`Self::grant_unless_answered`]
    /// (the authorized prompt answer) deliberately bypasses it.
    fn ending(&self) -> bool {
        self.ending.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn ended_refusal(&self) -> GrantResult {
        GrantResult::Refused {
            reason: GrantRefusalReason::SessionEnding,
        }
    }

    /// The access prompt's grant (`agent-vm#501` slice 3 §4.2, R19).
    ///
    /// The same handler, with one extra precondition under the same lock: a
    /// destination another surface already answered is reported, never granted
    /// again. That is what keeps a prompt `p` queued behind a CLI `s` from
    /// promoting it to a project record, and it needs no ordering between the two
    /// because both pass through this lock.
    ///
    /// Not gated by [`LiveAllowances::end_mutations_and_settle`], unlike [`Self::grant`]: this
    /// answer was given while the question was up, and R29 says a grant the operator
    /// authorised is not cancelled by the session's end — a project record may land
    /// late, and the session's own record never claimed it was applied.
    pub(crate) async fn grant_unless_answered(
        &self,
        live_refusals: &LiveRefusals,
        id: &str,
        scope: AllowanceScope,
        now_ms: i64,
    ) -> PromptGrant {
        let _op = self.lock_op(LockWho::Prompt).await;
        let destination = match resolve_entry(live_refusals, id) {
            Ok(destination) => destination,
            Err(reason) => return PromptGrant::Reached(GrantResult::Refused { reason }),
        };
        if self.answered(&destination) {
            return PromptGrant::AnsweredElsewhere;
        }
        PromptGrant::Reached(self.grant_locked(&destination, scope, now_ms, true).await)
    }

    /// Whether this session's live tables hold `destination`, at any scope and
    /// whether or not the runtime has confirmed it yet. `answered` is built on it;
    /// the prompt's own postconditions talk in this term.
    #[allow(dead_code)]
    pub(crate) fn holds(&self, destination: &Allowance) -> bool {
        holds_locked(&lock(&self.state), destination)
    }

    /// R5/R19's "already answered": held now, recorded for the next launch by a
    /// grant in this session, or the answer set is full.
    pub(crate) fn answered(&self, destination: &Allowance) -> bool {
        answered_locked(&lock(&self.state), destination)
    }

    /// Whether a grant could offer `s` and `p`, or only a next-launch record.
    ///
    /// The precondition half of the one derivation and nothing else: no step of
    /// the policy is built here, so the prompt's offer cannot disagree with what a
    /// grant would do.
    pub(crate) fn offer(&self, destination: &Allowance) -> Result<Offer, LivePolicyPrecondition> {
        offer_locked(&lock(&self.state), destination)
    }

    /// Acquire the allowances state lock, for the authoritative-answer
    /// fence. The caller evaluates [`answered_locked`]/[`offer_locked`] on the
    /// returned guard and then acquires the live lock (allowances state -> live
    /// lock, never reverse) before committing.
    pub(crate) fn state_guard(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Destination spells a grant has left behind, as wakeups. A lagged receiver
    /// re-checks [`Self::answered`] rather than trusting the channel.
    pub(crate) fn subscribe_answers(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.answers.subscribe()
    }

    /// The grant body, assuming `op_lock` is held: `grant` and
    /// `grant_unless_answered` are the two entry points, and neither can observe
    /// the other half-way.
    async fn grant_locked(
        &self,
        destination: &Allowance,
        scope: AllowanceScope,
        now_ms: i64,
        authorized: bool,
    ) -> GrantResult {
        if scope == AllowanceScope::All {
            return GrantResult::Refused {
                reason: GrantRefusalReason::NotAllowable {
                    message: "`all` is not a grant scope; use session or project".to_owned(),
                },
            };
        }
        let result = self
            .grant_resolved(destination, scope, now_ms, authorized)
            .await;
        self.announce(&result);
        result
    }

    /// Record what a grant left behind for the rest of the session, and wake the
    /// prompt. Only a `NextLaunch` result adds to the answered set: every other
    /// result leaves an entry in one of the live tables, which `answered` already
    /// sees.
    fn announce(&self, result: &GrantResult) {
        let Some(destination) = result.allowed() else {
            return;
        };
        if let GrantResult::NextLaunch { .. } = result
            && let Ok(allowance) = Allowance::parse(destination)
        {
            let mut state = lock(&self.state);
            if !state.next_launch.contains(&allowance)
                && state.next_launch.len() < super::MAX_RECORDS
            {
                state.next_launch.push(allowance);
            }
        }
        // `send` fails only when no prompt is listening; the answer still stands.
        let _ = self.answers.send(destination.to_owned());
    }

    /// Report the durable result of a project record write that already
    /// succeeded, without writing it again.
    fn next_launch_from_receipt(destination: &Allowance, outcome: ProjectAllowance) -> GrantResult {
        GrantResult::NextLaunch {
            destination: destination.to_string(),
            recorded_ms: outcome.recorded_ms(),
            reason: NextLaunchReason::SessionEnding,
        }
    }

    /// Settle a grant that finds the session's mutation gate closed: nothing may
    /// change this session, and only an authorized prompt answer may still write a
    /// project record for the next launch. A socket request with no admitted write
    /// or dispatch is refused without touching the store.
    async fn ended_grant(
        &self,
        destination: &Allowance,
        scope: AllowanceScope,
        now_ms: i64,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        if scope != AllowanceScope::Project || !authorized {
            return GrantResult::Refused {
                reason: GrantRefusalReason::SessionEnding,
            };
        }
        match record.record(destination, now_ms).await {
            Ok(outcome) => Self::next_launch_from_receipt(destination, outcome),
            Err(error) => GrantResult::Refused {
                reason: GrantRefusalReason::Store {
                    message: error.to_string(),
                },
            },
        }
    }

    /// The grant proper.
    async fn grant_resolved(
        &self,
        destination: &Allowance,
        scope: AllowanceScope,
        now_ms: i64,
        authorized: bool,
    ) -> GrantResult {
        let destination = destination.clone();
        let (record, already, held) = {
            let state = lock(&self.state);
            let already = state
                .entries()
                .find(|item| item.destination() == &destination)
                .cloned();
            (
                state.record.clone(),
                already,
                state.session.len() + state.project.len(),
            )
        };

        // First writer wins: an allowance this session already holds is not
        // re-applied, so a duplicate `grant` costs no runtime call (R7, M4).
        if let Some(entry) = already {
            return self
                .settle_existing(entry, &destination, scope, &record, authorized)
                .await;
        }

        // The prompt's own answer bypasses the ending gate, but an ended or
        // abandoned session cannot drain a queue or swap its policy. A project
        // answer still records the durable allowance for the next launch; a
        // session answer is refused.
        if self.ending() || self.attachment_abandoned() {
            return self
                .ended_grant(&destination, scope, now_ms, &record, authorized)
                .await;
        }

        // The live tables are bounded like the store's own, and refused rather
        // than silently dropped: every entry is a rule the runtime would enforce.
        if held >= MAX_LIVE_ALLOWANCES {
            return GrantResult::Refused {
                reason: GrantRefusalReason::Full {
                    limit: MAX_LIVE_ALLOWANCES,
                },
            };
        }

        let (updater, plan, queued_for_boot) = {
            let state = lock(&self.state);
            (
                state.updater.clone(),
                state.plan.clone(),
                state.queued_for_boot,
            )
        };
        // A swap may not carry an entry the runtime has not confirmed: while the
        // boot flush is pending, its queue is the only writer of that policy, so a
        // grant in the window is queued exactly as it would be before `follow`
        // (B03). A swap that won this lock first would leave memory and runtime
        // disagreeing as soon as the flush failed.
        let updater = if queued_for_boot { None } else { updater };
        let mut combined = {
            let state = lock(&self.state);
            state.combined()
        };
        combined.push(destination.clone());

        let derived = plan.derive_for(combined);
        let (next_plan, policy) = match derived {
            Ok(derived) => derived,
            Err(LivePolicyPrecondition::HostProxyInUse) => {
                return GrantResult::Refused {
                    reason: GrantRefusalReason::HostProxyInUse,
                };
            }
            Err(LivePolicyPrecondition::InterceptedPortsFixedAtLaunch) => {
                return self
                    .defer_or_refuse(
                        &destination,
                        scope,
                        NextLaunchReason::InterceptedPortsFixedAtLaunch,
                        now_ms,
                        &record,
                        authorized,
                    )
                    .await;
            }
        };

        let Some(updater) = updater else {
            // Pre-`follow` (or with the boot queue still pending): record first if
            // the grant is a project one, then queue it. The attach transition
            // either promotes it or drops it with a notice.
            if scope == AllowanceScope::Project {
                #[cfg(test)]
                self.pause_before_write_admission().await;
                if !self.admit_undispatched_write(authorized) {
                    return self.ended_refusal();
                }
                match record.record(&destination, now_ms).await {
                    Ok(outcome) => {
                        #[cfg(test)]
                        self.pause_after_store_write().await;
                        if !self.admit_irrevocable() {
                            return Self::next_launch_from_receipt(&destination, outcome);
                        }
                        self.queue_grant(
                            destination.clone(),
                            AllowanceScope::Project,
                            outcome.recorded_ms(),
                            next_plan,
                            policy,
                        );
                        return GrantResult::QueuedForBoot {
                            destination: destination.to_string(),
                            scope: AllowanceScope::Project,
                            recorded_ms: outcome.recorded_ms(),
                        };
                    }
                    Err(error) => {
                        return GrantResult::Refused {
                            reason: GrantRefusalReason::Store {
                                message: error.to_string(),
                            },
                        };
                    }
                }
            }
            if !self.admit_irrevocable() {
                return self
                    .ended_grant(&destination, scope, now_ms, &record, authorized)
                    .await;
            }
            self.queue_grant(
                destination.clone(),
                AllowanceScope::Session,
                now_ms,
                next_plan,
                policy,
            );
            return GrantResult::QueuedForBoot {
                destination: destination.to_string(),
                scope: AllowanceScope::Session,
                recorded_ms: now_ms,
            };
        };

        #[cfg(test)]
        self.pause_at_grant_dispatch_admission_gate().await;
        if !self.admit_irrevocable() {
            return self
                .ended_grant(&destination, scope, now_ms, &record, authorized)
                .await;
        }
        match updater(policy.clone()).await {
            Ok(revision) => {
                if scope == AllowanceScope::Project {
                    // In force before the record: the runtime has confirmed the
                    // entry, so `access egress` must answer with it while the
                    // lock-protected write runs. It stays in the session table
                    // until a record exists, which is the honest scope R9/AC13
                    // allows.
                    self.commit_grant(
                        AllowanceScope::Session,
                        ActiveEntry::confirmed(
                            SessionAllowance::new(destination.clone(), now_ms),
                            revision,
                            None,
                        ),
                        next_plan,
                        policy,
                    );
                    match record.record(&destination, now_ms).await {
                        Ok(outcome) => {
                            #[cfg(test)]
                            self.pause_after_store_write().await;
                            if !self.admit_irrevocable() {
                                return Self::next_launch_from_receipt(&destination, outcome);
                            }
                            self.promote_to_project(&destination, outcome.recorded_ms(), revision);
                            GrantResult::Applied {
                                destination: destination.to_string(),
                                revision,
                                recorded_ms: outcome.recorded_ms(),
                            }
                        }
                        Err(error) => {
                            #[cfg(test)]
                            self.pause_after_store_write().await;
                            // Demote in place: the sandbox has it, the project
                            // does not, and every later render must say so. The
                            // runtime already confirmed this grant, so the reply
                            // reports that revision and the store error even
                            // when abandonment denies the metadata change.
                            let message = error.to_string();
                            if self.admit_irrevocable() {
                                self.mark_not_recorded(&destination, &message);
                            }
                            GrantResult::AppliedNotRecorded {
                                destination: destination.to_string(),
                                revision,
                                recorded_ms: now_ms,
                                message,
                            }
                        }
                    }
                } else {
                    self.commit_grant(
                        AllowanceScope::Session,
                        ActiveEntry::confirmed(
                            SessionAllowance::new(destination.clone(), now_ms),
                            revision,
                            None,
                        ),
                        next_plan,
                        policy,
                    );
                    GrantResult::Applied {
                        destination: destination.to_string(),
                        revision,
                        recorded_ms: now_ms,
                    }
                }
            }
            Err(microsandbox::MicrosandboxError::Unsupported { .. }) => {
                match record.record(&destination, now_ms).await {
                    Ok(outcome) => GrantResult::NextLaunch {
                        destination: destination.to_string(),
                        recorded_ms: outcome.recorded_ms(),
                        reason: NextLaunchReason::RuntimeUnsupported,
                    },
                    Err(error) => GrantResult::Refused {
                        reason: GrantRefusalReason::Store {
                            message: error.to_string(),
                        },
                    },
                }
            }
            Err(other) => {
                // The branch below is deliberately never taken, and deliberately
                // present: recording a project allowance on a *failed* runtime
                // swap would write a record no runtime confirmed (R9, AC13), and
                // the switch is the mutation control's anchor
                // (`grant-failed-writes-project-record`, plan §8.7) — flipping it
                // to `true` must be caught by
                // `project_grant_writes_no_record_when_live_session_cannot_confirm`.
                // Deleting the branch would delete the check.
                let record_on_runtime_failure = false;
                if record_on_runtime_failure && scope == AllowanceScope::Project {
                    let _ = record.record(&destination, now_ms).await;
                }
                GrantResult::Refused {
                    reason: GrantRefusalReason::RuntimeFailed {
                        message: crate::one_line::text(&format!("{other:#}")).to_string(),
                    },
                }
            }
        }
    }

    /// Revoke one destination from this session, the project, or both.
    pub(crate) async fn revoke(
        &self,
        destination: &Allowance,
        scope: AllowanceScope,
    ) -> RevokeResult {
        let _op = self.lock_op(LockWho::Revoke).await;
        self.revoke_locked(destination, scope).await
    }

    async fn revoke_locked(&self, destination: &Allowance, scope: AllowanceScope) -> RevokeResult {
        if self.ending() || self.attachment_abandoned() {
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::SessionEnding,
            };
        }
        let snapshot = {
            let state = lock(&self.state);
            Snapshot {
                updater: state.updater.clone(),
                session: state.session.clone(),
                project: state.project.clone(),
                plan: state.plan.clone(),
                revision: state.policy_revision,
                queued_for_boot: state.queued_for_boot,
            }
        };
        let mut next_session = snapshot.session;
        let mut next_project = snapshot.project;
        let removed_confirmed = {
            let confirmed = |entries: &[ActiveEntry]| {
                entries
                    .iter()
                    .any(|entry| entry.destination() == destination && entry.revision.is_some())
            };
            (scope.removes_session() && confirmed(&next_session))
                || (scope.removes_project() && confirmed(&next_project))
        };
        let before_session = next_session.len();
        let before_project = next_project.len();
        if scope.removes_session() {
            next_session.retain(|entry| entry.destination() != destination);
        }
        if scope.removes_project() {
            next_project.retain(|entry| entry.destination() != destination);
        }
        let removed = next_session.len() != before_session || next_project.len() != before_project;
        if !removed {
            // What is in force is a fact about the **policy**, not about the
            // tables: this launch's own `--allow-egress` / `[network]` authority
            // cannot be revoked from here, so a destination it admits is still
            // allowed even though no allowance names it (ADR-0066 §7, B01).
            let still_effective = snapshot.plan.is_configured(destination)
                || next_session
                    .iter()
                    .chain(next_project.iter())
                    .any(|entry| entry.destination() == destination);
            return RevokeResult::NotInSession {
                destination: destination.to_string(),
                scope,
                revision: snapshot.revision,
                still_effective,
            };
        }
        // A queued entry (`revision: None`) is not in force yet: dropping only
        // entries that were never confirmed needs no runtime call and no policy
        // swap. A *confirmed* removed entry always needs one, or memory would
        // forget an allowance the sandbox still enforces.
        let only_queued = !removed_confirmed;
        let mut combined: Vec<Allowance> = Vec::new();
        for entry in next_session.iter().chain(next_project.iter()) {
            if !combined.contains(entry.destination()) {
                combined.push(entry.destination().clone());
            }
        }
        let derived = match snapshot.plan.derive_for(combined) {
            Ok(derived) => derived,
            Err(precondition) => {
                return RevokeResult::Unconfirmed {
                    destination: destination.to_string(),
                    scope,
                    reason: UnconfirmedReason::PolicyNotDerivable {
                        clause: precondition.clause().to_owned(),
                    },
                };
            }
        };
        if only_queued {
            if !self.admit_irrevocable() {
                return RevokeResult::Unconfirmed {
                    destination: destination.to_string(),
                    scope,
                    reason: UnconfirmedReason::SessionEnding,
                };
            }
            // Dropping an entry that was never in force needs no runtime call: the
            // plan narrows, and whichever writer owns the policy next (the boot
            // flush, or the next swap) sends the narrowed set. Nothing was in
            // force, so there is no revision to report.
            let still_effective = derived.0.is_configured(destination);
            let mut state = lock(&self.state);
            state.session = next_session;
            state.project = next_project;
            state.plan = derived.0;
            state.policy = derived.1;
            state.queued_for_boot = state.any_queued();
            return RevokeResult::Revoked {
                destination: destination.to_string(),
                scope,
                revision: None,
                still_effective,
            };
        }
        let Some(updater) = snapshot.updater else {
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::SandboxStarting,
            };
        };
        if snapshot.queued_for_boot {
            // A swap now would carry entries the boot flush has not confirmed, and
            // that flush is the only writer of the pending policy (B03). A queued
            // entry was already droppable above; a *confirmed* one cannot be
            // removed until the queue has settled.
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::BootPending,
            };
        }
        if !self.admit_irrevocable() {
            return RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::SessionEnding,
            };
        }
        match updater(derived.1.clone()).await {
            Ok(revision) => {
                // What remains in force is a fact about the derived policy, not
                // only about the tables: the launch's configured authority cannot
                // be revoked, so it still admits the destination.
                let still_effective = derived.0.is_configured(destination)
                    || next_session
                        .iter()
                        .chain(next_project.iter())
                        .any(|entry| entry.destination() == destination);
                let mut state = lock(&self.state);
                state.session = next_session;
                state.project = next_project;
                state.plan = derived.0.clone();
                state.policy = derived.1.clone();
                state.policy_revision = Some(revision);
                state.queued_for_boot = state.any_queued();
                RevokeResult::Revoked {
                    destination: destination.to_string(),
                    scope,
                    revision: Some(revision),
                    still_effective,
                }
            }
            Err(microsandbox::MicrosandboxError::Unsupported { .. }) => RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::RuntimeUnsupported {
                    message: "this runtime cannot replace its network policy".to_owned(),
                },
            },
            Err(error) => RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope,
                reason: UnconfirmedReason::RuntimeFailed {
                    message: crate::one_line::text(&format!("{error:#}")).to_string(),
                },
            },
        }
    }

    /// Delete the project record and revoke live entries under one controller-owned
    /// task and one `op_lock`, so a concurrent grant cannot land between them.
    pub(crate) async fn revoke_record(
        self: &Arc<Self>,
        destination: &Allowance,
        scope: RevokeRecordScope,
    ) -> RevokeRecordOutcome {
        let controller = Arc::clone(self);
        let destination = destination.clone();
        let task =
            tokio::spawn(async move { controller.revoke_record_locked(destination, scope).await });
        match task.await {
            Ok(outcome) => outcome,
            Err(error) => RevokeRecordOutcome::Stopped {
                message: error.to_string(),
            },
        }
    }

    async fn revoke_record_locked(
        &self,
        destination: Allowance,
        scope: RevokeRecordScope,
    ) -> RevokeRecordOutcome {
        let _op = self.lock_op(LockWho::Revoke).await;
        let record = { lock(&self.state).record.clone() };
        let removed = match record.forget(&destination).await {
            Ok(removed) => removed,
            Err(crate::allowances::WriteError::Stopped(message)) => {
                return RevokeRecordOutcome::Stopped {
                    message: format!("project allowance write stopped: {message}"),
                };
            }
            Err(error) => {
                return RevokeRecordOutcome::RecordRefused {
                    message: error.to_string(),
                };
            }
        };
        #[cfg(test)]
        self.probe_revoke_record_deleted();
        let result = self
            .revoke_locked(&destination, scope.allowance_scope())
            .await;
        let outcome = RevokeRecordOutcome::Completed {
            removed: if removed {
                RemovedRecord::Removed
            } else {
                RemovedRecord::Absent
            },
            result,
        };
        #[cfg(test)]
        self.probe_revoke_record_completed(outcome.clone());
        outcome
    }

    pub(crate) fn store_identity(&self) -> Option<crate::allowances::StoreIdentity> {
        lock(&self.state).record.store_identity()
    }

    #[cfg(not(test))]
    async fn lock_op(&self, _who: LockWho) -> tokio::sync::MutexGuard<'_, ()> {
        self.op_lock.lock().await
    }

    #[cfg(test)]
    async fn lock_op(&self, who: LockWho) -> tokio::sync::MutexGuard<'_, ()> {
        let mut future = Box::pin(self.op_lock.lock());
        futures::future::poll_fn(|cx| {
            let polled = future.as_mut().poll(cx);
            if polled.is_pending() {
                self.probe_op_lock_pending(who);
            }
            polled
        })
        .await
    }

    #[cfg(test)]
    fn probe_op_lock_pending(&self, who: LockWho) {
        match who {
            LockWho::Revoke => {
                if let Some(sender) = lock(&self.revoke_events).as_ref() {
                    let _ = sender.send(RevokeEvent::LockPending);
                }
            }
            LockWho::Prompt => {
                if let Some(sender) = lock(&self.prompt_lock_pending).as_ref() {
                    let _ = sender.send(());
                }
            }
        }
    }

    #[cfg(test)]
    fn probe_revoke_record_deleted(&self) {
        self.revoke_deleted.store(true, Ordering::SeqCst);
        if let Some(sender) = lock(&self.revoke_events).as_ref() {
            let _ = sender.send(RevokeEvent::Deleted);
        }
    }

    #[cfg(test)]
    fn probe_revoke_record_completed(&self, outcome: RevokeRecordOutcome) {
        self.revoke_completed.send_replace(Some(outcome.clone()));
        if let Some(sender) = lock(&self.revoke_events).as_ref() {
            let _ = sender.send(RevokeEvent::Completed(outcome));
        }
    }

    #[cfg(test)]
    pub(crate) fn observe_revoke_record_for_tests(&self) -> RevokeRecordProbe {
        let (sender, events) = tokio::sync::mpsc::unbounded_channel();
        *lock(&self.revoke_events) = Some(sender);
        self.revoke_deleted.store(false, Ordering::SeqCst);
        self.revoke_completed.send_replace(None);
        RevokeRecordProbe {
            events,
            deleted: Arc::clone(&self.revoke_deleted),
            completed: self.revoke_completed.subscribe(),
        }
    }

    #[cfg(test)]
    pub(crate) fn observe_prompt_lock_pending_for_tests(&self) -> PromptLockPendingObserver {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        *lock(&self.prompt_lock_pending) = Some(sender);
        PromptLockPendingObserver { receiver }
    }

    #[cfg(test)]
    pub(crate) fn arm_stopped_forget_for_tests(&self, message: &str) {
        lock(&self.state).record.stop_forget = Some(message.to_owned());
    }

    #[cfg(test)]
    pub(crate) fn arm_writer_gate_for_tests(&self, target: WriterKind) -> WriterGateHandle {
        let (entered_tx, entered_rx) = tokio::sync::watch::channel(false);
        let (finished_tx, finished_rx) = tokio::sync::mpsc::unbounded_channel();
        let gate = Arc::new(WriterGate {
            target,
            consumed: AtomicBool::new(false),
            entered_tx,
            released: (Mutex::new(false), std::sync::Condvar::new()),
            finished_tx,
        });
        {
            let mut state = lock(&self.state);
            state.record.writer_gate = Some(Arc::clone(&gate));
        }
        WriterGateHandle {
            gate,
            entered_rx,
            finished_rx,
        }
    }

    /// This session's active allowances, for the socket's `allowances` op.
    pub(crate) fn snapshot(&self) -> SessionAllowancesSnapshot {
        let state = lock(&self.state);
        SessionAllowancesSnapshot {
            session: state.session.iter().map(ActiveEntry::wire).collect(),
            project: state.project.iter().map(ActiveEntry::wire).collect(),
        }
    }

    /// This session's effective egress, for the socket's `egress` op (#631).
    ///
    /// Once the runtime is attached, applied rows are read from the plan it last
    /// accepted, with the confirmed entries only, so a queued entry can never
    /// widen an applied row; queued entries become their own rows, read from the
    /// pending plan that holds them. Before `follow` attaches the runtime nothing
    /// is in force, so every row is `queued`.
    pub(crate) fn effective_egress(
        &self,
        narrowing: crate::effective_egress::EgressNarrowing,
    ) -> crate::effective_egress::EffectiveEgress {
        use crate::effective_egress::{EffectiveEgress, LiveEntry, RowStatus};
        let state = lock(&self.state);
        let attached = state.policy_revision.is_some();
        // `Some(1)` is the boot-adopted project record, in force since boot; a
        // live swap always confirms at two or more (`apply.rs` header).
        let status = |revision: Option<u64>| match (attached, revision) {
            (false, _) | (true, None) => RowStatus::Queued,
            (true, Some(1)) => RowStatus::Applied,
            (true, Some(revision)) => RowStatus::AppliedAt { revision },
        };
        let live: Vec<LiveEntry> = state
            .session
            .iter()
            .map(|entry| (AllowanceScope::Session, entry))
            .chain(
                state
                    .project
                    .iter()
                    .map(|entry| (AllowanceScope::Project, entry)),
            )
            .map(|(scope, entry)| LiveEntry {
                allowance: entry.destination().clone(),
                scope,
                status: status(entry.revision),
            })
            .collect();
        let (rows, dns) = if attached {
            let (queued, confirmed): (Vec<LiveEntry>, Vec<LiveEntry>) = live
                .into_iter()
                .partition(|entry| entry.status == RowStatus::Queued);
            let applied = if state.queued_for_boot {
                &state.baseline
            } else {
                &state.plan
            };
            let mut rows = applied.egress_rows(&confirmed, RowStatus::Applied);
            rows.extend(state.plan.live_egress_rows(&queued));
            // Stable: each section keeps its applied rows' order, with the
            // section's queued rows after them.
            rows.sort_by_key(|row| row.destination.section());
            (rows, applied.dns_authorization())
        } else {
            (
                state.plan.egress_rows(&live, RowStatus::Queued),
                state.baseline.dns_authorization(),
            )
        };
        EffectiveEgress {
            policy_revision: state.policy_revision,
            rows,
            dns,
            narrowing,
        }
    }

    /// Answer a `grant` for a destination this session already holds.
    ///
    /// Two honesty rules live here. A queued entry is not in force, so it is
    /// answered as queued — but a `--project` request must still leave a record
    /// behind, or say why it did not (B02): the reply the CLI renders claims
    /// "recorded project allowance", and a claim without a record is the one thing
    /// R9/AC13 forbid. A queued reply names the table the entry lives in, not the
    /// scope the caller asked for (m06), so a later `revoke --session-only` does
    /// not contradict what the grant said.
    async fn settle_existing(
        &self,
        entry: ActiveEntry,
        destination: &Allowance,
        scope: AllowanceScope,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        let in_project = {
            let state = lock(&self.state);
            state
                .project
                .iter()
                .any(|item| item.destination() == destination)
        };
        if entry.revision.is_none() {
            return match (scope, in_project) {
                (AllowanceScope::Project, false) => {
                    self.record_queued_as_project(entry, destination, record, authorized)
                        .await
                }
                _ => GrantResult::QueuedForBoot {
                    destination: destination.to_string(),
                    scope: AllowanceScope::of_tables(in_project),
                    recorded_ms: entry.allowance.granted_ms(),
                },
            };
        }
        let revision = entry.revision.unwrap_or(1);
        match scope {
            // Already in force in this session: report it without another swap.
            AllowanceScope::Session | AllowanceScope::All => GrantResult::Applied {
                destination: destination.to_string(),
                revision,
                recorded_ms: entry.allowance.granted_ms(),
            },
            // A project grant already recorded and confirmed: nothing to do.
            AllowanceScope::Project if in_project && entry.not_recorded_error.is_none() => {
                GrantResult::Applied {
                    destination: destination.to_string(),
                    revision,
                    recorded_ms: entry.allowance.granted_ms(),
                }
            }
            // A demoted session grant (or a session-only one) asked for as a
            // project grant: try the store, keeping the session entry.
            AllowanceScope::Project => {
                self.retry_project_record(entry, destination, record, authorized)
                    .await
            }
        }
    }

    /// A `--project` grant that lands on an entry still queued for boot.
    ///
    /// There is no swap to make — the entry is not in force yet — but the record
    /// can be written now, and must be: the reply says `recorded project
    /// allowance`. The entry moves to the project table so the queue flush and
    /// every later render agree with the store.
    async fn record_queued_as_project(
        &self,
        entry: ActiveEntry,
        destination: &Allowance,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(authorized) {
            return self.ended_refusal();
        }
        match record
            .record(destination, entry.allowance.granted_ms())
            .await
        {
            Ok(outcome) => {
                #[cfg(test)]
                self.pause_after_store_write().await;
                if !self.admit_irrevocable() {
                    return Self::next_launch_from_receipt(destination, outcome);
                }
                let mut state = lock(&self.state);
                state
                    .session
                    .retain(|item| item.destination() != destination);
                if !state
                    .project
                    .iter()
                    .any(|item| item.destination() == destination)
                {
                    state
                        .project
                        .push(ActiveEntry::queued(SessionAllowance::new(
                            destination.clone(),
                            outcome.recorded_ms(),
                        )));
                }
                state.queued_for_boot = state.any_queued();
                GrantResult::QueuedForBoot {
                    destination: destination.to_string(),
                    scope: AllowanceScope::Project,
                    recorded_ms: outcome.recorded_ms(),
                }
            }
            // Never claim `recorded` without a record: the caller gets the store's
            // own refusal, and nothing moved between the tables.
            Err(error) => GrantResult::Refused {
                reason: GrantRefusalReason::Store {
                    message: error.to_string(),
                },
            },
        }
    }

    async fn retry_project_record(
        &self,
        entry: ActiveEntry,
        destination: &Allowance,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        let revision = entry.revision.unwrap_or(1);
        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(authorized) {
            return self.ended_refusal();
        }
        match record
            .record(destination, entry.allowance.granted_ms())
            .await
        {
            Ok(outcome) => {
                #[cfg(test)]
                self.pause_after_store_write().await;
                if !self.admit_irrevocable() {
                    return Self::next_launch_from_receipt(destination, outcome);
                }
                let mut state = lock(&self.state);
                if !state
                    .project
                    .iter()
                    .any(|item| item.destination() == destination)
                {
                    state.project.push(ActiveEntry::confirmed(
                        SessionAllowance::new(destination.clone(), outcome.recorded_ms()),
                        revision,
                        None,
                    ));
                }
                state.queued_for_boot = state.any_queued();
                GrantResult::Applied {
                    destination: destination.to_string(),
                    revision,
                    recorded_ms: outcome.recorded_ms(),
                }
            }
            Err(error) => {
                #[cfg(test)]
                self.pause_after_store_write().await;
                // The demotion must outlive the reply: R9/AC13 require *every*
                // later `access` / `access allowances` render to keep saying the
                // session holds it and no record does (A-M02).
                let message = error.to_string();
                if !self.admit_irrevocable() {
                    return GrantResult::Refused {
                        reason: GrantRefusalReason::Store { message },
                    };
                }
                self.mark_not_recorded(destination, &message);
                GrantResult::AppliedNotRecorded {
                    destination: destination.to_string(),
                    revision,
                    recorded_ms: entry.allowance.granted_ms(),
                    message,
                }
            }
        }
    }

    async fn defer_or_refuse(
        &self,
        destination: &Allowance,
        scope: AllowanceScope,
        reason: NextLaunchReason,
        now_ms: i64,
        record: &ProjectRecord,
        authorized: bool,
    ) -> GrantResult {
        if scope == AllowanceScope::Session {
            return GrantResult::Refused {
                reason: GrantRefusalReason::InterceptedPortsFixedAtLaunch,
            };
        }
        #[cfg(test)]
        self.pause_before_write_admission().await;
        if !self.admit_undispatched_write(authorized) {
            return self.ended_refusal();
        }
        match record.record(destination, now_ms).await {
            Ok(outcome) => {
                let reason = if self.admit_irrevocable() {
                    reason
                } else {
                    NextLaunchReason::SessionEnding
                };
                GrantResult::NextLaunch {
                    destination: destination.to_string(),
                    recorded_ms: outcome.recorded_ms(),
                    reason,
                }
            }
            Err(error) => GrantResult::Refused {
                reason: GrantRefusalReason::Store {
                    message: error.to_string(),
                },
            },
        }
    }

    /// Commit one confirmed entry, and the accepted plan, policy and revision so
    /// rendering and later revokes agree with what the runtime confirmed.
    fn commit_grant(
        &self,
        scope: AllowanceScope,
        entry: ActiveEntry,
        next_plan: LivePolicyPlan,
        policy: microsandbox::NetworkPolicy,
    ) {
        let revision = entry.revision;
        let mut state = lock(&self.state);
        match scope {
            AllowanceScope::Session | AllowanceScope::All => state.session.push(entry),
            AllowanceScope::Project => state.project.push(entry),
        }
        state.plan = next_plan;
        state.policy = policy;
        if revision.is_some() {
            state.policy_revision = revision;
        }
        state.queued_for_boot = state.any_queued();
    }

    /// Move a confirmed entry from the session table to the project table once
    /// its record exists.
    ///
    /// The plan and policy need no re-derive: the session ∪ project union is
    /// unchanged, so what the runtime holds is what it held a moment ago.
    fn promote_to_project(&self, destination: &Allowance, recorded_ms: i64, revision: u64) {
        let mut state = lock(&self.state);
        state
            .session
            .retain(|item| item.destination() != destination);
        if !state
            .project
            .iter()
            .any(|item| item.destination() == destination)
        {
            state.project.push(ActiveEntry::confirmed(
                SessionAllowance::new(destination.clone(), recorded_ms),
                revision,
                None,
            ));
        }
        state.queued_for_boot = state.any_queued();
    }

    /// Keep an entry where it is and record why the project has no record of it,
    /// so no later render claims one (R9/AC13).
    fn mark_not_recorded(&self, destination: &Allowance, message: &str) {
        let mut state = lock(&self.state);
        for item in state.session.iter_mut() {
            if item.destination() == destination {
                item.not_recorded_error = Some(message.to_owned());
            }
        }
    }

    fn queue_grant(
        &self,
        destination: Allowance,
        scope: AllowanceScope,
        recorded_ms: i64,
        next_plan: LivePolicyPlan,
        policy: microsandbox::NetworkPolicy,
    ) {
        let mut state = lock(&self.state);
        let entry = ActiveEntry::queued(SessionAllowance::new(destination, recorded_ms));
        match scope {
            AllowanceScope::Session | AllowanceScope::All => state.session.push(entry),
            AllowanceScope::Project => state.project.push(entry),
        }
        state.plan = next_plan;
        state.policy = policy;
        state.queued_for_boot = true;
    }
}

#[cfg(test)]
struct AdmissionGate {
    entered_tx: tokio::sync::watch::Sender<bool>,
    release_rx: tokio::sync::watch::Receiver<bool>,
}

/// Test handle for [`LiveAllowances::arm_grant_admission_gate_for_tests`].
#[cfg(test)]
pub(crate) struct AdmissionHandle {
    entered_rx: tokio::sync::watch::Receiver<bool>,
    release_tx: Option<tokio::sync::watch::Sender<bool>>,
}

#[cfg(test)]
impl AdmissionHandle {
    pub(crate) async fn wait_entered(&mut self) {
        let _ = self.entered_rx.wait_for(|entered| *entered).await;
    }

    pub(crate) fn release(&mut self) {
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
impl Drop for AdmissionHandle {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
struct PauseGate {
    entered_tx: tokio::sync::watch::Sender<bool>,
    release_rx: tokio::sync::watch::Receiver<bool>,
}

/// Shared test handle for the dispatch, submission and install pause gates.
#[cfg(test)]
pub(crate) struct PauseHandle {
    entered_rx: tokio::sync::watch::Receiver<bool>,
    release_tx: Option<tokio::sync::watch::Sender<bool>>,
}

#[cfg(test)]
impl PauseHandle {
    pub(crate) async fn wait_entered(&mut self) {
        let _ = self.entered_rx.wait_for(|entered| *entered).await;
    }

    pub(crate) fn release(&mut self) {
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
impl Drop for PauseHandle {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
fn arm_pause_gate(slot: &Mutex<Option<PauseGate>>) -> PauseHandle {
    let (entered_tx, entered_rx) = tokio::sync::watch::channel(false);
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    *lock(slot) = Some(PauseGate {
        entered_tx,
        release_rx,
    });
    PauseHandle {
        entered_rx,
        release_tx: Some(release_tx),
    }
}

#[cfg(test)]
async fn wait_for_pause_gate(slot: &Mutex<Option<PauseGate>>) {
    let gate = lock(slot).take();
    let Some(gate) = gate else {
        return;
    };
    let _ = gate.entered_tx.send(true);
    let mut release = gate.release_rx;
    let _ = release.wait_for(|released| *released).await;
}

#[cfg(test)]
struct WriteGate {
    entered_tx: tokio::sync::watch::Sender<bool>,
    release_rx: tokio::sync::watch::Receiver<bool>,
}

/// Test handle for [`LiveAllowances::arm_write_gate_for_tests`]: observes the
/// grant entering the pre-write pause and releases it (also on drop).
#[cfg(test)]
pub(crate) struct WriteGateHandle {
    entered_rx: tokio::sync::watch::Receiver<bool>,
    release_tx: Option<tokio::sync::watch::Sender<bool>>,
}

#[cfg(test)]
impl WriteGateHandle {
    pub(crate) async fn wait_entered(&mut self) {
        let _ = self.entered_rx.wait_for(|entered| *entered).await;
    }

    pub(crate) fn release(&mut self) {
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
impl Drop for WriteGateHandle {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
impl LiveAllowances {
    /// The submission lock boundary observed by lifecycle tests: whether
    /// `op_lock` is still held and whether the state mutex is available. Both
    /// probes are nonblocking; callers must run them from the shared submit seam.
    pub(crate) fn notice_submission_lock_state_for_tests(&self) -> (bool, bool) {
        let op_lock_held = self.op_lock.try_lock().is_err();
        let state_mutex_available = self.state.try_lock().is_ok();
        (op_lock_held, state_mutex_available)
    }

    /// Arm a one-shot pause before a no-dispatch project store write.
    pub(crate) fn arm_write_gate_for_tests(&self) -> WriteGateHandle {
        let (entered_tx, entered_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        *lock(&self.write_gate) = Some(WriteGate {
            entered_tx,
            release_rx,
        });
        WriteGateHandle {
            entered_rx,
            release_tx: Some(release_tx),
        }
    }

    async fn pause_before_write_admission(&self) {
        let gate = lock(&self.write_gate).take();
        let Some(gate) = gate else {
            return;
        };
        let _ = gate.entered_tx.send(true);
        let mut release = gate.release_rx;
        let _ = release.wait_for(|released| *released).await;
    }

    /// Arm a one-shot pause before `grant` acquires `op_lock`.
    pub(crate) fn arm_grant_admission_gate_for_tests(&self) -> AdmissionHandle {
        let (entered_tx, entered_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        *lock(&self.admission_gate) = Some(AdmissionGate {
            entered_tx,
            release_rx,
        });
        AdmissionHandle {
            entered_rx,
            release_tx: Some(release_tx),
        }
    }

    async fn pause_before_grant_admission(&self) {
        let gate = lock(&self.admission_gate).take();
        let Some(gate) = gate else {
            return;
        };
        let _ = gate.entered_tx.send(true);
        let mut release = gate.release_rx;
        let _ = release.wait_for(|released| *released).await;
    }

    /// Arm a one-shot pause before an updater dispatch is admitted.
    pub(crate) fn arm_dispatch_gate_for_tests(&self) -> PauseHandle {
        arm_pause_gate(&self.dispatch_gate)
    }

    async fn pause_at_dispatch_gate(&self) {
        wait_for_pause_gate(&self.dispatch_gate).await;
    }

    /// Arm a one-shot pause before a notice batch is admitted.
    pub(crate) fn arm_submission_gate_for_tests(&self) -> PauseHandle {
        arm_pause_gate(&self.submission_gate)
    }

    async fn pause_at_submission_gate(&self) {
        wait_for_pause_gate(&self.submission_gate).await;
    }

    /// Arm a one-shot pause before the scheduled attach installs its updater.
    pub(crate) fn arm_install_gate_for_tests(&self) -> PauseHandle {
        arm_pause_gate(&self.install_gate)
    }

    async fn pause_at_install_gate(&self) {
        wait_for_pause_gate(&self.install_gate).await;
    }

    /// Arm a one-shot pause after a project store write completes.
    pub(crate) fn arm_store_post_write_gate_for_tests(&self) -> PauseHandle {
        arm_pause_gate(&self.store_gate)
    }

    async fn pause_after_store_write(&self) {
        wait_for_pause_gate(&self.store_gate).await;
    }

    /// Arm a one-shot pause before live-branch updater dispatch admission.
    pub(crate) fn arm_grant_dispatch_admission_gate_for_tests(&self) -> PauseHandle {
        arm_pause_gate(&self.grant_dispatch_gate)
    }

    async fn pause_at_grant_dispatch_admission_gate(&self) {
        wait_for_pause_gate(&self.grant_dispatch_gate).await;
    }
}

/// The table half of [`LiveAllowances::holds`], over a state already locked.
fn holds_locked(state: &State, destination: &Allowance) -> bool {
    state
        .entries()
        .any(|entry| entry.destination() == destination)
}

/// R5/R19's "already answered" over an already-locked state: held now, recorded
/// for the next launch by a grant in this session, or the answer set is full.
/// Factored out of [`LiveAllowances::answered`] for the authoritative-answer
/// fence; same semantics, no authority change.
pub(crate) fn answered_locked(state: &State, destination: &Allowance) -> bool {
    holds_locked(state, destination)
        || state.next_launch.contains(destination)
        || state.next_launch.len() >= super::MAX_RECORDS
}

/// The precondition half of [`LiveAllowances::offer`] over an already-locked
/// state, factored out for the fence. Same derivation, no authority change.
pub(crate) fn offer_locked(
    state: &State,
    destination: &Allowance,
) -> Result<Offer, LivePolicyPrecondition> {
    let mut combined = state.combined();
    if !combined.contains(destination) {
        combined.push(destination.clone());
    }
    match state.plan.derive_for(combined) {
        Ok(_) => Ok(Offer::SessionOrProject),
        Err(LivePolicyPrecondition::InterceptedPortsFixedAtLaunch) => Ok(Offer::ProjectNextLaunch),
        Err(other) => Err(other),
    }
}

/// The outcome of the authoritative-answer fence.
pub(crate) enum FenceOutcome<R> {
    /// At least one covered destination is already answered; do not hand off.
    Answered,
    /// None answered; the commit ran under the live lock and returned `R`.
    Committed(R),
}

/// The authoritative-answer fence for an affected handoff.
///
/// Lock order is allowances state -> live lock, never reverse. The state guard
/// is held across the live-lock commit, so a concurrent grant is either observed
/// here (answered) or ordered after the handoff commit. No grant path is added;
/// `covered` lists each covered attempt's canonical destination and `commit` runs
/// under the live lock only when none is answered.
pub(crate) fn fence_affected_handoff<R>(
    allowances: &LiveAllowances,
    live_refusals: &LiveRefusals,
    covered: &[Allowance],
    commit: impl FnOnce(&mut crate::refusal::SessionRefusals) -> R,
) -> FenceOutcome<R> {
    let state = allowances.state_guard();
    if covered
        .iter()
        .any(|destination| answered_locked(&state, destination))
    {
        return FenceOutcome::Answered;
    }
    #[cfg(test)]
    handoff_test_gates::hit(handoff_test_gates::Point::BeforeLiveCommit);
    let result = live_refusals.with_live(commit);
    drop(state);
    FenceOutcome::Committed(result)
}

#[cfg(test)]
pub(crate) mod handoff_test_gates {
    use crate::test_fixtures::gates::{SyncGate, SyncRegistry, arm_sync, hit_sync};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        BeforeLiveCommit,
    }

    static GATES: SyncRegistry<Point> = Mutex::new(Vec::new());

    pub(crate) fn arm(point: Point) -> Arc<SyncGate> {
        arm_sync(&GATES, point, None)
    }

    pub(crate) fn hit(point: Point) {
        hit_sync(&GATES, point, None);
    }
}

/// Resolve the destination one refusal ID names in this session's live feed,
/// through the same [`grantable_destination`] gate.
///
/// The access prompt answers a refusal by ID; the socket's `grant` names a
/// destination directly.
fn resolve_entry(live_refusals: &LiveRefusals, id: &str) -> Result<Allowance, GrantRefusalReason> {
    crate::refusal::announcement::counters::AUTHORITY_LOOKUP_SCAN.bump();
    let snapshot = live_refusals.snapshot();
    let entry: Option<&RefusalEntry> = snapshot.entries.iter().find(|entry| entry.id == id);
    let Some(entry) = entry else {
        return Err(GrantRefusalReason::NotAllowable {
            message: format!("no refusal {id} in this session"),
        });
    };
    grantable_destination(entry).map_err(|error| GrantRefusalReason::NotAllowable {
        message: error.line(),
    })
}

#[cfg(test)]
pub(crate) fn resolve_entry_for_tests(
    live_refusals: &LiveRefusals,
    id: &str,
) -> Result<Allowance, GrantRefusalReason> {
    resolve_entry(live_refusals, id)
}

// ---------------------------------------------------------------------------
// The user-facing sentence of one result
// ---------------------------------------------------------------------------

/// Which stream a rendered line belongs on: a grant's success is the reply, its
/// refusal is the diagnosis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReportStream {
    Out,
    Err,
}

/// One `GrantResult` as a user reads it: the text, where it goes, and the exit
/// status the command reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrantReport {
    pub(crate) text: String,
    pub(crate) stream: ReportStream,
    pub(crate) code: i32,
}

/// ADR-0066 §5's demoted sentence, written once.
///
/// It is a contract, not a string: a `--project` grant the runtime applied and the
/// store could not record must read the same way in the immediate reply and in
/// every later `access` row, and no copy may quietly drop the "not recorded" fact.
/// Five copies of it were how the drift started (C-M1).
pub(crate) fn demoted_sentence(
    destination: &str,
    recorded_ms: i64,
    revision: u64,
    error: &str,
) -> String {
    format!(
        "applied session allowance {} ({}); applied to this session only (rev {revision}), not recorded for the project: {}",
        crate::config::escape_str(destination),
        crate::allowances::recorded_at(recorded_ms),
        crate::config::escape_str(error)
    )
}

impl GrantResult {
    /// The v2-v4 wire form of this result. Older launchers run a closed decoder,
    /// so the internal `SessionEnding` next-launch outcome is reported as the
    /// existing decodable session-ending refusal rather than a new enum tag.
    pub(crate) fn for_wire(self) -> Self {
        match self {
            Self::NextLaunch {
                reason: NextLaunchReason::SessionEnding,
                ..
            } => Self::Refused {
                reason: GrantRefusalReason::SessionEnding,
            },
            other => other,
        }
    }

    /// The sentence the user reads, in one place for both callers: `agent-vm
    /// access allow` prints it and the in-terminal prompt draws it, so the two
    /// surfaces cannot describe one result differently (#501 slice 3 §7.4).
    ///
    /// `target` is the already-rendered session ("session 0a1b2c3d (running)").
    pub(crate) fn report(&self, target: &str, scope: AllowanceScope) -> GrantReport {
        let last_seen = |ms: i64| crate::allowances::recorded_at(ms);
        let escaped = |text: &str| crate::config::escape_str(text);
        match self {
            Self::Applied {
                destination,
                revision,
                recorded_ms,
            } => {
                let destination = escaped(destination);
                let text = match scope {
                    AllowanceScope::Session | AllowanceScope::All => {
                        format!("allowed {destination} for {target} (policy revision {revision})")
                    }
                    AllowanceScope::Project => format!(
                        "allowed {destination} for {target} (policy revision {revision}) and recorded for this project ({})",
                        last_seen(*recorded_ms)
                    ),
                };
                GrantReport {
                    text,
                    stream: ReportStream::Out,
                    code: 0,
                }
            }
            Self::AppliedNotRecorded {
                destination,
                revision,
                recorded_ms,
                message,
            } => GrantReport {
                text: demoted_sentence(destination, *recorded_ms, *revision, message),
                stream: ReportStream::Err,
                code: 1,
            },
            Self::NextLaunch {
                destination,
                recorded_ms,
                reason,
            } => {
                let why = match reason {
                    NextLaunchReason::RuntimeUnsupported => {
                        "this runtime cannot replace its network policy while it runs"
                    }
                    NextLaunchReason::InterceptedPortsFixedAtLaunch => {
                        "TLS-intercepted ports are fixed at launch, so this allowance applies at the next launch"
                    }
                    NextLaunchReason::SessionEnding => {
                        "this session has ended, so the allowance applies at the next launch"
                    }
                };
                GrantReport {
                    text: format!(
                        "recorded {} for this project ({}); {why}",
                        escaped(destination),
                        last_seen(*recorded_ms)
                    ),
                    stream: ReportStream::Out,
                    code: 0,
                }
            }
            Self::QueuedForBoot {
                destination, scope, ..
            } => {
                // Conditional on purpose: the flush may still fail, and then the
                // session says so (Ruling 3, N3).
                let destination = escaped(destination);
                let text = match scope {
                    AllowanceScope::Session | AllowanceScope::All => format!(
                        "accepted {destination} for this session; applied when the session finishes starting — confirm with `agent-vm access allowances`"
                    ),
                    AllowanceScope::Project => format!(
                        "recorded project allowance {destination} and accepted it for this session; applied when the session finishes starting — confirm with `agent-vm access allowances`"
                    ),
                };
                GrantReport {
                    text,
                    stream: ReportStream::Out,
                    code: 0,
                }
            }
            Self::Refused { reason } => {
                let message = match reason {
                    GrantRefusalReason::HostProxyInUse => {
                        "a host HTTP proxy is in use, so this session cannot intercept hostnames"
                            .to_owned()
                    }
                    GrantRefusalReason::InterceptedPortsFixedAtLaunch => {
                        "TLS-intercepted ports are fixed at launch; relaunch with this hostname to intercept it"
                            .to_owned()
                    }
                    GrantRefusalReason::NotAllowable { message } => message.clone(),
                    GrantRefusalReason::RuntimeFailed { message } => {
                        format!("the runtime could not apply the change: {message}")
                    }
                    GrantRefusalReason::Store { message } => {
                        format!("the project allowance record was not written: {message}")
                    }
                    GrantRefusalReason::Full { limit } => format!(
                        "this session already holds {limit} live allowances, the most it can carry; revoke one first"
                    ),
                    GrantRefusalReason::SessionEnding => "this session has ended, so it can no longer change its policy; relaunch it and allow the destination again".to_owned(),
                };
                GrantReport {
                    text: format!("refused: {}", escaped(&message)),
                    stream: ReportStream::Err,
                    code: 1,
                }
            }
        }
    }

    /// The canonical destination when an allowance now exists or was recorded for
    /// the next launch; `None` for a refusal. Drives the prompt's undo line and the
    /// answers wakeup, so neither can name a destination the result did not grant.
    pub(crate) fn allowed(&self) -> Option<&str> {
        match self {
            Self::Applied { destination, .. }
            | Self::AppliedNotRecorded { destination, .. }
            | Self::NextLaunch { destination, .. }
            | Self::QueuedForBoot { destination, .. } => Some(destination),
            Self::Refused { .. } => None,
        }
    }
}
