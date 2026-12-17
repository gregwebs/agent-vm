//! Revoke orchestration: strict durable observation, serialized live revoke,
//! offline direct deletion only on healthy evidence, and legacy session-only v2.

use std::path::{Path, PathBuf};

use super::{
    BeforeChange, LiveWriterRef, LiveWriterSource, RevokeProtocol, RevokeRefusal, RevokeResolution,
    SessionRef, SessionRoster, SessionRow, SessionState, SiblingAction, SiblingContext,
};
use crate::allowances::{
    AllowanceScope, ProjectRecord, ProjectView, RevokeRecordOutcome, RevokeRecordScope,
    RevokeResult, StoreIdentity, WriteError,
};
use crate::egress_policy::Allowance;
use crate::project::ProjectDir;
use crate::refusal::SessionId;
use crate::refusal::log::{HEARTBEAT_STALE_MS, SessionsDir};
use crate::session::ProjectSession;
use crate::session_control::{
    DirectoryObservation, LogObservation, ProbeIssue, RevokeAnswer, RevokeRecordAnswer,
    StrictDiscovery,
};

pub(crate) struct DurableObservation {
    roster: SessionRoster,
    directory: DirectoryObservation,
    log: LogObservation,
    unresolved: Vec<(SessionId, ProbeIssue)>,
    validated_live: Vec<SessionId>,
    live_writers: Vec<LiveWriterRef>,
    warnings: Vec<String>,
}

impl DurableObservation {
    fn from_strict(strict: StrictDiscovery, now_ms: i64) -> Self {
        let discovery = strict.into_discovery();
        let roster = SessionRoster::of(&discovery, now_ms);
        let validated_live: Vec<SessionId> = discovery
            .live
            .iter()
            .map(|snapshot| snapshot.info.id.clone())
            .collect();
        let mut live_writers: Vec<LiveWriterRef> = Vec::new();
        for id in &validated_live {
            if let Some(row) = roster.rows().iter().find(|row| &row.snapshot.info.id == id) {
                live_writers.push(LiveWriterRef {
                    session: row.as_ref(),
                    source: LiveWriterSource::ValidatedLive,
                });
            }
        }
        for row in roster.rows() {
            if row.state == SessionState::RunningNoSocket
                && !live_writers
                    .iter()
                    .any(|writer| writer.session.id == row.snapshot.info.id)
            {
                live_writers.push(LiveWriterRef {
                    session: row.as_ref(),
                    source: LiveWriterSource::Socketless,
                });
            }
        }
        for snapshot in &discovery.logged {
            let fresh = snapshot.ended_ms.is_none()
                && snapshot
                    .heartbeat_ms
                    .is_some_and(|beat| now_ms.saturating_sub(beat) <= HEARTBEAT_STALE_MS);
            if !fresh {
                continue;
            }
            if live_writers
                .iter()
                .any(|writer| writer.session.id == snapshot.info.id)
            {
                continue;
            }
            if let Some(row) = roster
                .rows()
                .iter()
                .find(|row| row.snapshot.info.id == snapshot.info.id)
            {
                live_writers.push(LiveWriterRef {
                    session: row.as_ref(),
                    source: LiveWriterSource::FreshNonEndedLog,
                });
            }
        }
        let mut warnings = discovery.warnings;
        if let Some(notice) = discovery.directory_notice
            && !warnings.contains(&notice)
        {
            warnings.push(notice);
        }
        Self {
            roster,
            directory: discovery.directory,
            log: discovery.log,
            unresolved: discovery.unresolved,
            validated_live,
            live_writers,
            warnings,
        }
    }

    pub(crate) fn roster(&self) -> &SessionRoster {
        &self.roster
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn direct_delete_allowed(&self) -> bool {
        self.directory == crate::session_control::DirectoryObservation::Enumerated
            && matches!(
                self.log,
                crate::session_control::LogObservation::Readable
                    | crate::session_control::LogObservation::InitiallyAbsent
                    | crate::session_control::LogObservation::NoDirectory
            )
            && self.unresolved.is_empty()
            && self.live_writers.is_empty()
    }

    pub(crate) fn resolve(&self, only: Option<&SessionId>) -> RevokeResolution<'_> {
        match only {
            Some(given) => {
                if let Some((_, issue)) = self.unresolved.iter().find(|(id, _)| id == given) {
                    return RevokeResolution::IdentityInvalid {
                        given: given.clone(),
                        issue: *issue,
                    };
                }
                if self.validated_live.contains(given)
                    && let Some(row) = self
                        .roster
                        .rows()
                        .iter()
                        .find(|row| &row.snapshot.info.id == given)
                {
                    return RevokeResolution::Target {
                        row,
                        validated_live: true,
                    };
                }
                if self.direct_delete_allowed() {
                    return match self
                        .roster
                        .rows()
                        .iter()
                        .find(|row| &row.snapshot.info.id == given)
                    {
                        Some(row) => RevokeResolution::Target {
                            row,
                            validated_live: false,
                        },
                        None => RevokeResolution::Unknown {
                            given: given.clone(),
                        },
                    };
                }
                RevokeResolution::SelectionUncertain {
                    given: Some(given.clone()),
                    issues: self.unresolved.clone(),
                    observation: self.directory,
                    log: self.log,
                    live: self.live_writers.clone(),
                }
            }
            None => {
                let healthy_directory = self.directory == DirectoryObservation::Enumerated;
                let healthy_log = matches!(
                    self.log,
                    LogObservation::Readable
                        | LogObservation::InitiallyAbsent
                        | LogObservation::NoDirectory
                );
                let has_non_validated_writer = self
                    .live_writers
                    .iter()
                    .any(|writer| writer.source != LiveWriterSource::ValidatedLive);
                if !healthy_directory
                    || !healthy_log
                    || !self.unresolved.is_empty()
                    || has_non_validated_writer
                {
                    return RevokeResolution::SelectionUncertain {
                        given: None,
                        issues: self.unresolved.clone(),
                        observation: self.directory,
                        log: self.log,
                        live: self.live_writers.clone(),
                    };
                }
                let active: Vec<&SessionRow> = self
                    .validated_live
                    .iter()
                    .filter_map(|id| {
                        self.roster
                            .rows()
                            .iter()
                            .find(|row| &row.snapshot.info.id == id)
                    })
                    .collect();
                match active.len() {
                    0 => RevokeResolution::Offline,
                    1 => RevokeResolution::Target {
                        row: active[0],
                        validated_live: true,
                    },
                    _ => RevokeResolution::Ambiguous { active },
                }
            }
        }
    }
}

enum PreparedScan {
    Absent,
    Observed(DurableObservation),
}

pub(crate) struct PreparedDurable<'a> {
    project: &'a ProjectDir,
    sessions_dir: PathBuf,
    scan: PreparedScan,
}

impl<'a> PreparedDurable<'a> {
    fn absent(project: &'a ProjectDir, sessions_dir: PathBuf) -> Self {
        Self {
            project,
            sessions_dir,
            scan: PreparedScan::Absent,
        }
    }

    fn observed(
        project: &'a ProjectDir,
        sessions_dir: PathBuf,
        observation: DurableObservation,
    ) -> Self {
        Self {
            project,
            sessions_dir,
            scan: PreparedScan::Observed(observation),
        }
    }

    pub(crate) fn project(&self) -> &'a ProjectDir {
        self.project
    }

    pub(crate) fn warnings(&self) -> &[String] {
        match &self.scan {
            PreparedScan::Absent => &[],
            PreparedScan::Observed(observation) => observation.warnings(),
        }
    }

    pub(crate) fn roster(&self) -> Option<&SessionRoster> {
        match &self.scan {
            PreparedScan::Absent => None,
            PreparedScan::Observed(observation) => Some(observation.roster()),
        }
    }

    pub(crate) fn direct_delete_allowed(&self) -> bool {
        match &self.scan {
            PreparedScan::Absent => true,
            PreparedScan::Observed(observation) => observation.direct_delete_allowed(),
        }
    }

    pub(crate) fn resolve(&self, only: Option<&SessionId>) -> RevokeResolution<'_> {
        match &self.scan {
            PreparedScan::Absent => match only {
                Some(given) => RevokeResolution::Unknown {
                    given: given.clone(),
                },
                None => RevokeResolution::Offline,
            },
            PreparedScan::Observed(observation) => observation.resolve(only),
        }
    }

    pub(crate) fn socket_path(&self, id: &SessionId) -> Option<PathBuf> {
        match self.scan {
            PreparedScan::Absent => None,
            PreparedScan::Observed(_) => {
                Some(self.sessions_dir.join(format!("{}.sock", id.as_str())))
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    static PREPARE_AFTER_OPEN_HOOK: std::cell::RefCell<Option<fn(&Path)>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_prepare_after_open_hook_for_tests(hook: Option<fn(&Path)>) {
    PREPARE_AFTER_OPEN_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

/// Prepare the durable revoke observation for one captured project. The sole
/// production open of the project's sessions directory happens here.
pub(crate) fn prepare_durable_revoke<'a>(
    project: &'a ProjectDir,
    now_ms: i64,
) -> anyhow::Result<PreparedDurable<'a>> {
    let session = ProjectSession::for_project(project)?;
    prepare_durable_with_session(project, session, now_ms)
}

#[cfg(test)]
pub(crate) fn prepare_durable_revoke_at_state_root<'p>(
    project: &'p ProjectDir,
    state_root: &Path,
    now_ms: i64,
) -> anyhow::Result<PreparedDurable<'p>> {
    let session = ProjectSession::at_state_root(project, state_root);
    prepare_durable_with_session(project, session, now_ms)
}

fn prepare_durable_with_session<'a>(
    project: &'a ProjectDir,
    session: ProjectSession,
    now_ms: i64,
) -> anyhow::Result<PreparedDurable<'a>> {
    use anyhow::Context as _;
    let sessions_dir = session.sessions_dir();
    let opened = SessionsDir::open(&sessions_dir)
        .with_context(|| format!("reading {}", crate::one_line::path(&sessions_dir)))?;
    let Some(dir) = opened else {
        return Ok(PreparedDurable::absent(project, sessions_dir));
    };
    #[cfg(test)]
    PREPARE_AFTER_OPEN_HOOK.with(|slot| {
        if let Some(hook) = *slot.borrow() {
            hook(&sessions_dir);
        }
    });
    let strict = crate::session_control::discover_revoke(&dir, now_ms);
    let observation = DurableObservation::from_strict(strict, now_ms);
    Ok(PreparedDurable::observed(
        project,
        sessions_dir,
        observation,
    ))
}

pub(crate) enum RevokeRoute {
    SessionOnly,
    Durable(RevokeRecordScope),
}

pub(crate) fn route_revoke_scope(scope: AllowanceScope) -> RevokeRoute {
    match scope {
        AllowanceScope::Session => RevokeRoute::SessionOnly,
        AllowanceScope::Project => RevokeRoute::Durable(RevokeRecordScope::Project),
        AllowanceScope::All => RevokeRoute::Durable(RevokeRecordScope::All),
    }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum RevokeRequest<'a> {
    Durable(DurableRevokeRequest<'a>),
    SessionOnly(SessionOnlyRevokeRequest<'a>),
}

pub(crate) struct DurableRevokeRequest<'a> {
    pub(crate) allowances: &'a ProjectView,
    pub(crate) destination: Allowance,
    pub(crate) scope: RevokeRecordScope,
    pub(crate) wanted: Option<&'a SessionId>,
    pub(crate) prepared: PreparedDurable<'a>,
}

pub(crate) struct SessionOnlyRevokeRequest<'a> {
    pub(crate) dir: Option<&'a SessionsDir>,
    pub(crate) roster: &'a SessionRoster,
    pub(crate) destination: Allowance,
    pub(crate) wanted: Option<&'a SessionId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DurableDelete {
    NotRequested,
    Removed,
    Absent,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotConfirmKind {
    NoSocket,
    State(SessionState),
}

pub(crate) struct RevokeReport {
    pub(crate) siblings: Option<SiblingContext>,
    pub(crate) outcome: RevokeOutcome,
}

#[derive(Debug)]
pub(crate) enum RevokeOutcome {
    UnknownSession {
        given: SessionId,
        durable: DurableDelete,
    },
    Ambiguous {
        active: Vec<SessionRef>,
    },
    Offline {
        scope: AllowanceScope,
        destination: Allowance,
        durable: DurableDelete,
    },
    IdentityInvalid {
        given: SessionId,
        issue: ProbeIssue,
    },
    SelectionUncertain {
        #[allow(dead_code)]
        given: Option<SessionId>,
        issues: Vec<(SessionId, ProbeIssue)>,
        observation: DirectoryObservation,
        log: LogObservation,
        live: Vec<LiveWriterRef>,
    },
    StoreRefused {
        message: String,
    },
    StoreIndeterminate {
        message: String,
    },
    CannotConfirm {
        session: SessionRef,
        kind: CannotConfirmKind,
        durable: DurableDelete,
    },
    Live {
        session: SessionRef,
        durable: DurableDelete,
        result: RevokeResult,
    },
    LiveUnavailable {
        session: SessionRef,
        #[allow(dead_code)]
        durable: DurableDelete,
        error: String,
        #[allow(dead_code)]
        no_peer: bool,
        #[allow(dead_code)]
        record_requested: bool,
    },
    LiveIndeterminate {
        session: SessionRef,
        durable: DurableDelete,
        error: String,
        #[allow(dead_code)]
        protocol: RevokeProtocol,
    },
    LiveRefused {
        session: SessionRef,
        #[allow(dead_code)]
        durable: DurableDelete,
        refusal: RevokeRefusal,
        protocol: RevokeProtocol,
    },
}

pub(super) trait RevokeTransport {
    fn revoke_record(
        &self,
        path: &Path,
        expected: &SessionId,
        store: Option<&StoreIdentity>,
        destination: &Allowance,
        scope: RevokeRecordScope,
    ) -> RevokeRecordAnswer;

    fn revoke_classified(
        &self,
        path: &Path,
        destination: &Allowance,
        scope: AllowanceScope,
    ) -> RevokeAnswer;
}

struct SessionControlTransport;

impl RevokeTransport for SessionControlTransport {
    fn revoke_record(
        &self,
        path: &Path,
        expected: &SessionId,
        store: Option<&StoreIdentity>,
        destination: &Allowance,
        scope: RevokeRecordScope,
    ) -> RevokeRecordAnswer {
        crate::session_control::revoke_record(path, expected, store, destination, scope)
    }

    fn revoke_classified(
        &self,
        path: &Path,
        destination: &Allowance,
        scope: AllowanceScope,
    ) -> RevokeAnswer {
        crate::session_control::revoke_classified(path, destination, scope)
    }
}

pub(crate) fn revoke(
    request: RevokeRequest<'_>,
    before: BeforeChange<'_>,
) -> anyhow::Result<RevokeReport> {
    revoke_with_transport(request, before, &SessionControlTransport)
}

#[cfg(test)]
pub(super) fn revoke_with_transport(
    request: RevokeRequest<'_>,
    before: BeforeChange<'_>,
    transport: &impl RevokeTransport,
) -> anyhow::Result<RevokeReport> {
    revoke_dispatch(request, before, transport)
}

#[cfg(not(test))]
fn revoke_with_transport(
    request: RevokeRequest<'_>,
    before: BeforeChange<'_>,
    transport: &impl RevokeTransport,
) -> anyhow::Result<RevokeReport> {
    revoke_dispatch(request, before, transport)
}

fn revoke_dispatch(
    request: RevokeRequest<'_>,
    before: BeforeChange<'_>,
    transport: &impl RevokeTransport,
) -> anyhow::Result<RevokeReport> {
    match request {
        RevokeRequest::Durable(request) => durable(request, transport),
        RevokeRequest::SessionOnly(request) => session_only(request, before, transport),
    }
}

const MAX_LOCAL_MESSAGE_BYTES: usize = 2048;

fn bounded_text(text: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_owned();
    }
    let mut end = budget;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn direct_delete(
    allowances: &ProjectView,
    project: &ProjectDir,
    destination: &Allowance,
) -> std::result::Result<DurableDelete, RevokeOutcome> {
    let record = ProjectRecord::new(allowances.store_handle(), project);
    match record.forget_blocking(destination) {
        Ok(removed) => Ok(if removed {
            DurableDelete::Removed
        } else {
            DurableDelete::Absent
        }),
        Err(WriteError::Stopped(message)) => Err(RevokeOutcome::StoreIndeterminate {
            message: bounded_text(&message, MAX_LOCAL_MESSAGE_BYTES),
        }),
        Err(error) => Err(RevokeOutcome::StoreRefused {
            message: error.to_string(),
        }),
    }
}

fn durable(
    request: DurableRevokeRequest<'_>,
    transport: &impl RevokeTransport,
) -> anyhow::Result<RevokeReport> {
    let DurableRevokeRequest {
        allowances,
        destination,
        scope,
        wanted,
        prepared,
    } = request;
    let roster = prepared.roster();
    match prepared.resolve(wanted) {
        RevokeResolution::IdentityInvalid { given, issue } => Ok(RevokeReport {
            siblings: None,
            outcome: RevokeOutcome::IdentityInvalid { given, issue },
        }),
        RevokeResolution::SelectionUncertain {
            given,
            issues,
            observation,
            log,
            live,
        } => Ok(RevokeReport {
            siblings: None,
            outcome: RevokeOutcome::SelectionUncertain {
                given,
                issues,
                observation,
                log,
                live,
            },
        }),
        RevokeResolution::Ambiguous { active } => Ok(RevokeReport {
            siblings: None,
            outcome: RevokeOutcome::Ambiguous {
                active: active.iter().map(|row| row.as_ref()).collect(),
            },
        }),
        RevokeResolution::Offline => {
            if !prepared.direct_delete_allowed() {
                let (issues, observation, log, live) = match &prepared.scan {
                    PreparedScan::Observed(observation) => (
                        observation.unresolved.clone(),
                        observation.directory,
                        observation.log,
                        observation.live_writers.clone(),
                    ),
                    PreparedScan::Absent => (
                        Vec::new(),
                        DirectoryObservation::InitiallyAbsent,
                        LogObservation::NoDirectory,
                        Vec::new(),
                    ),
                };
                return Ok(RevokeReport {
                    siblings: None,
                    outcome: RevokeOutcome::SelectionUncertain {
                        given: wanted.cloned(),
                        issues,
                        observation,
                        log,
                        live,
                    },
                });
            }
            let durable = match direct_delete(allowances, prepared.project(), &destination) {
                Ok(durable) => durable,
                Err(outcome) => {
                    return Ok(RevokeReport {
                        siblings: None,
                        outcome,
                    });
                }
            };
            let others = roster.map(|r| r.siblings(None)).unwrap_or_default();
            Ok(RevokeReport {
                siblings: Some(SiblingContext {
                    others,
                    after: Some(SiblingAction::RevokeOffline),
                    before_rendered: false,
                }),
                outcome: RevokeOutcome::Offline {
                    scope: scope.allowance_scope(),
                    destination,
                    durable,
                },
            })
        }
        RevokeResolution::Unknown { given } => {
            if !prepared.direct_delete_allowed() {
                let (issues, observation, log, live) = match &prepared.scan {
                    PreparedScan::Observed(observation) => (
                        observation.unresolved.clone(),
                        observation.directory,
                        observation.log,
                        observation.live_writers.clone(),
                    ),
                    PreparedScan::Absent => (
                        Vec::new(),
                        DirectoryObservation::InitiallyAbsent,
                        LogObservation::NoDirectory,
                        Vec::new(),
                    ),
                };
                return Ok(RevokeReport {
                    siblings: None,
                    outcome: RevokeOutcome::SelectionUncertain {
                        given: Some(given),
                        issues,
                        observation,
                        log,
                        live,
                    },
                });
            }
            let durable = match direct_delete(allowances, prepared.project(), &destination) {
                Ok(durable) => durable,
                Err(outcome) => {
                    return Ok(RevokeReport {
                        siblings: None,
                        outcome,
                    });
                }
            };
            let others = roster.map(|r| r.siblings(None)).unwrap_or_default();
            Ok(RevokeReport {
                siblings: Some(SiblingContext {
                    others,
                    after: None,
                    before_rendered: false,
                }),
                outcome: RevokeOutcome::UnknownSession { given, durable },
            })
        }
        RevokeResolution::Target {
            row,
            validated_live: false,
        } => {
            if !prepared.direct_delete_allowed() {
                let (issues, observation, log, live) = match &prepared.scan {
                    PreparedScan::Observed(observation) => (
                        observation.unresolved.clone(),
                        observation.directory,
                        observation.log,
                        observation.live_writers.clone(),
                    ),
                    PreparedScan::Absent => (
                        Vec::new(),
                        DirectoryObservation::InitiallyAbsent,
                        LogObservation::NoDirectory,
                        Vec::new(),
                    ),
                };
                return Ok(RevokeReport {
                    siblings: None,
                    outcome: RevokeOutcome::SelectionUncertain {
                        given: wanted.cloned(),
                        issues,
                        observation,
                        log,
                        live,
                    },
                });
            }
            let durable = match direct_delete(allowances, prepared.project(), &destination) {
                Ok(durable) => durable,
                Err(outcome) => {
                    return Ok(RevokeReport {
                        siblings: None,
                        outcome,
                    });
                }
            };
            let others = roster
                .map(|r| r.siblings(Some(row.id())))
                .unwrap_or_default();
            Ok(RevokeReport {
                siblings: Some(SiblingContext {
                    others,
                    after: Some(SiblingAction::RevokeLive),
                    before_rendered: false,
                }),
                outcome: RevokeOutcome::CannotConfirm {
                    session: row.as_ref(),
                    kind: CannotConfirmKind::State(row.state),
                    durable,
                },
            })
        }
        RevokeResolution::Target {
            row,
            validated_live: true,
        } => {
            let session = row.as_ref();
            let others = roster
                .map(|r| r.siblings(Some(row.id())))
                .unwrap_or_default();
            let Some(path) = prepared.socket_path(row.id()) else {
                return Ok(RevokeReport {
                    siblings: Some(SiblingContext {
                        others,
                        after: Some(SiblingAction::RevokeNotTargeted),
                        before_rendered: false,
                    }),
                    outcome: RevokeOutcome::LiveUnavailable {
                        session,
                        durable: DurableDelete::NotRequested,
                        error: "the session's control socket path is unavailable".to_owned(),
                        no_peer: true,
                        record_requested: true,
                    },
                });
            };
            let store = allowances.store_identity();
            let answer =
                transport.revoke_record(&path, row.id(), store.as_ref(), &destination, scope);
            let mut live = LiveDispatch {
                session,
                others,
                outcome: None,
                neutral: false,
            };
            match answer {
                RevokeRecordAnswer::Outcome(outcome) => live.record_outcome(outcome),
                RevokeRecordAnswer::Legacy { v2_capable } => live.legacy_refused(v2_capable),
                RevokeRecordAnswer::Refused(refusal) => live.refused(refusal),
                RevokeRecordAnswer::NoPeer(error) => live.no_peer(error),
                RevokeRecordAnswer::Unavailable(error) => live.unavailable(error),
                RevokeRecordAnswer::Indeterminate(error) => live.indeterminate(error),
            }
            let outcome = live.outcome.expect("dispatch sets an outcome");
            let store_refused = matches!(&outcome, RevokeOutcome::StoreRefused { .. });
            let siblings = if store_refused {
                None
            } else {
                Some(SiblingContext {
                    others: live.others,
                    after: Some(if live.neutral {
                        SiblingAction::RevokeNotTargeted
                    } else {
                        SiblingAction::RevokeLive
                    }),
                    before_rendered: false,
                })
            };
            Ok(RevokeReport { siblings, outcome })
        }
    }
}

struct LiveDispatch {
    session: SessionRef,
    others: Vec<SessionRef>,
    outcome: Option<RevokeOutcome>,
    neutral: bool,
}

impl LiveDispatch {
    fn record_outcome(&mut self, outcome: RevokeRecordOutcome) {
        use crate::allowances::RemovedRecord;
        match outcome {
            RevokeRecordOutcome::Completed { removed, result } => {
                let durable = match removed {
                    RemovedRecord::Removed => DurableDelete::Removed,
                    RemovedRecord::Absent => DurableDelete::Absent,
                };
                self.outcome = Some(RevokeOutcome::Live {
                    session: self.session.clone(),
                    durable,
                    result,
                });
            }
            RevokeRecordOutcome::RecordRefused { message } => {
                self.neutral = true;
                self.outcome = Some(RevokeOutcome::StoreRefused { message });
            }
            RevokeRecordOutcome::Stopped { message } => {
                self.neutral = true;
                self.outcome = Some(RevokeOutcome::LiveIndeterminate {
                    session: self.session.clone(),
                    durable: DurableDelete::Unknown,
                    error: message,
                    protocol: RevokeProtocol::V5,
                });
            }
        }
    }

    fn legacy_refused(&mut self, v2_capable: bool) {
        self.neutral = true;
        self.outcome = Some(RevokeOutcome::LiveRefused {
            session: self.session.clone(),
            durable: DurableDelete::NotRequested,
            refusal: if v2_capable {
                RevokeRefusal::LegacyLauncherV2Capable
            } else {
                RevokeRefusal::LegacyLauncherV1Only
            },
            protocol: RevokeProtocol::V5,
        });
    }

    fn refused(&mut self, refusal: RevokeRefusal) {
        self.neutral = true;
        self.outcome = Some(RevokeOutcome::LiveRefused {
            session: self.session.clone(),
            durable: DurableDelete::NotRequested,
            refusal,
            protocol: RevokeProtocol::V5,
        });
    }

    fn no_peer(&mut self, error: String) {
        self.neutral = true;
        self.outcome = Some(RevokeOutcome::LiveUnavailable {
            session: self.session.clone(),
            durable: DurableDelete::NotRequested,
            error,
            no_peer: true,
            record_requested: true,
        });
    }

    fn unavailable(&mut self, error: String) {
        self.neutral = true;
        self.outcome = Some(RevokeOutcome::LiveUnavailable {
            session: self.session.clone(),
            durable: DurableDelete::NotRequested,
            error,
            no_peer: false,
            record_requested: true,
        });
    }

    fn indeterminate(&mut self, error: String) {
        self.neutral = true;
        self.outcome = Some(RevokeOutcome::LiveIndeterminate {
            session: self.session.clone(),
            durable: DurableDelete::Unknown,
            error,
            protocol: RevokeProtocol::V5,
        });
    }
}

fn session_only(
    request: SessionOnlyRevokeRequest<'_>,
    before: BeforeChange<'_>,
    transport: &impl RevokeTransport,
) -> anyhow::Result<RevokeReport> {
    let SessionOnlyRevokeRequest {
        dir,
        roster,
        destination,
        wanted,
    } = request;
    match roster.resolve_revoke(wanted) {
        RevokeResolution::Unknown { given } => Ok(RevokeReport {
            siblings: Some(SiblingContext {
                others: roster.siblings(None),
                after: None,
                before_rendered: false,
            }),
            outcome: RevokeOutcome::UnknownSession {
                given,
                durable: DurableDelete::NotRequested,
            },
        }),
        RevokeResolution::Ambiguous { active } => Ok(RevokeReport {
            siblings: Some(SiblingContext {
                others: roster.siblings(None),
                after: None,
                before_rendered: false,
            }),
            outcome: RevokeOutcome::Ambiguous {
                active: active.iter().map(|row| row.as_ref()).collect(),
            },
        }),
        RevokeResolution::Offline => Ok(RevokeReport {
            siblings: Some(SiblingContext {
                others: roster.siblings(None),
                after: Some(SiblingAction::RevokeOffline),
                before_rendered: false,
            }),
            outcome: RevokeOutcome::Offline {
                scope: AllowanceScope::Session,
                destination,
                durable: DurableDelete::NotRequested,
            },
        }),
        RevokeResolution::IdentityInvalid { given, issue } => Ok(RevokeReport {
            siblings: None,
            outcome: RevokeOutcome::IdentityInvalid { given, issue },
        }),
        RevokeResolution::SelectionUncertain {
            given,
            issues,
            observation,
            log,
            live,
        } => Ok(RevokeReport {
            siblings: None,
            outcome: RevokeOutcome::SelectionUncertain {
                given,
                issues,
                observation,
                log,
                live,
            },
        }),
        RevokeResolution::Target { row, .. } => {
            let session = row.as_ref();
            let siblings = SiblingContext {
                others: roster.siblings(Some(row.id())),
                after: Some(SiblingAction::RevokeLive),
                before_rendered: row.state == SessionState::Running,
            };
            if row.state != SessionState::Running {
                return Ok(RevokeReport {
                    siblings: Some(SiblingContext {
                        before_rendered: false,
                        ..siblings
                    }),
                    outcome: RevokeOutcome::CannotConfirm {
                        session,
                        kind: CannotConfirmKind::State(row.state),
                        durable: DurableDelete::NotRequested,
                    },
                });
            }
            let Some(dir) = dir else {
                return Ok(RevokeReport {
                    siblings: Some(SiblingContext {
                        before_rendered: false,
                        ..siblings
                    }),
                    outcome: RevokeOutcome::CannotConfirm {
                        session,
                        kind: CannotConfirmKind::NoSocket,
                        durable: DurableDelete::NotRequested,
                    },
                });
            };
            before(&siblings)?;
            let path = dir.socket_path(row.id());
            let answer = transport.revoke_classified(&path, &destination, AllowanceScope::Session);
            let outcome = match answer {
                RevokeAnswer::Outcome(result) => RevokeOutcome::Live {
                    session,
                    durable: DurableDelete::NotRequested,
                    result,
                },
                RevokeAnswer::Refused(refusal) => RevokeOutcome::LiveRefused {
                    session,
                    durable: DurableDelete::NotRequested,
                    refusal,
                    protocol: RevokeProtocol::V2,
                },
                RevokeAnswer::NoPeer(error) => RevokeOutcome::LiveUnavailable {
                    session,
                    durable: DurableDelete::NotRequested,
                    error,
                    no_peer: true,
                    record_requested: false,
                },
                RevokeAnswer::Unavailable(error) => RevokeOutcome::LiveUnavailable {
                    session,
                    durable: DurableDelete::NotRequested,
                    error,
                    no_peer: false,
                    record_requested: false,
                },
                RevokeAnswer::Indeterminate(error) => RevokeOutcome::LiveIndeterminate {
                    session,
                    durable: DurableDelete::NotRequested,
                    error,
                    protocol: RevokeProtocol::V2,
                },
            };
            Ok(RevokeReport {
                siblings: Some(siblings),
                outcome,
            })
        }
    }
}
