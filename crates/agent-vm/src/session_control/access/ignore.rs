//! Ignore orchestration: selection, sibling line, socket mutation and the
//! optional project record.
//!
//! The rules are ADR-0088's: an ignore is display-side, and a project record is
//! written only after the session accepts the ignore.

use std::path::Path;

use super::{
    BeforeChange, RefusalNotSelected, SessionRef, SessionRoster, SessionRow, SessionState,
    SiblingAction, SiblingContext,
};
use crate::ignores::store::WriteError;
use crate::ignores::{
    CannotIgnore, IgnoredName, ProjectIgnoreRecordOutcome, ProjectIgnoreView, RecordId,
};
use crate::project::ProjectDir;
use crate::refusal::log::SessionsDir;
use crate::refusal::{RefusalEntry, RefusalId, SessionId};
use crate::session_control::{SessionIgnoreAnswer, SessionUnignoreAnswer};

pub(crate) struct IgnoreRequest<'a> {
    pub(crate) dir: Option<&'a SessionsDir>,
    pub(crate) project: &'a ProjectDir,
    pub(crate) project_ignores: &'a ProjectIgnoreView,
    pub(crate) roster: &'a SessionRoster,
    pub(crate) id: RefusalId,
    pub(crate) wanted: Option<&'a SessionId>,
    pub(crate) scope: IgnoreScope,
    pub(crate) now_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IgnoreScope {
    Session,
    SessionAndProject,
}

pub(crate) struct IgnoreReport {
    pub(crate) siblings: Option<SiblingContext>,
    pub(crate) outcome: IgnoreOutcome,
}

#[derive(Debug)]
pub(crate) enum IgnoreOutcome {
    NotSelected(RefusalNotSelected),
    NotIgnorable {
        id: RefusalId,
        reason: CannotIgnore,
    },
    Accepted {
        session: SessionRef,
        name: IgnoredName,
        accepted: AcceptedIgnore,
        /// `None` when only the session was asked for.
        project: Option<Result<ProjectIgnoreRecordOutcome, WriteError>>,
    },
    NotAccepted {
        id: RefusalId,
        session: SessionRef,
        name: IgnoredName,
        reason: IgnoreNotAccepted,
    },
}

/// The session ignores the name, so the project may record it (ADR-0088).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AcceptedIgnore {
    Applied { record_id: String },
    AlreadyApplied { record_id: String },
    AlreadyPresent { record_id: String },
    OwnedByProject { record_id: String },
}

#[derive(Debug)]
pub(crate) enum IgnoreNotAccepted {
    /// The launcher could not answer, but the refusal's own mark names a tool.
    MarkedByTool {
        tool: String,
    },
    Declared {
        tool: String,
        source: String,
    },
    Refused {
        reason: String,
    },
    Full {
        max: usize,
    },
    Superseded {
        record_id: String,
    },
    Ending,
    Older,
    Incompatible,
    Unreachable,
    Unknown {
        record: RecordId,
    },
    Failed {
        record: RecordId,
        error: anyhow::Error,
    },
    CannotConfirm,
    SessionEnded,
}

/// The socket seam for session ignores; `RevokeTransport` stays revoke-only.
pub(super) trait IgnoreTransport {
    fn ignore(
        &self,
        path: &Path,
        refusal: &RefusalId,
        name: &IgnoredName,
        record: &RecordId,
    ) -> anyhow::Result<SessionIgnoreAnswer>;

    fn unignore(
        &self,
        path: &Path,
        name: &IgnoredName,
        record: &RecordId,
    ) -> anyhow::Result<SessionUnignoreAnswer>;
}

pub(super) struct SessionControlTransport;

impl IgnoreTransport for SessionControlTransport {
    fn ignore(
        &self,
        path: &Path,
        refusal: &RefusalId,
        name: &IgnoredName,
        record: &RecordId,
    ) -> anyhow::Result<SessionIgnoreAnswer> {
        crate::session_control::ignore_destination(path, refusal, name, record)
    }

    fn unignore(
        &self,
        path: &Path,
        name: &IgnoredName,
        record: &RecordId,
    ) -> anyhow::Result<SessionUnignoreAnswer> {
        crate::session_control::unignore_destination(path, name, record)
    }
}

pub(crate) fn ignore(
    request: IgnoreRequest<'_>,
    before: BeforeChange<'_>,
) -> anyhow::Result<IgnoreReport> {
    ignore_with_transport(request, before, &SessionControlTransport)
}

pub(super) fn ignore_with_transport(
    request: IgnoreRequest<'_>,
    before: BeforeChange<'_>,
    transport: &impl IgnoreTransport,
) -> anyhow::Result<IgnoreReport> {
    let (row, entry) = match request.roster.select_refusal(&request.id, request.wanted) {
        Ok(selected) => selected,
        Err(reason) => {
            return Ok(IgnoreReport {
                siblings: None,
                outcome: IgnoreOutcome::NotSelected(reason),
            });
        }
    };
    let name = match crate::ignores::ignorable_name_precheck(entry) {
        Ok(name) => name,
        Err(reason) => {
            return Ok(IgnoreReport {
                siblings: None,
                outcome: IgnoreOutcome::NotIgnorable {
                    id: request.id.clone(),
                    reason,
                },
            });
        }
    };
    let mut siblings = SiblingContext {
        others: request.roster.siblings(Some(row.id())),
        after: Some(SiblingAction::SessionIgnore),
        before_rendered: true,
    };
    before(&siblings)?;
    let session = row.as_ref();
    let outcome = match ignore_in_session(&request, row, declaring_tool(entry), &name, transport) {
        Ok(accepted) => {
            let project = (request.scope == IgnoreScope::SessionAndProject)
                .then(|| record_in_project(&request, &name));
            if matches!(project, Some(Ok(_))) {
                siblings.after = Some(SiblingAction::ProjectIgnoreRecorded);
            }
            IgnoreOutcome::Accepted {
                session,
                name,
                accepted,
                project,
            }
        }
        Err(reason) => IgnoreOutcome::NotAccepted {
            id: request.id,
            session,
            name,
            reason,
        },
    };
    Ok(IgnoreReport {
        siblings: Some(siblings),
        outcome,
    })
}

/// The row's historical mark also carries the synthesized labels `session` and
/// `project`; only a real declaring tool can explain a declared ignore when the
/// launcher cannot answer.
fn declaring_tool(entry: &RefusalEntry) -> Option<&str> {
    entry.ignored.as_ref().and_then(|mark| {
        (!matches!(mark.tool.as_str(), "session" | "project")).then_some(mark.tool.as_str())
    })
}

fn ignore_in_session(
    request: &IgnoreRequest<'_>,
    row: &SessionRow,
    declaring_tool: Option<&str>,
    name: &IgnoredName,
    transport: &impl IgnoreTransport,
) -> Result<AcceptedIgnore, IgnoreNotAccepted> {
    let path = match (row.state, request.dir) {
        (SessionState::Running, Some(dir)) => dir.socket_path(row.id()),
        (SessionState::Running, None)
        | (SessionState::NotResponding, _)
        | (SessionState::RunningNoSocket, _) => {
            return Err(with_declared_fallback(
                IgnoreNotAccepted::CannotConfirm,
                declaring_tool,
            ));
        }
        (SessionState::Ended | SessionState::EndedUnclean, _) => {
            return Err(with_declared_fallback(
                IgnoreNotAccepted::SessionEnded,
                declaring_tool,
            ));
        }
    };
    let record = RecordId::generate();
    let reason = match transport.ignore(&path, &request.id, name, &record) {
        Ok(answer) => match accepted_from_answer(answer, &record) {
            Ok(accepted) => return Ok(accepted),
            Err(reason) => reason,
        },
        Err(error) => IgnoreNotAccepted::Failed { record, error },
    };
    Err(with_declared_fallback(reason, declaring_tool))
}

fn accepted_from_answer(
    answer: SessionIgnoreAnswer,
    record: &RecordId,
) -> Result<AcceptedIgnore, IgnoreNotAccepted> {
    use crate::ignores::SessionIgnoreResult as Result;
    use crate::session_control::SessionIgnoreAnswer as Answer;
    match answer {
        Answer::Reached(Result::Applied { record_id, .. }) => {
            Ok(AcceptedIgnore::Applied { record_id })
        }
        Answer::Reached(Result::AlreadyApplied { record_id, .. }) => {
            Ok(AcceptedIgnore::AlreadyApplied { record_id })
        }
        Answer::Reached(Result::AlreadyPresent { record_id, .. }) => {
            Ok(AcceptedIgnore::AlreadyPresent { record_id })
        }
        Answer::Reached(Result::Project { record_id, .. }) => {
            Ok(AcceptedIgnore::OwnedByProject { record_id })
        }
        Answer::Reached(Result::Declared { tool, source, .. }) => {
            Err(IgnoreNotAccepted::Declared { tool, source })
        }
        Answer::Reached(Result::NotIgnorable { reason, .. }) => {
            Err(IgnoreNotAccepted::Refused { reason })
        }
        Answer::Reached(Result::Full { max, .. }) => Err(IgnoreNotAccepted::Full { max }),
        Answer::Reached(Result::Superseded { record_id, .. }) => {
            Err(IgnoreNotAccepted::Superseded { record_id })
        }
        Answer::Reached(Result::Ending { .. }) => Err(IgnoreNotAccepted::Ending),
        Answer::Older => Err(IgnoreNotAccepted::Older),
        Answer::Newer | Answer::Unsupported => Err(IgnoreNotAccepted::Incompatible),
        Answer::Unreachable => Err(IgnoreNotAccepted::Unreachable),
        Answer::Unknown => Err(IgnoreNotAccepted::Unknown {
            record: record.clone(),
        }),
    }
}

fn with_declared_fallback(
    reason: IgnoreNotAccepted,
    declaring_tool: Option<&str>,
) -> IgnoreNotAccepted {
    if let Some(tool) = declaring_tool
        && answers_from_the_mark(&reason)
    {
        IgnoreNotAccepted::MarkedByTool {
            tool: tool.to_owned(),
        }
    } else {
        reason
    }
}

fn answers_from_the_mark(reason: &IgnoreNotAccepted) -> bool {
    use IgnoreNotAccepted::*;
    match reason {
        Ending
        | Older
        | Incompatible
        | Unreachable
        | Unknown { .. }
        | CannotConfirm
        | SessionEnded => true,
        MarkedByTool { .. }
        | Declared { .. }
        | Refused { .. }
        | Full { .. }
        | Superseded { .. }
        | Failed { .. } => false,
    }
}

fn record_in_project(
    request: &IgnoreRequest<'_>,
    name: &IgnoredName,
) -> Result<ProjectIgnoreRecordOutcome, WriteError> {
    request.project_ignores.handle().record_path(
        crate::image_pin::ProjectId::of(request.project).as_str(),
        request.project.path(),
        name,
        &RecordId::generate(),
        request.now_ms,
    )
}
