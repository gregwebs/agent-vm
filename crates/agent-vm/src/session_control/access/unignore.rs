//! Unignore orchestration: target selection, sibling line, socket removal and
//! the optional project record removal.
//!
//! The halves are independent (ADR-0088): a session answer never skips the
//! project removal.

use super::ignore::{IgnoreTransport, SessionControlTransport};
use super::{
    BeforeChange, Candidate, SessionRef, SessionRoster, SessionState, SiblingAction, SiblingContext,
};
use crate::ignores::store::{ForgetOutcome, WriteError};
use crate::ignores::{IgnoredName, ProjectIgnoreView, RecordId};
use crate::project::ProjectDir;
use crate::refusal::SessionId;
use crate::refusal::log::SessionsDir;
use crate::session_control::{Discovery, SessionUnignoreAnswer};

pub(crate) struct UnignoreRequest<'a> {
    pub(crate) project: &'a ProjectDir,
    pub(crate) project_ignores: &'a ProjectIgnoreView,
    pub(crate) name: &'a IgnoredName,
    pub(crate) scope: UnignoreScope<'a>,
}

/// Which halves to attempt. `ProjectOnly` carries no sessions, so it cannot contact one.
pub(crate) enum UnignoreScope<'a> {
    Both(UnignoreSessions<'a>),
    SessionOnly(UnignoreSessions<'a>),
    ProjectOnly,
}

pub(crate) enum UnignoreSessions<'a> {
    Listed {
        dir: Option<&'a SessionsDir>,
        roster: &'a SessionRoster,
        discovery: &'a Discovery,
        wanted: Option<&'a SessionId>,
    },
    /// The sessions directory could not be opened, so no ID can be called unknown.
    Unavailable(&'a anyhow::Error),
}

pub(crate) struct UnignoreReport<'a> {
    pub(crate) siblings: Option<SiblingContext>,
    pub(crate) outcome: UnignoreOutcome<'a>,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // a result wrapper; boxing would obscure its shape
pub(crate) enum UnignoreOutcome<'a> {
    /// The request was unclear, so neither half was attempted.
    Unclear(UnclearTarget),
    /// `None` means that half was not requested.
    Attempted {
        session: Option<SessionUnignore<'a>>,
        project: Option<Result<ForgetOutcome, WriteError>>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnclearTarget {
    UnknownSession { given: SessionId },
    Ambiguous { active: Vec<SessionRef> },
}

#[derive(Debug)]
pub(crate) enum SessionUnignore<'a> {
    /// Carries its cause, so the renderer never looks for one elsewhere.
    SessionsUnavailable(&'a anyhow::Error),
    NoActiveSession,
    Targeted {
        session: SessionRef,
        result: TargetedUnignore,
    },
}

#[derive(Debug)]
pub(crate) enum TargetedUnignore {
    Ended,
    CannotConfirm,
    Answered {
        record: RecordId,
        answer: SessionUnignoreAnswer,
    },
    Failed {
        record: RecordId,
        error: anyhow::Error,
    },
}

pub(crate) fn unignore<'a>(
    request: UnignoreRequest<'a>,
    before: BeforeChange<'_>,
) -> anyhow::Result<UnignoreReport<'a>> {
    unignore_with_transport(request, before, &SessionControlTransport)
}

pub(super) fn unignore_with_transport<'a>(
    request: UnignoreRequest<'a>,
    before: BeforeChange<'_>,
    transport: &impl IgnoreTransport,
) -> anyhow::Result<UnignoreReport<'a>> {
    let with_project = matches!(
        &request.scope,
        UnignoreScope::Both(_) | UnignoreScope::ProjectOnly
    );
    let session_requested = matches!(
        &request.scope,
        UnignoreScope::Both(_) | UnignoreScope::SessionOnly(_)
    );
    let mut siblings = None;
    let mut target = None;
    let mut dir_for_session = None;
    let mut unavailable = None;
    match &request.scope {
        UnignoreScope::ProjectOnly => {}
        UnignoreScope::Both(sessions) | UnignoreScope::SessionOnly(sessions) => match sessions {
            UnignoreSessions::Unavailable(error) => unavailable = Some(*error),
            UnignoreSessions::Listed {
                dir,
                roster,
                discovery,
                wanted,
            } => {
                let selected = match select_target(&roster.candidates(discovery), *wanted) {
                    Ok(selected) => selected,
                    Err(unclear) => {
                        return Ok(UnignoreReport {
                            siblings: None,
                            outcome: UnignoreOutcome::Unclear(unclear),
                        });
                    }
                };
                if let Some(selected) = &selected {
                    let context = SiblingContext {
                        others: roster.siblings(Some(&selected.id)),
                        after: Some(SiblingAction::SessionIgnore),
                        before_rendered: true,
                    };
                    before(&context)?;
                    siblings = Some(context);
                }
                target = selected;
                dir_for_session = *dir;
            }
        },
    }
    let session = match unavailable {
        Some(error) => Some(SessionUnignore::SessionsUnavailable(error)),
        None if session_requested => target
            .map(|target| unignore_in_session(dir_for_session, target, request.name, transport))
            .or(Some(SessionUnignore::NoActiveSession)),
        None => None,
    };
    // From here the halves are independent (ADR-0088): neither outcome may skip the other.
    let project = with_project.then(|| forget_in_project(&request));
    Ok(UnignoreReport {
        siblings,
        outcome: UnignoreOutcome::Attempted { session, project },
    })
}

fn select_target(
    candidates: &[Candidate],
    wanted: Option<&SessionId>,
) -> Result<Option<Candidate>, UnclearTarget> {
    match wanted {
        Some(wanted) => candidates
            .iter()
            .find(|candidate| candidate.id == *wanted)
            .cloned()
            .map(Some)
            .ok_or_else(|| UnclearTarget::UnknownSession {
                given: wanted.clone(),
            }),
        None => {
            let active: Vec<Candidate> = candidates
                .iter()
                .filter(|candidate| candidate.is_active())
                .cloned()
                .collect();
            match active.len() {
                0 => Ok(None),
                1 => Ok(active.into_iter().next()),
                _ => Err(UnclearTarget::Ambiguous {
                    active: active
                        .into_iter()
                        .map(|candidate| SessionRef {
                            id: candidate.id,
                            state: candidate.state,
                        })
                        .collect(),
                }),
            }
        }
    }
}

fn unignore_in_session<'a>(
    dir: Option<&SessionsDir>,
    target: Candidate,
    name: &IgnoredName,
    transport: &impl IgnoreTransport,
) -> SessionUnignore<'a> {
    let session = SessionRef {
        id: target.id.clone(),
        state: target.state,
    };
    let result = match target.state {
        SessionState::Ended => TargetedUnignore::Ended,
        SessionState::NotResponding
        | SessionState::RunningNoSocket
        | SessionState::EndedUnclean => TargetedUnignore::CannotConfirm,
        SessionState::Running => match dir {
            None => TargetedUnignore::CannotConfirm,
            Some(dir) => {
                let path = dir.socket_path(&target.id);
                let record = RecordId::generate();
                match transport.unignore(&path, name, &record) {
                    Ok(answer) => TargetedUnignore::Answered { record, answer },
                    Err(error) => TargetedUnignore::Failed { record, error },
                }
            }
        },
    };
    SessionUnignore::Targeted { session, result }
}

fn forget_in_project(request: &UnignoreRequest<'_>) -> Result<ForgetOutcome, WriteError> {
    let project_id = crate::image_pin::ProjectId::of(request.project);
    request
        .project_ignores
        .handle()
        .forget(project_id.as_str(), request.name)
}
