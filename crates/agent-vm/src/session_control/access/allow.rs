//! Allow orchestration: resolution, preflight, socket grant or project record.

use super::{
    AllowResolution, BeforeChange, GrantRoute, OfferRefusal, SessionRef, SessionRoster,
    SiblingAction, SiblingContext,
};
use crate::allowances::{
    AllowanceScope, CannotAllow, GrantResult, ProjectAllowance, ProjectRecord, ProjectView,
};
use crate::project::ProjectDir;
use crate::refusal::log::SessionsDir;
use crate::refusal::{RefusalId, SessionId};

pub(crate) struct AllowRequest<'a> {
    pub(crate) dir: Option<&'a SessionsDir>,
    pub(crate) project: &'a ProjectDir,
    pub(crate) allowances: &'a ProjectView,
    pub(crate) roster: &'a SessionRoster,
    pub(crate) id: RefusalId,
    pub(crate) wanted: Option<&'a SessionId>,
    pub(crate) scope: AllowanceScope,
    pub(crate) now: &'a dyn Fn() -> i64,
}

pub(crate) struct AllowReport {
    pub(crate) siblings: Option<SiblingContext>,
    pub(crate) outcome: AllowOutcome,
}

#[derive(Debug)]
pub(crate) enum AllowOutcome {
    UnknownSession {
        given: SessionId,
    },
    Missing {
        id: RefusalId,
        named: Option<SessionId>,
        owners: Vec<SessionRef>,
    },
    Ambiguous {
        id: RefusalId,
        owners: Vec<SessionRef>,
    },
    Doubled {
        id: RefusalId,
        session: SessionRef,
    },
    Unallowable {
        id: RefusalId,
        reason: CannotAllow,
    },
    OfferRefused {
        session: SessionRef,
        refusal: OfferRefusal,
    },
    GrantLive {
        session: SessionRef,
        scope: AllowanceScope,
        result: GrantLiveOutcome,
    },
    GrantRecorded {
        #[allow(dead_code)]
        session: SessionRef,
        result: Result<ProjectAllowance, String>,
    },
}

#[derive(Debug)]
pub(crate) enum GrantLiveOutcome {
    Answer(GrantResult),
    Refused(String),
    NoSocket,
}

pub(crate) fn allow(
    request: AllowRequest<'_>,
    before: BeforeChange<'_>,
) -> anyhow::Result<AllowReport> {
    let resolution = match request.roster.resolve_allow(&request.id, request.wanted) {
        AllowResolution::Ready { row, destination } => (row, destination),
        AllowResolution::Unallowable { reason } => {
            return Ok(AllowReport {
                siblings: None,
                outcome: AllowOutcome::Unallowable {
                    id: request.id.clone(),
                    reason,
                },
            });
        }
        AllowResolution::UnknownSession(given) => {
            return Ok(AllowReport {
                siblings: None,
                outcome: AllowOutcome::UnknownSession { given },
            });
        }
        AllowResolution::Missing { named, owners } => {
            return Ok(AllowReport {
                siblings: None,
                outcome: AllowOutcome::Missing {
                    id: request.id.clone(),
                    named,
                    owners: owners.iter().map(|row| row.as_ref()).collect(),
                },
            });
        }
        AllowResolution::Ambiguous { owners } => {
            return Ok(AllowReport {
                siblings: None,
                outcome: AllowOutcome::Ambiguous {
                    id: request.id.clone(),
                    owners: owners.iter().map(|row| row.as_ref()).collect(),
                },
            });
        }
        AllowResolution::Doubled { session } => {
            return Ok(AllowReport {
                siblings: None,
                outcome: AllowOutcome::Doubled {
                    id: request.id.clone(),
                    session: session.as_ref(),
                },
            });
        }
    };
    let (row, destination) = resolution;
    let session = row.as_ref();
    let siblings = SiblingContext {
        others: request.roster.siblings(Some(row.id())),
        after: Some(match request.scope {
            AllowanceScope::Session => SiblingAction::AllowSession,
            AllowanceScope::Project | AllowanceScope::All => SiblingAction::AllowProject,
        }),
        before_rendered: true,
    };
    before(&siblings)?;
    let outcome = match row.state.allow_offer().route(request.scope) {
        GrantRoute::Live(scope) => {
            let result = match request.dir {
                Some(dir) => {
                    let path = dir.socket_path(row.id());
                    match crate::session_control::grant(
                        &path,
                        Some(&destination.to_string()),
                        scope,
                    ) {
                        Ok(result) => GrantLiveOutcome::Answer(result),
                        Err(error) => GrantLiveOutcome::Refused(format!("{error:#}")),
                    }
                }
                None => GrantLiveOutcome::NoSocket,
            };
            AllowOutcome::GrantLive {
                session,
                scope,
                result,
            }
        }
        GrantRoute::RecordOnly(_) => {
            let now_ms = (request.now)();
            let record = ProjectRecord::new(request.allowances.store_handle(), request.project);
            let result = record
                .record_blocking(&destination, now_ms)
                .map_err(|error| error.to_string());
            AllowOutcome::GrantRecorded { session, result }
        }
        GrantRoute::Refused(refusal) => AllowOutcome::OfferRefused { session, refusal },
    };
    Ok(AllowReport {
        siblings: Some(siblings),
        outcome,
    })
}
