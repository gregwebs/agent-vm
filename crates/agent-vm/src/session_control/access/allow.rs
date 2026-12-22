//! Allow orchestration: resolution, preflight, socket grant or project record.

use super::{
    BeforeChange, GrantRoute, OfferRefusal, RefusalNotSelected, SessionRef, SessionRoster,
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
    NotSelected(RefusalNotSelected),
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
    let (row, entry) = match request.roster.select_refusal(&request.id, request.wanted) {
        Ok(selected) => selected,
        Err(reason) => {
            return Ok(AllowReport {
                siblings: None,
                outcome: AllowOutcome::NotSelected(reason),
            });
        }
    };
    let destination = match crate::allowances::grantable_destination(entry) {
        Ok(destination) => destination,
        Err(reason) => {
            return Ok(AllowReport {
                siblings: None,
                outcome: AllowOutcome::Unallowable {
                    id: request.id.clone(),
                    reason,
                },
            });
        }
    };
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
