//! Project-record vs live-session reconciliation for `access allowances`.

use crate::refusal::SessionId;

use super::{
    AllowanceScope, ProjectAllowance, ProjectView, SessionAllowancesSnapshot, WireAllowance,
};

/// Why a session cannot report its live allowances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SilentReason {
    NotResponding,
    HasNoControlSocket,
}

impl SilentReason {
    pub(crate) fn phrase(self) -> &'static str {
        match self {
            Self::NotResponding => "not responding",
            Self::HasNoControlSocket => "has no control socket",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SessionAnswer<'a> {
    pub(crate) id: &'a SessionId,
    pub(crate) snapshot: &'a SessionAllowancesSnapshot,
}

#[derive(Clone, Copy)]
pub(crate) struct SilentSession<'a> {
    pub(crate) id: &'a SessionId,
    pub(crate) reason: SilentReason,
}

pub(crate) struct AllowanceRow<'a> {
    pub(crate) scope: AllowanceScope,
    pub(crate) destination: &'a crate::egress_policy::Allowance,
    pub(crate) recorded_ms: i64,
    pub(crate) session: Option<&'a SessionId>,
    pub(crate) status: AllowanceStatus<'a>,
}

pub(crate) enum AllowanceStatus<'a> {
    Live(&'a WireAllowance),
    NotInForce,
    NotShown(SilentReason),
}

impl ProjectView {
    pub(crate) fn allowance_rows<'a>(
        &'a self,
        answered: &'a [SessionAnswer<'a>],
        silent: &'a [SilentSession<'a>],
        wanted: Option<&SessionId>,
    ) -> Vec<AllowanceRow<'a>> {
        let records: Vec<&ProjectAllowance> = self.allowances().entries().iter().collect();
        let active: Vec<&SessionAnswer<'a>> = answered
            .iter()
            .filter(|session| wanted.is_none_or(|wanted| wanted == session.id))
            .collect();
        let mut silent: Vec<SilentSession<'a>> = silent.to_vec();
        silent.retain(|session| wanted.is_none_or(|wanted| wanted == session.id));
        let mut rows: Vec<AllowanceRow<'a>> = Vec::new();
        for record in &records {
            if active.is_empty() && silent.is_empty() {
                rows.push(AllowanceRow {
                    scope: AllowanceScope::Project,
                    destination: record.destination(),
                    recorded_ms: record.recorded_ms(),
                    session: None,
                    status: AllowanceStatus::NotInForce,
                });
                continue;
            }
            for session in &active {
                let applied = session
                    .snapshot
                    .project
                    .iter()
                    .find(|item| &item.destination == record.destination());
                rows.push(AllowanceRow {
                    scope: AllowanceScope::Project,
                    destination: record.destination(),
                    recorded_ms: record.recorded_ms(),
                    session: Some(session.id),
                    status: match applied {
                        Some(item) => AllowanceStatus::Live(item),
                        None => AllowanceStatus::NotInForce,
                    },
                });
            }
        }
        for session in &active {
            for item in &session.snapshot.project {
                if records
                    .iter()
                    .any(|record| record.destination() == &item.destination)
                {
                    continue;
                }
                rows.push(AllowanceRow {
                    scope: AllowanceScope::Project,
                    destination: &item.destination,
                    recorded_ms: item.granted_ms,
                    session: Some(session.id),
                    status: AllowanceStatus::Live(item),
                });
            }
        }
        for session in &active {
            for item in &session.snapshot.session {
                rows.push(AllowanceRow {
                    scope: AllowanceScope::Session,
                    destination: &item.destination,
                    recorded_ms: item.granted_ms,
                    session: Some(session.id),
                    status: AllowanceStatus::Live(item),
                });
            }
        }
        for session in &silent {
            for record in &records {
                rows.push(AllowanceRow {
                    scope: AllowanceScope::Project,
                    destination: record.destination(),
                    recorded_ms: record.recorded_ms(),
                    session: Some(session.id),
                    status: AllowanceStatus::NotShown(session.reason),
                });
            }
        }
        rows
    }
}

#[cfg(test)]
mod tests;
