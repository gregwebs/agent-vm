//! Typed access-report decisions shared by the CLI and the control socket.

use std::collections::HashSet;

use crate::allowances::{AllowanceScope, CannotAllow, ProjectView, SessionAllowancesSnapshot};
use crate::egress_policy::Allowance;
use crate::refusal::log::HEARTBEAT_STALE_MS;
use crate::refusal::{RefusalEntry, RefusalId, SessionId, SessionSnapshot};

use super::Discovery;

/// §5's session column, as a type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionState {
    Running,
    NotResponding,
    RunningNoSocket,
    Ended,
    EndedUnclean,
}

impl SessionState {
    pub(crate) fn of(
        snapshot: &SessionSnapshot,
        answered: bool,
        unresponsive: bool,
        now_ms: i64,
    ) -> Self {
        if answered {
            return Self::Running;
        }
        if unresponsive {
            return Self::NotResponding;
        }
        if snapshot.ended_ms.is_some() {
            return Self::Ended;
        }
        let fresh = snapshot
            .heartbeat_ms
            .is_some_and(|beat| now_ms.saturating_sub(beat) <= HEARTBEAT_STALE_MS);
        if !snapshot.info.socket && fresh {
            return Self::RunningNoSocket;
        }
        Self::EndedUnclean
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::NotResponding => "not responding",
            Self::RunningNoSocket => "running (no control socket)",
            Self::Ended => "ended",
            Self::EndedUnclean => "ended (unclean)",
        }
    }

    pub(crate) fn is_active(self) -> bool {
        matches!(
            self,
            Self::Running | Self::NotResponding | Self::RunningNoSocket
        )
    }

    pub(crate) fn allow_offer(self) -> AllowOffer {
        match self {
            Self::Running => AllowOffer::SessionOrProject,
            Self::Ended | Self::EndedUnclean => AllowOffer::ProjectOnly,
            Self::NotResponding | Self::RunningNoSocket => AllowOffer::None,
        }
    }

    pub(crate) fn silent_reason(self) -> Option<crate::allowances::SilentReason> {
        match self {
            Self::NotResponding => Some(crate::allowances::SilentReason::NotResponding),
            Self::RunningNoSocket => Some(crate::allowances::SilentReason::HasNoControlSocket),
            Self::Running | Self::Ended | Self::EndedUnclean => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllowOffer {
    SessionOrProject,
    ProjectOnly,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OfferRefusal {
    SessionEnded,
    CannotConfirm,
    InvalidScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrantRoute {
    Live(AllowanceScope),
    RecordOnly(AllowanceScope),
    Refused(OfferRefusal),
}

impl AllowOffer {
    pub(crate) fn route(self, scope: AllowanceScope) -> GrantRoute {
        match (self, scope) {
            (Self::SessionOrProject, AllowanceScope::Session | AllowanceScope::Project) => {
                GrantRoute::Live(scope)
            }
            (Self::ProjectOnly, AllowanceScope::Project) => GrantRoute::RecordOnly(scope),
            (Self::ProjectOnly, AllowanceScope::Session) => {
                GrantRoute::Refused(OfferRefusal::SessionEnded)
            }
            (Self::None, AllowanceScope::Session | AllowanceScope::Project) => {
                GrantRoute::Refused(OfferRefusal::CannotConfirm)
            }
            (_, AllowanceScope::All) => GrantRoute::Refused(OfferRefusal::InvalidScope),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionRef {
    pub(crate) id: SessionId,
    pub(crate) state: SessionState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveWriterRef {
    pub(crate) session: SessionRef,
    pub(crate) source: LiveWriterSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveWriterSource {
    ValidatedLive,
    Socketless,
    FreshNonEndedLog,
}

#[derive(Clone)]
pub(crate) struct SessionRow {
    pub(crate) snapshot: SessionSnapshot,
    pub(crate) state: SessionState,
}

impl SessionRow {
    pub(crate) fn id(&self) -> &SessionId {
        &self.snapshot.info.id
    }

    pub(crate) fn as_ref(&self) -> SessionRef {
        SessionRef {
            id: self.snapshot.info.id.clone(),
            state: self.state,
        }
    }

    pub(crate) fn carries_refusal(&self, id: &str) -> bool {
        self.snapshot.entries.iter().any(|entry| entry.id == id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) id: SessionId,
    pub(crate) state: SessionState,
}

impl Candidate {
    pub(crate) fn is_active(&self) -> bool {
        self.state.is_active()
    }
}

pub(crate) struct SessionRoster {
    rows: Vec<SessionRow>,
    doubled: HashSet<(String, String)>,
}

impl SessionRoster {
    pub(crate) fn of(discovery: &Discovery, now_ms: i64) -> Self {
        let unresponsive: Vec<&str> = discovery
            .unresponsive
            .iter()
            .map(SessionId::as_str)
            .collect();
        let mut rows: Vec<SessionRow> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for snapshot in discovery.live.iter().chain(discovery.logged.iter()) {
            let id = snapshot.info.id.as_str().to_owned();
            if !seen.insert(id.clone()) {
                continue;
            }
            let state = SessionState::of(
                snapshot,
                discovery
                    .live
                    .iter()
                    .any(|live| live.info.id == snapshot.info.id),
                unresponsive.contains(&id.as_str()),
                now_ms,
            );
            rows.push(SessionRow {
                snapshot: snapshot.clone(),
                state,
            });
        }
        let mut doubled: HashSet<(String, String)> = HashSet::new();
        for row in &rows {
            let mut ids: HashSet<&str> = HashSet::new();
            for entry in &row.snapshot.entries {
                if !ids.insert(entry.id.as_str()) {
                    doubled.insert((row.snapshot.info.id.as_str().to_owned(), entry.id.clone()));
                }
            }
        }
        Self { rows, doubled }
    }

    pub(crate) fn rows(&self) -> &[SessionRow] {
        &self.rows
    }

    pub(crate) fn candidates(&self, discovery: &Discovery) -> Vec<Candidate> {
        let mut candidates: Vec<Candidate> = self
            .rows
            .iter()
            .map(|row| Candidate {
                id: row.snapshot.info.id.clone(),
                state: row.state,
            })
            .collect();
        for id in &discovery.unresponsive {
            if !candidates.iter().any(|candidate| &candidate.id == id) {
                candidates.push(Candidate {
                    id: id.clone(),
                    state: SessionState::NotResponding,
                });
            }
        }
        candidates
    }

    pub(crate) fn siblings(&self, target: Option<&SessionId>) -> Vec<SessionRef> {
        self.rows
            .iter()
            .filter(|row| target.is_none_or(|target| row.snapshot.info.id != *target))
            .map(SessionRow::as_ref)
            .collect()
    }

    pub(crate) fn doubled(&self, session: &SessionId, refusal_id: &str) -> bool {
        self.doubled
            .contains(&(session.as_str().to_owned(), refusal_id.to_owned()))
    }

    pub(crate) fn sessions_carrying(&self, refusal_id: &str) -> Vec<&SessionRow> {
        self.rows
            .iter()
            .filter(|row| row.carries_refusal(refusal_id))
            .collect()
    }

    pub(crate) fn silent_sessions(
        &self,
        discovery: &Discovery,
    ) -> Vec<(SessionId, crate::allowances::SilentReason)> {
        let mut silent: Vec<(SessionId, crate::allowances::SilentReason)> = discovery
            .unresponsive
            .iter()
            .map(|id| (id.clone(), crate::allowances::SilentReason::NotResponding))
            .collect();
        for row in &self.rows {
            if let Some(reason) = row.state.silent_reason()
                && reason == crate::allowances::SilentReason::HasNoControlSocket
            {
                silent.push((row.snapshot.info.id.clone(), reason));
            }
        }
        silent
    }

    pub(crate) fn select_refusal<'a>(
        &'a self,
        id: &RefusalId,
        only: Option<&SessionId>,
    ) -> Result<(&'a SessionRow, &'a RefusalEntry), RefusalNotSelected> {
        let candidates: Vec<&'a SessionRow> = match only {
            Some(wanted) => {
                let named: Vec<&SessionRow> = self
                    .rows
                    .iter()
                    .filter(|row| row.snapshot.info.id == *wanted)
                    .collect();
                if named.is_empty() {
                    return Err(RefusalNotSelected::UnknownSession {
                        given: wanted.clone(),
                    });
                }
                named
            }
            None => self.rows.iter().collect(),
        };
        let mut found: Vec<(&'a SessionRow, &'a RefusalEntry)> = Vec::new();
        for row in &candidates {
            for entry in &row.snapshot.entries {
                if entry.id == id.as_str() {
                    found.push((row, entry));
                }
            }
        }
        match found.len() {
            0 => Err(RefusalNotSelected::Missing {
                id: id.clone(),
                named: only.cloned(),
                owners: self
                    .sessions_carrying(id.as_str())
                    .into_iter()
                    .map(SessionRow::as_ref)
                    .collect(),
            }),
            1 => Ok(found[0]),
            _ => {
                let mut owners: Vec<&'a SessionRow> = Vec::new();
                for (row, _) in &found {
                    if !owners
                        .iter()
                        .any(|owner| owner.snapshot.info.id == row.snapshot.info.id)
                    {
                        owners.push(row);
                    }
                }
                if owners.len() > 1 {
                    Err(RefusalNotSelected::Ambiguous {
                        id: id.clone(),
                        owners: owners.into_iter().map(SessionRow::as_ref).collect(),
                    })
                } else {
                    Err(RefusalNotSelected::Doubled {
                        id: id.clone(),
                        session: found[0].0.as_ref(),
                    })
                }
            }
        }
    }

    pub(crate) fn resolve_revoke<'a>(&'a self, only: Option<&SessionId>) -> RevokeResolution<'a> {
        match only {
            Some(wanted) => match self.rows.iter().find(|row| row.snapshot.info.id == *wanted) {
                Some(row) => RevokeResolution::Target {
                    row,
                    validated_live: false,
                },
                None => RevokeResolution::Unknown {
                    given: wanted.clone(),
                },
            },
            None => {
                let active: Vec<&SessionRow> = self
                    .rows
                    .iter()
                    .filter(|row| row.state.is_active())
                    .collect();
                match active.len() {
                    0 => RevokeResolution::Offline,
                    1 => RevokeResolution::Target {
                        row: active[0],
                        validated_live: false,
                    },
                    _ => RevokeResolution::Ambiguous { active },
                }
            }
        }
    }
}

/// Why a refusal ID selected no single entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RefusalNotSelected {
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
}

pub(crate) enum RevokeResolution<'a> {
    Target {
        row: &'a SessionRow,
        validated_live: bool,
    },
    Unknown {
        given: SessionId,
    },
    Ambiguous {
        active: Vec<&'a SessionRow>,
    },
    Offline,
    IdentityInvalid {
        given: SessionId,
        issue: crate::session_control::ProbeIssue,
    },
    SelectionUncertain {
        given: Option<SessionId>,
        issues: Vec<(SessionId, crate::session_control::ProbeIssue)>,
        observation: crate::session_control::DirectoryObservation,
        log: crate::session_control::LogObservation,
        live: Vec<LiveWriterRef>,
    },
}

/// The footer's shared IDs from the selected report rows only.
pub(crate) fn shared_refusal_ids(sessions: &[SessionRow]) -> Vec<String> {
    let mut shared: Vec<String> = Vec::new();
    for (index, a) in sessions.iter().enumerate() {
        for b in &sessions[index + 1..] {
            for id in a.snapshot.ids() {
                if b.snapshot.ids().any(|other| other == id) && !shared.iter().any(|s| s == id) {
                    shared.push(id.to_owned());
                }
            }
        }
    }
    shared.sort();
    shared
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RevokeProtocol {
    V2,
    V5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RevokeRefusal {
    NewerLauncher,
    LegacyLauncherV1Only,
    LegacyLauncherV2Capable,
    UnsupportedVersion,
    BadRequest,
    WrongSession,
    StoreMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RecordedNote {
    None,
    Doubled,
    Allow(RefusalId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RefusalAction {
    Applied {
        scope: AllowanceScope,
        destination: Allowance,
        recorded_ms: i64,
        revision: u64,
        not_recorded_error: Option<String>,
    },
    Recorded {
        destination: Allowance,
        recorded_ms: i64,
        note: RecordedNote,
    },
    NotAllowable(CannotAllow),
    Doubled,
    MalformedId,
    Offer {
        refusal_id: RefusalId,
        offer: AllowOffer,
    },
}

pub(crate) fn refusal_action(
    view: &ProjectView,
    entry: &RefusalEntry,
    _session: &SessionId,
    offer: AllowOffer,
    doubled: bool,
    live: Option<&SessionAllowancesSnapshot>,
) -> RefusalAction {
    use crate::allowances::Coverage;
    match view.covers_in_session(entry, live) {
        Some(Coverage::Applied {
            scope,
            destination,
            recorded_ms,
            revision,
            not_recorded_error,
        }) => RefusalAction::Applied {
            scope,
            destination,
            recorded_ms,
            revision,
            not_recorded_error,
        },
        Some(Coverage::Recorded(record)) => {
            let note = if doubled {
                RecordedNote::Doubled
            } else {
                match (offer, RefusalId::parse(&entry.id)) {
                    (AllowOffer::SessionOrProject, Some(id)) => RecordedNote::Allow(id),
                    _ => RecordedNote::None,
                }
            };
            RefusalAction::Recorded {
                destination: record.destination().clone(),
                recorded_ms: record.recorded_ms(),
                note,
            }
        }
        None => match crate::allowances::grantable_destination(entry) {
            Err(crate::allowances::CannotAllow::NotNetworkDenial(reason)) => {
                RefusalAction::NotAllowable(crate::allowances::CannotAllow::NotNetworkDenial(
                    reason,
                ))
            }
            Err(reason) => RefusalAction::NotAllowable(reason),
            Ok(_) if doubled => RefusalAction::Doubled,
            Ok(_) => match RefusalId::parse(&entry.id) {
                None => RefusalAction::MalformedId,
                Some(id) => RefusalAction::Offer {
                    refusal_id: id,
                    offer,
                },
            },
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiblingAction {
    AllowSession,
    AllowProject,
    SessionIgnore,
    ProjectIgnoreRecorded,
    RevokeLive,
    RevokeNotTargeted,
    RevokeOffline,
}

pub(crate) struct SiblingContext {
    pub(crate) others: Vec<SessionRef>,
    pub(crate) after: Option<SiblingAction>,
    pub(crate) before_rendered: bool,
}

pub(crate) type BeforeChange<'a> = &'a mut dyn FnMut(&SiblingContext) -> anyhow::Result<()>;

pub(crate) mod allow;
pub(crate) mod ignore;
pub(crate) mod revoke;
pub(crate) mod unignore;
pub(crate) use allow::{AllowOutcome, AllowReport, AllowRequest, GrantLiveOutcome, allow};
pub(crate) use ignore::{
    AcceptedIgnore, IgnoreNotAccepted, IgnoreOutcome, IgnoreRequest, IgnoreScope, ignore,
};
pub(crate) use revoke::prepare_durable_revoke;
pub(crate) use revoke::{
    CannotConfirmKind, DurableDelete, DurableRevokeRequest, PreparedDurable, RevokeOutcome,
    RevokeReport, RevokeRequest, RevokeRoute, SessionOnlyRevokeRequest, revoke, route_revoke_scope,
};
#[cfg(test)]
pub(crate) use revoke::{
    prepare_durable_revoke_at_state_root, set_prepare_after_open_hook_for_tests,
};
pub(crate) use unignore::{
    SessionUnignore, TargetedUnignore, UnclearTarget, UnignoreOutcome, UnignoreRequest,
    UnignoreScope, UnignoreSessions, unignore,
};

#[cfg(test)]
mod tests;
