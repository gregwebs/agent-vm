//! The `v: 2` mutation operations and the session's live allowance controller glue.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use microsandbox::Sandbox;

use crate::refusal::feed;

use super::access::RevokeRefusal;
use super::client::{self, Deadline, TimeoutKind};
use super::{EXCHANGE_TIMEOUT, LiveSession, Reply, Request, error, lock};
#[cfg(test)]
use tokio::sync::watch;

/// The version this build's mutations and `allowances` ask for, and the `v` on
/// every error reply. Deliberately **not** bumped by `egress` (#631): a CLI
/// upgraded while a launcher of the previous build runs must still be able to
/// allow and revoke, and that session outlives the upgrade.
pub(crate) const PROTOCOL_VERSION: u32 = 2;
/// The client's deadline for a mutation. `40 s > 30 s runtime deadline
/// (handshake.rs:27) + 1 s LOCK_WAIT + write slack`: a client timeout shorter
/// than the runtime's would race a swap that is still going to commit (Ruling 4).
pub(crate) const MUTATION_TIMEOUT: Duration = Duration::from_secs(40);
/// The client deadline for the v5 durable revoke. It covers a predecessor's
/// lock/swap plus this request's store lock wait and swap.
use super::REVOKE_RECORD_TIMEOUT;
const MAX_PEER_MESSAGE_BYTES: usize = 2048;
const MAX_CAUSE_BYTES: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectFailure {
    NoPeer,
    Unavailable,
}

fn classify_connect_error(error: &std::io::Error) -> ConnectFailure {
    match error.kind() {
        std::io::ErrorKind::NotFound => ConnectFailure::NoPeer,
        _ => ConnectFailure::Unavailable,
    }
}

fn bounded(text: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_owned();
    }
    let mut end = budget;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn sanitize_v5_answer(
    outcome: crate::allowances::RevokeRecordOutcome,
) -> crate::allowances::RevokeRecordOutcome {
    use crate::allowances::{RevokeRecordOutcome, RevokeResult, UnconfirmedReason};
    match outcome {
        RevokeRecordOutcome::Stopped { message } => RevokeRecordOutcome::Stopped {
            message: bounded(&message, MAX_PEER_MESSAGE_BYTES),
        },
        RevokeRecordOutcome::RecordRefused { message } => RevokeRecordOutcome::RecordRefused {
            message: bounded(&message, MAX_PEER_MESSAGE_BYTES),
        },
        RevokeRecordOutcome::Completed { removed, result } => {
            let result = match result {
                RevokeResult::Unconfirmed {
                    destination,
                    scope,
                    reason,
                } => {
                    let reason = match reason {
                        UnconfirmedReason::RuntimeFailed { message } => {
                            UnconfirmedReason::RuntimeFailed {
                                message: bounded(&message, MAX_CAUSE_BYTES),
                            }
                        }
                        UnconfirmedReason::RuntimeUnsupported { message } => {
                            UnconfirmedReason::RuntimeUnsupported {
                                message: bounded(&message, MAX_CAUSE_BYTES),
                            }
                        }
                        UnconfirmedReason::PolicyNotDerivable { clause } => {
                            UnconfirmedReason::PolicyNotDerivable {
                                clause: bounded(&clause, MAX_CAUSE_BYTES),
                            }
                        }
                        other => other,
                    };
                    RevokeResult::Unconfirmed {
                        destination,
                        scope,
                        reason,
                    }
                }
                other => other,
            };
            RevokeRecordOutcome::Completed { removed, result }
        }
    }
}

fn revoke_receipt_matches(
    outcome: &crate::allowances::RevokeRecordOutcome,
    expected: &crate::egress_policy::Allowance,
    scope: crate::allowances::RevokeRecordScope,
) -> bool {
    use crate::allowances::{RevokeRecordOutcome, RevokeResult};
    let RevokeRecordOutcome::Completed { result, .. } = outcome else {
        return true;
    };
    let (destination, result_scope) = match result {
        RevokeResult::Revoked {
            destination, scope, ..
        }
        | RevokeResult::NotInSession {
            destination, scope, ..
        }
        | RevokeResult::Unconfirmed {
            destination, scope, ..
        } => (destination, *scope),
    };
    destination == &expected.to_string() && result_scope == scope.allowance_scope()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RevokeRecordAnswer {
    Outcome(crate::allowances::RevokeRecordOutcome),
    Legacy { v2_capable: bool },
    Refused(RevokeRefusal),
    NoPeer(String),
    Unavailable(String),
    Indeterminate(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RevokeAnswer {
    Outcome(crate::allowances::RevokeResult),
    Refused(RevokeRefusal),
    NoPeer(String),
    Unavailable(String),
    Indeterminate(String),
}

fn classify_revoke_record_reply(
    reply: Reply,
    expected: &crate::egress_policy::Allowance,
    scope: crate::allowances::RevokeRecordScope,
) -> RevokeRecordAnswer {
    use super::REVOKE_RECORD_VERSION;
    match reply {
        Reply::RevokeRecord { v, outcome } if v == REVOKE_RECORD_VERSION => {
            if revoke_receipt_matches(&outcome, expected, scope) {
                RevokeRecordAnswer::Outcome(sanitize_v5_answer(outcome))
            } else {
                RevokeRecordAnswer::Indeterminate("receipt destination/scope mismatch".to_owned())
            }
        }
        Reply::RevokeRecord { .. } => {
            RevokeRecordAnswer::Indeterminate("wrong revoke-record reply version".to_owned())
        }
        Reply::Error {
            v: REVOKE_RECORD_VERSION,
            code,
            supported: None,
        } => match code.as_str() {
            "wrong-session" => RevokeRecordAnswer::Refused(RevokeRefusal::WrongSession),
            "store-mismatch" => RevokeRecordAnswer::Refused(RevokeRefusal::StoreMismatch),
            "bad-request" => RevokeRecordAnswer::Refused(RevokeRefusal::BadRequest),
            _ => RevokeRecordAnswer::Indeterminate("unexpected private error".to_owned()),
        },
        Reply::Error {
            v: _,
            code,
            supported: None,
        } if code == "unsupported-version" => RevokeRecordAnswer::Indeterminate(
            "unsupported-version without supported list".to_owned(),
        ),
        Reply::Error { v, code, supported } if code == "unsupported-version" => {
            match (v, supported.as_deref()) {
                (1, Some(list)) if list == [1] => RevokeRecordAnswer::Legacy { v2_capable: false },
                (2, Some([1, 2] | [1, 2, 3] | [1, 2, 3, 4])) => {
                    RevokeRecordAnswer::Legacy { v2_capable: true }
                }
                (2, Some(list))
                    if list.starts_with(&[1, 2])
                        && !list.contains(&5)
                        && list.iter().copied().max().is_some_and(|m| m > 5) =>
                {
                    RevokeRecordAnswer::Refused(RevokeRefusal::NewerLauncher)
                }
                _ => RevokeRecordAnswer::Indeterminate(
                    "unrecognized unsupported-version reply".to_owned(),
                ),
            }
        }
        other => RevokeRecordAnswer::Indeterminate(format!(
            "unexpected reply envelope ({})",
            other.kind()
        )),
    }
}

fn classify_revoke_reply(reply: Reply) -> RevokeAnswer {
    match reply {
        Reply::Revoke { v: 2, result } => RevokeAnswer::Outcome(result),
        Reply::Revoke { .. } => {
            RevokeAnswer::Indeterminate("wrong revoke reply version".to_owned())
        }
        Reply::Error { v: 2, code, .. } if code == "bad-request" => {
            RevokeAnswer::Refused(RevokeRefusal::BadRequest)
        }
        Reply::Error {
            v: 1,
            code,
            supported: Some(list),
        } if code == "unsupported-version" && list == [1] => {
            RevokeAnswer::Refused(RevokeRefusal::UnsupportedVersion)
        }
        Reply::Error {
            v: 2,
            code,
            supported: Some(list),
        } if code == "unsupported-version" => {
            if list.is_empty() || list.contains(&2) {
                RevokeAnswer::Indeterminate("inconsistent supported list".to_owned())
            } else {
                match list.iter().copied().max() {
                    Some(highest) if highest > 2 => {
                        RevokeAnswer::Refused(RevokeRefusal::NewerLauncher)
                    }
                    Some(_) => RevokeAnswer::Refused(RevokeRefusal::UnsupportedVersion),
                    None => RevokeAnswer::Indeterminate("empty supported list".to_owned()),
                }
            }
        }
        Reply::Error {
            v: _,
            code,
            supported: None,
        } if code == "unsupported-version" => {
            RevokeAnswer::Indeterminate("unsupported-version without supported list".to_owned())
        }
        other => {
            RevokeAnswer::Indeterminate(format!("unexpected reply envelope ({})", other.kind()))
        }
    }
}

#[derive(Debug)]
enum ConnectClassification {
    NoPeer(String),
    Unavailable(String),
    Indeterminate(String),
}

fn connect_for(
    path: &Path,
) -> std::result::Result<std::os::unix::net::UnixStream, ConnectClassification> {
    let deadline = Deadline::after(client::CONNECT_TIMEOUT, TimeoutKind::Connect);
    match client::connect(path, deadline) {
        Ok(stream) => Ok(stream),
        Err(error) => {
            let text = if error.downcast_ref::<std::io::Error>().is_some() {
                format!("connecting to {}: {error}", crate::one_line::path(path))
            } else {
                format!("{error:#}")
            };
            Err(
                match error
                    .downcast_ref::<std::io::Error>()
                    .map(classify_connect_error)
                {
                    Some(ConnectFailure::NoPeer) => ConnectClassification::NoPeer(text),
                    Some(ConnectFailure::Unavailable) | None => {
                        ConnectClassification::Unavailable(text)
                    }
                },
            )
        }
    }
}

fn exchange_classified(
    path: &Path,
    request: &serde_json::Value,
    timeout: Duration,
) -> std::result::Result<Reply, ConnectClassification> {
    let mut stream = connect_for(path)?;
    let mut line = serde_json::to_vec(request).unwrap_or_default();
    line.push(b'\n');
    let write_deadline = Deadline::after(EXCHANGE_TIMEOUT, TimeoutKind::Write);
    if let Err(error) = client::send_line(path, &mut stream, &line, write_deadline) {
        return Err(ConnectClassification::Indeterminate(bounded(
            &format!("{error:#}"),
            MAX_CAUSE_BYTES,
        )));
    }
    let receipt_deadline = Deadline::after(timeout, TimeoutKind::Receipt);
    let answer = match client::read_reply_line_sync(path, &mut stream, receipt_deadline) {
        Ok(Some(answer)) => answer,
        Ok(None) => {
            return Err(ConnectClassification::Indeterminate(format!(
                "{} closed without answering",
                crate::one_line::path(path)
            )));
        }
        Err(error) => {
            return Err(ConnectClassification::Indeterminate(bounded(
                &format!("{error:#}"),
                MAX_CAUSE_BYTES,
            )));
        }
    };
    match super::parse_reply(path, &answer) {
        Ok(reply) => Ok(reply),
        Err(error) => Err(ConnectClassification::Indeterminate(bounded(
            &format!("{error:#}"),
            MAX_CAUSE_BYTES,
        ))),
    }
}

impl LiveSession {
    /// This session's live allowance controller (the tests' view of it).
    #[cfg(test)]
    pub(crate) fn allowances(&self) -> &Arc<crate::allowances::LiveAllowances> {
        &self.allowances
    }

    /// Attach the runtime's policy swap to this session's allowance controller.
    ///
    /// Called before the refusal feed's early return: a session whose feed is
    /// degraded still launched a sandbox and must still answer `access allow`.
    pub(super) fn attach_allowance_updater(&self, sandbox: &Sandbox) {
        let owner = sandbox.clone();
        let updater: crate::allowances::PolicyUpdater = Arc::new(move |update| {
            let sandbox = owner.clone();
            Box::pin(async move { sandbox.update_network_policy_with_passthrough(update).await })
        });
        self.schedule_allowance_attach(updater);
    }

    /// Schedule the one controller-owned attach transition; `follow` returns
    /// without waiting for the flush to drain.
    fn schedule_allowance_attach(&self, updater: crate::allowances::PolicyUpdater) {
        if self.allowances.attachment_abandoned() {
            return;
        }
        let allowances = Arc::clone(&self.allowances);
        let submit = self.allowance_notice_submitter();
        #[cfg(test)]
        let gate = lock(&self.attach_gate).take();
        let task = tokio::spawn(async move {
            #[cfg(test)]
            let _completed = gate.as_ref().map(|gate| {
                struct Completion(watch::Sender<bool>);
                impl Drop for Completion {
                    fn drop(&mut self) {
                        let _ = self.0.send(true);
                    }
                }
                Completion(gate.completed_tx.clone())
            });
            #[cfg(test)]
            if let Some(gate) = &gate {
                let _ = gate.started_tx.send(true);
                let mut release = gate.release_rx.clone();
                tokio::select! {
                    biased;
                    _ = allowances.wait_attachment_abandoned() => return,
                    _ = release.wait_for(|released| *released) => {}
                }
            }
            allowances.attach_and_flush(updater, &submit).await;
        });
        if let Some(previous) = lock(&self.attach_task).replace(task) {
            previous.abort();
        }
    }

    /// Test seam driving the same scheduled-task path as `follow` with an
    /// injected updater.
    #[cfg(test)]
    pub(crate) fn schedule_allowance_attach_for_tests(
        &self,
        updater: crate::allowances::PolicyUpdater,
    ) {
        self.schedule_allowance_attach(updater);
    }
}

/// Handle one `v: 2` mutation operation for this session.
pub(super) async fn handle_request(
    version: u32,
    request: &Request,
    allowances: &crate::allowances::LiveAllowances,
) -> Reply {
    match request.op.as_str() {
        "grant" => {
            let scope = match request.scope.as_deref() {
                None => crate::allowances::AllowanceScope::Session,
                Some(text) => match text.parse::<crate::allowances::AllowanceScope>() {
                    Ok(
                        scope @ (crate::allowances::AllowanceScope::Session
                        | crate::allowances::AllowanceScope::Project),
                    ) => scope,
                    _ => return error("bad-request"),
                },
            };
            let result = allowances
                .grant(request.destination.as_deref(), scope, feed::now_ms())
                .await
                .for_wire();
            Reply::Grant { v: version, result }
        }
        "revoke" => {
            let scope = match request.scope.as_deref() {
                None => crate::allowances::AllowanceScope::All,
                Some(text) => match text.parse::<crate::allowances::AllowanceScope>() {
                    Ok(scope) => scope,
                    Err(_) => return error("bad-request"),
                },
            };
            let Some(destination) = request
                .destination
                .as_deref()
                .and_then(|text| crate::egress_policy::Allowance::parse(text).ok())
            else {
                return error("bad-request");
            };
            let result = allowances.revoke(&destination, scope).await.for_wire();
            Reply::Revoke { v: version, result }
        }
        "allowances" => Reply::Allowances {
            v: version,
            allowances: allowances.snapshot(),
        },
        _ => error("bad-request"),
    }
}
pub(super) async fn handle_revoke_record(
    version: u32,
    destination: &crate::egress_policy::Allowance,
    scope: crate::allowances::RevokeRecordScope,
    allowances: &Arc<crate::allowances::LiveAllowances>,
) -> Reply {
    let outcome = Arc::clone(allowances)
        .revoke_record(destination, scope)
        .await
        .for_wire();
    Reply::RevokeRecord {
        v: version,
        outcome,
    }
}

/// Ask one session for a classified v2 revoke answer.
pub(crate) fn revoke_classified(
    path: &Path,
    destination: &crate::egress_policy::Allowance,
    scope: crate::allowances::AllowanceScope,
) -> RevokeAnswer {
    let request = serde_json::json!({
        "v": PROTOCOL_VERSION,
        "op": "revoke",
        "destination": destination.to_string(),
        "scope": scope.to_string(),
    });
    match exchange_classified(path, &request, MUTATION_TIMEOUT) {
        Ok(reply) => classify_revoke_reply(reply),
        Err(ConnectClassification::NoPeer(error)) => RevokeAnswer::NoPeer(error),
        Err(ConnectClassification::Unavailable(error)) => RevokeAnswer::Unavailable(error),
        Err(ConnectClassification::Indeterminate(error)) => RevokeAnswer::Indeterminate(error),
    }
}

/// Ask one session for a classified v5 serialized revoke-record answer.
pub(crate) fn revoke_record(
    path: &Path,
    expected: &crate::refusal::SessionId,
    store: Option<&crate::allowances::StoreIdentity>,
    destination: &crate::egress_policy::Allowance,
    scope: crate::allowances::RevokeRecordScope,
) -> RevokeRecordAnswer {
    use super::REVOKE_RECORD_VERSION;
    let request = serde_json::json!({
        "v": REVOKE_RECORD_VERSION,
        "op": "revoke-record",
        "session": expected.as_str(),
        "store": store.map(crate::allowances::StoreIdentity::as_str),
        "destination": destination.to_string(),
        "scope": scope.to_string(),
    });
    match exchange_classified(path, &request, REVOKE_RECORD_TIMEOUT) {
        Ok(reply) => classify_revoke_record_reply(reply, destination, scope),
        Err(ConnectClassification::NoPeer(error)) => RevokeRecordAnswer::NoPeer(error),
        Err(ConnectClassification::Unavailable(error)) => RevokeRecordAnswer::Unavailable(error),
        Err(ConnectClassification::Indeterminate(error)) => {
            RevokeRecordAnswer::Indeterminate(error)
        }
    }
}

#[cfg(test)]
mod tests;
