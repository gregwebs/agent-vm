//! The `v: 2` mutation operations and the session's live allowance controller glue.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use microsandbox::Sandbox;

use crate::refusal::feed;

use super::{EXCHANGE_TIMEOUT, LiveSession, Reply, Request, error, exchange, lock};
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
        let updater: crate::allowances::PolicyUpdater = Arc::new(move |policy| {
            let sandbox = owner.clone();
            Box::pin(async move { sandbox.update_network_policy(policy).await })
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

/// Ask one session to apply a live grant.
pub(crate) async fn grant(
    path: &Path,
    destination: Option<&str>,
    scope: crate::allowances::AllowanceScope,
) -> Result<crate::allowances::GrantResult> {
    let request = serde_json::json!({
        "v": PROTOCOL_VERSION,
        "op": "grant",
        "destination": destination,
        "scope": scope.to_string(),
    });
    match exchange(path, request, MUTATION_TIMEOUT).await? {
        Reply::Grant { result, .. } => Ok(result),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of a grant",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// Ask one session to revoke a destination.
pub(crate) async fn revoke(
    path: &Path,
    destination: &str,
    scope: crate::allowances::AllowanceScope,
) -> Result<crate::allowances::RevokeResult> {
    let request = serde_json::json!({
        "v": PROTOCOL_VERSION,
        "op": "revoke",
        "destination": destination,
        "scope": scope.to_string(),
    });
    match exchange(path, request, MUTATION_TIMEOUT).await? {
        Reply::Revoke { result, .. } => Ok(result),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of a revoke",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// Ask one session for its active allowances.
pub(crate) async fn allowances(
    path: &Path,
) -> Result<crate::allowances::SessionAllowancesSnapshot> {
    let request = serde_json::json!({"v": PROTOCOL_VERSION, "op": "allowances"});
    match exchange(path, request, EXCHANGE_TIMEOUT).await? {
        Reply::Allowances { allowances, .. } => Ok(allowances),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of its allowances",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}
