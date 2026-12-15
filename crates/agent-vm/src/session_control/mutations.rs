//! The `v: 2` mutation operations and the session's live allowance controller glue.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use microsandbox::Sandbox;

use crate::refusal::feed::{self, LiveRefusals};

use super::{EXCHANGE_TIMEOUT, LiveSession, Reply, Request, error, exchange, notice};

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
    /// Adopt the project allowances the launch actually applied (ADR-0065).
    ///
    /// Called once, after `allowances::for_launch` read the store and before
    /// `follow` attaches the runtime, so a grant that arrived in between is
    /// re-derived over the post-adoption plan.
    /// Returns the launch notices the adoption owes: it drops a queued entry only
    /// in the unreachable case that the post-adoption policy cannot express it.
    pub(crate) fn adopt_boot_allowances(
        &self,
        recorded: &crate::allowances::ProjectView,
        adopted: &[crate::allowances::ProjectAllowance],
        plan: crate::network::LivePolicyPlan,
    ) -> Vec<String> {
        self.allowances
            .adopt_boot_allowances(recorded, adopted, plan)
    }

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
        if self.allowances.attach_updater(updater) {
            let allowances = Arc::clone(&self.allowances);
            tokio::spawn(async move {
                for warning in allowances.flush_queued().await {
                    notice(format!("==> {warning}"));
                }
            });
        }
    }
}

/// Handle one `v: 2` mutation operation for this session.
pub(super) async fn handle_request(
    version: u32,
    request: &Request,
    live: &LiveRefusals,
    allowances: &crate::allowances::LiveAllowances,
) -> Reply {
    match request.op.as_str() {
        "grant" => {
            let scope = match request.scope.as_deref() {
                None | Some("session") => crate::allowances::GrantScope::Session,
                Some("project") => crate::allowances::GrantScope::Project,
                Some(_) => return error("bad-request"),
            };
            let result = allowances
                .grant(
                    live,
                    request.id.as_deref(),
                    request.destination.as_deref(),
                    scope,
                    feed::now_ms(),
                )
                .await;
            Reply::Grant { v: version, result }
        }
        "revoke" => {
            let scope = match request.scope.as_deref() {
                None | Some("all") => crate::allowances::RevokeScope::All,
                Some("session") => crate::allowances::RevokeScope::Session,
                Some("project") => crate::allowances::RevokeScope::Project,
                Some(_) => return error("bad-request"),
            };
            let Some(destination) = request
                .destination
                .as_deref()
                .and_then(|text| crate::egress_policy::Allowance::parse(text).ok())
            else {
                return error("bad-request");
            };
            let result = allowances.revoke(&destination, scope).await;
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
    scope: crate::allowances::GrantScope,
) -> Result<crate::allowances::GrantResult> {
    let request = serde_json::json!({
        "v": PROTOCOL_VERSION,
        "op": "grant",
        "destination": destination,
        "scope": match scope {
            crate::allowances::GrantScope::Session => "session",
            crate::allowances::GrantScope::Project => "project",
        },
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
    scope: crate::allowances::RevokeScope,
) -> Result<crate::allowances::RevokeResult> {
    let request = serde_json::json!({
        "v": PROTOCOL_VERSION,
        "op": "revoke",
        "destination": destination,
        "scope": match scope {
            crate::allowances::RevokeScope::All => "all",
            crate::allowances::RevokeScope::Session => "session",
            crate::allowances::RevokeScope::Project => "project",
        },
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
