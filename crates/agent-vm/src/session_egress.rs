//! One session's pre-boot egress assembly as one atomic, infallible call.
//!
//! [`SessionEgress::boot`] publishes the control socket, reads the allowance
//! store, adopts recorded allowances into the launch network plan, constructs
//! the live controller from the post-adoption baseline, and captures the
//! credential narrowing before policy application and `Sandbox::create_*`.
//! ADR-0064 AC9 orders the socket before the store read; a degraded bind still
//! reads and adopts (R6). The call is synchronous: production has no
//! post-publication await between publishing the socket and handing the live
//! session to the launch plan.

use crate::allowances::{LiveAllowances, ProjectView};
use crate::credential_injection::Plan as CredentialInjectionPlan;
use crate::ignores::DeclaredIgnores;
use crate::network::Plan;
use crate::project::ProjectDir;
use crate::session::ProjectSession;
use crate::session_control::LiveSession;

pub(crate) struct SessionEgress {
    live: LiveSession,
    network_plan: Plan,
    /// Already framed as `warning: ...` lines for `LaunchNotices`.
    warnings: Vec<String>,
}

pub(crate) struct SessionEgressInputs<'a> {
    pub(crate) session: &'a ProjectSession,
    pub(crate) project: &'a ProjectDir,
    pub(crate) plan: Plan,
    pub(crate) ignores: DeclaredIgnores,
    pub(crate) credential_plan: &'a CredentialInjectionPlan,
}

impl SessionEgress {
    pub(crate) fn boot(inputs: SessionEgressInputs<'_>) -> Self {
        Self::boot_with(inputs, crate::allowances::for_launch)
    }

    /// Test seam: gate the store read while the published socket is already
    /// listening. Production uses [`Self::boot`].
    fn boot_with<F>(inputs: SessionEgressInputs<'_>, read_allowances: F) -> Self
    where
        F: FnOnce(&ProjectDir) -> ProjectView,
    {
        let SessionEgressInputs {
            session,
            project,
            mut plan,
            ignores,
            credential_plan,
        } = inputs;
        let mut warnings = Vec::new();
        let live = LiveSession::start_with(session, ignores, || {
            let recorded = read_allowances(project);
            if let Some(notice) = recorded.notice() {
                warnings.push(format!("warning: {notice}"));
            }
            let adopted = match recorded.file() {
                Some(file) => {
                    let (adopted, notice) = plan.adopt_recorded(file, recorded.allowances());
                    if let Some(notice) = notice {
                        warnings.push(format!("warning: {notice}"));
                    }
                    adopted
                }
                None => Vec::new(),
            };
            let baseline = plan.live_policy_plan(recorded.file());
            let allowances =
                LiveAllowances::new(project, recorded.store_handle(), baseline, &adopted);
            (allowances, credential_plan.narrowing())
        });
        Self {
            live,
            network_plan: plan,
            warnings,
        }
    }

    pub(crate) fn into_parts(self) -> (LiveSession, Plan, Vec<String>) {
        (self.live, self.network_plan, self.warnings)
    }

    #[cfg(test)]
    pub(crate) fn network_plan(&self) -> &Plan {
        &self.network_plan
    }

    #[cfg(test)]
    pub(crate) fn live(&self) -> &LiveSession {
        &self.live
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use microsandbox::NetworkPolicy;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixStream;

    use super::*;
    use crate::allowances::{
        AllowanceNoticeSubmitter, AllowanceScope, GrantResult, LiveAllowances, PolicyUpdater,
        ProjectRecord, ProjectView, StoreHandle,
    };
    use crate::credential_injection;
    use crate::credential_provider::ProviderSet;
    use crate::credential_resolver::LaunchCredentials;
    use crate::egress_policy::Allowance;
    use crate::image_pin::ProjectId;
    use crate::secrets::CredsState;
    use crate::session_control::Reply;

    fn short_root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("avm-se-")
            .tempdir_in("/var/tmp")
            .or_else(|_| {
                tempfile::Builder::new()
                    .prefix("avm-se-")
                    .tempdir_in("/tmp")
            })
            .expect("a short fixture root")
    }

    fn project_at(root: &Path, name: &str) -> ProjectDir {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        ProjectDir::from_path_for_tests(&dir).unwrap()
    }

    fn session_for(root: &Path, project: &ProjectDir, hash: &str) -> ProjectSession {
        std::fs::create_dir_all(root.join("state")).unwrap();
        ProjectSession {
            project_dir: project.path().to_owned(),
            project_hash: hash.to_owned(),
            state_dir: root.join("state").join(hash),
            sandbox_name: format!("agent-vm-{hash}-1"),
        }
    }

    fn store_dir(root: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = root.join("store");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    async fn seed_allowance(store: &Path, project: &ProjectDir, destination: &str) {
        ProjectRecord::new(StoreHandle::at_for_tests(store), project)
            .record(&Allowance::parse(destination).unwrap(), 1_000)
            .await
            .unwrap();
    }

    fn view_at(store: &Path, project: &ProjectDir) -> ProjectView {
        ProjectView::at_dir_for_tests(store, &ProjectId::of(project))
    }

    fn credential_plan() -> credential_injection::Plan {
        let creds = CredsState {
            gh_token_file: Some(PathBuf::from("/nonexistent/gh-token")),
            ..CredsState::default()
        };
        let allowed_repos = vec!["owner/repo".to_owned()];
        credential_injection::Plan::new(
            PathBuf::from("/nonexistent/agent-vm"),
            credential_injection::Inputs {
                creds: &creds,
                state_dir: Path::new("/nonexistent/state"),
                allowed_repos: &allowed_repos,
                provisioned: ProviderSet::default(),
                launch: &LaunchCredentials::default(),
                declares_antigravity_web: false,
            },
        )
        .unwrap()
    }

    fn published_socket_path(sessions_dir: &Path) -> Option<PathBuf> {
        let entries = std::fs::read_dir(sessions_dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".sock"))
            {
                return Some(path);
            }
        }
        None
    }

    fn recording_updater() -> (Arc<Mutex<Vec<NetworkPolicy>>>, PolicyUpdater) {
        let seen: Arc<Mutex<Vec<NetworkPolicy>>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let updater: PolicyUpdater = Arc::new(move |policy| {
            let recorder = Arc::clone(&recorder);
            Box::pin(async move {
                recorder.lock().unwrap().push(policy);
                Ok(2u64)
            })
        });
        (seen, updater)
    }

    /// R2/AC9: the published socket is listening and accepts a connect/write
    /// while the synchronous store read is gated, adoption seeds revision 1, and
    /// the socket's egress reply carries the non-default narrowing fixed at boot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn boot_publishes_listening_socket_before_reading_allowances_and_adopts_temp_store() {
        let root = short_root();
        let project = project_at(root.path(), "project");
        let store = store_dir(root.path());
        seed_allowance(&store, &project, "adopted.example").await;
        let session = session_for(root.path(), &project, "ab12cd34ef56");
        let plan = crate::network::plan_for_tests(&[], false);
        let credential_plan = credential_plan();
        let expected_narrowing = credential_plan.narrowing();
        assert_ne!(
            expected_narrowing,
            crate::effective_egress::EgressNarrowing::default()
        );

        let (started_tx, mut started_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let sessions_dir = session.sessions_dir();
        let client = tokio::spawn(async move {
            started_rx
                .wait_for(|started| *started)
                .await
                .expect("the store read was reached");
            let socket = published_socket_path(&sessions_dir)
                .expect("the published socket name exists before the store read completes");
            let mut stream = UnixStream::connect(&socket)
                .await
                .expect("connect succeeds while the store read is gated");
            stream
                .write_all(b"{\"v\":3,\"op\":\"egress\"}\n")
                .await
                .expect("write succeeds while the store read is gated");
            let _ = release_tx.send(());
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .expect("the reply arrives")
                .expect("the reply is readable");
            let reply: Reply = serde_json::from_str(&line).expect("a decodable reply");
            (socket, reply)
        });

        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan,
                ignores: DeclaredIgnores::default(),
                credential_plan: &credential_plan,
            },
            move |project_arg| {
                let _ = started_tx.send(true);
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("the client releases the gated store read");
                view_at(&store, project_arg)
            },
        );

        let (socket, reply) = tokio::time::timeout(Duration::from_secs(5), client)
            .await
            .expect("the client completes")
            .unwrap();
        match reply {
            Reply::Egress { v, egress: answer } => {
                assert_eq!(v, 3);
                assert_eq!(answer.narrowing, expected_narrowing);
                assert_ne!(
                    answer.narrowing,
                    crate::effective_egress::EgressNarrowing::default()
                );
            }
            other => panic!("expected an egress reply, got {other:?}"),
        }

        let snapshot = egress.live().allowances().snapshot();
        assert_eq!(snapshot.project.len(), 1, "{snapshot:?}");
        assert_eq!(snapshot.project[0].revision, Some(1), "{snapshot:?}");
        let requests =
            crate::network_requests::NetworkRequests::parse(&["adopted.example".to_owned()])
                .unwrap();
        assert!(
            requests
                .iter()
                .all(|request| egress.network_plan().covers(request)),
            "the post-adoption network plan covers the recorded destination"
        );
        assert!(socket.exists());
        egress.live().finish().await;
        assert!(!socket.exists(), "finish unlinks the published socket");
    }

    /// Issue concurrency test: adoption fixes the intercepted port before a
    /// grant queued during the gated store read drains, so the runtime policy
    /// carries both the adopted destination and the fresh hostname on 8443.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn boot_window_grant_uses_adopted_intercept_port_and_flushes() {
        let root = short_root();
        let project = project_at(root.path(), "project");
        let store = store_dir(root.path());
        seed_allowance(&store, &project, "tcp://api.recorded.example:8443").await;
        let session = session_for(root.path(), &project, "ab12cd34ef56");
        let file = view_at(&store, &project).file().map(Path::to_owned);
        let mut expected_plan =
            crate::network::plan_for_tests(&["tcp://configured.example:443"], false);
        let view_before = view_at(&store, &project);
        let (expected_adopted, notice) =
            expected_plan.adopt_recorded(view_before.file().unwrap(), view_before.allowances());
        assert!(notice.is_none(), "{notice:?}");
        assert_eq!(expected_adopted.len(), 1);
        let expected_combined = vec![
            Allowance::parse("tcp://api.recorded.example:8443").unwrap(),
            Allowance::parse("tcp://fresh.example:8443").unwrap(),
        ];
        let (_, expected_policy) = expected_plan
            .live_policy_plan(file.as_deref())
            .derive_for(expected_combined)
            .unwrap();

        let (started_tx, mut started_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let sessions_dir = session.sessions_dir();
        let client = tokio::spawn(async move {
            started_rx
                .wait_for(|started| *started)
                .await
                .expect("the store read was reached");
            let socket = published_socket_path(&sessions_dir)
                .expect("the published socket exists before the store read completes");
            let mut stream = UnixStream::connect(&socket)
                .await
                .expect("connect succeeds during the gated read");
            stream
                .write_all(
                    b"{\"v\":2,\"op\":\"grant\",\"destination\":\"tcp://fresh.example:8443\",\"scope\":\"session\"}\n",
                )
                .await
                .expect("write succeeds during the gated read");
            let _ = release_tx.send(());
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .expect("the grant reply arrives")
                .expect("the grant reply is readable");
            serde_json::from_str::<Reply>(&line).expect("a decodable grant reply")
        });

        let credential_plan = credential_plan();
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan: crate::network::plan_for_tests(&["tcp://configured.example:443"], false),
                ignores: DeclaredIgnores::default(),
                credential_plan: &credential_plan,
            },
            move |project_arg| {
                let _ = started_tx.send(true);
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("the client releases the gated store read");
                view_at(&store, project_arg)
            },
        );
        let reply = tokio::time::timeout(Duration::from_secs(5), client)
            .await
            .expect("the client completes")
            .unwrap();
        match reply {
            Reply::Grant {
                result: GrantResult::QueuedForBoot { destination, .. },
                ..
            } => assert_eq!(destination, "tcp://fresh.example:8443"),
            other => panic!("expected QueuedForBoot, got {other:?}"),
        }

        let (seen, updater) = recording_updater();
        let submit: AllowanceNoticeSubmitter = Arc::new(|_: &str| {});
        egress
            .live()
            .allowances()
            .attach_and_flush(updater, &submit)
            .await;
        let policies = seen.lock().unwrap().clone();
        assert_eq!(policies.len(), 1, "one flush swap");
        assert_eq!(
            format!("{:?}", policies[0]),
            format!("{expected_policy:?}"),
            "the runtime policy carries the adopted destination and fresh hostname at 8443"
        );
        let snapshot = egress.live().allowances().snapshot();
        assert!(
            snapshot.session.iter().any(|entry| entry.destination
                == Allowance::parse("tcp://fresh.example:8443").unwrap()
                && entry.revision == Some(2)),
            "{snapshot:?}"
        );
        assert!(
            snapshot.project.iter().any(|entry| entry.destination
                == Allowance::parse("tcp://api.recorded.example:8443").unwrap()
                && entry.revision == Some(1)),
            "{snapshot:?}"
        );
        egress.live().finish().await;
    }

    /// Approved cutover contract: a paused pre-attach project grant queues and is
    /// drained by the shared attach future; a request paused before `op_lock`
    /// after attachment swaps live; and the real boot seam yields a queued reply
    /// when the grant arrives before attachment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_cutover_queues_before_and_swaps_live_after() {
        // (a) Pre-attach project grant holds op_lock; shared attach is pending.
        let project = project_at(short_root().path(), "cutover-a");
        let root = short_root();
        let store = store_dir(root.path());
        let controller = LiveAllowances::new(
            &project,
            StoreHandle::at_for_tests(&store),
            crate::network::plan_for_tests(&["api.example.com"], false).live_policy_plan(None),
            &[],
        );
        let destination = "tcp://[203.0.113.50/32]:443";
        let mut pause = controller.arm_write_gate_for_tests();
        let granting = tokio::spawn({
            let controller = Arc::clone(&controller);
            async move {
                controller
                    .grant(Some(destination), AllowanceScope::Project, 1_000)
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), pause.wait_entered())
            .await
            .expect("the project grant is paused before its store write");
        let (seen, updater) = recording_updater();
        let submit: AllowanceNoticeSubmitter = Arc::new(|_: &str| {});
        let mut attach = Box::pin(controller.attach_and_flush(updater, &submit));
        assert!(
            futures::poll!(attach.as_mut()).is_pending(),
            "attach is blocked on op_lock held by the paused grant"
        );
        pause.release();
        let queued = tokio::time::timeout(Duration::from_secs(5), granting)
            .await
            .expect("the grant completes")
            .unwrap();
        assert!(
            matches!(
                queued,
                GrantResult::QueuedForBoot {
                    scope: AllowanceScope::Project,
                    ..
                }
            ),
            "{queued:?}"
        );
        tokio::time::timeout(Duration::from_secs(5), attach)
            .await
            .expect("the shared attach completes");
        assert_eq!(seen.lock().unwrap().len(), 1, "one updater call");
        let snapshot = controller.snapshot();
        assert_eq!(snapshot.project.len(), 1, "{snapshot:?}");
        assert_eq!(snapshot.project[0].revision, Some(2), "{snapshot:?}");
        assert!(snapshot.session.is_empty(), "{snapshot:?}");

        // (b) Admission gate before op_lock: attach wins, then the request swaps
        // live instead of queueing.
        let project = project_at(short_root().path(), "cutover-b");
        let controller = LiveAllowances::new(
            &project,
            StoreHandle::at_for_tests(&store_dir(short_root().path())),
            crate::network::plan_for_tests(&[], false).live_policy_plan(None),
            &[],
        );
        let live_destination = "tcp://[203.0.113.51/32]:443";
        let mut admission = controller.arm_grant_admission_gate_for_tests();
        let granting = tokio::spawn({
            let controller = Arc::clone(&controller);
            async move {
                controller
                    .grant(Some(live_destination), AllowanceScope::Session, 2_000)
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), admission.wait_entered())
            .await
            .expect("the request is paused before op_lock");
        let (seen, updater) = recording_updater();
        controller.attach_and_flush(updater, &submit).await;
        admission.release();
        let applied = tokio::time::timeout(Duration::from_secs(5), granting)
            .await
            .expect("the paused grant completes")
            .unwrap();
        assert!(
            matches!(applied, GrantResult::Applied { revision: 2, .. }),
            "{applied:?}"
        );
        let policies = seen.lock().unwrap().clone();
        assert_eq!(policies.len(), 1, "the live swap reached the updater");
        assert_eq!(
            format!("{:?}", policies[0]),
            format!(
                "{:?}",
                crate::network::plan_for_tests(&[], false)
                    .live_policy_plan(None)
                    .derive_for(vec![Allowance::parse(live_destination).unwrap()])
                    .unwrap()
                    .1
            )
        );

        // (c) Real boot seam: the grant arrives while the store read is gated,
        // replies QueuedForBoot, and the attach transition drains it.
        let root = short_root();
        let project = project_at(root.path(), "project");
        let store = store_dir(root.path());
        seed_allowance(&store, &project, "tcp://api.recorded.example:8443").await;
        let session = session_for(root.path(), &project, "ab12cd34ef56");
        let (started_tx, mut started_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let sessions_dir = session.sessions_dir();
        let client = tokio::spawn(async move {
            started_rx
                .wait_for(|started| *started)
                .await
                .expect("the store read was reached");
            let socket = published_socket_path(&sessions_dir).expect("published socket");
            let mut stream = UnixStream::connect(&socket).await.expect("connect");
            stream
                .write_all(
                    b"{\"v\":2,\"op\":\"grant\",\"destination\":\"tcp://fresh.example:8443\",\"scope\":\"session\"}\n",
                )
                .await
                .expect("write");
            let _ = release_tx.send(());
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .expect("reply arrives")
                .expect("reply readable");
            serde_json::from_str::<Reply>(&line).expect("decodable reply")
        });
        let credential_plan = credential_plan();
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan: crate::network::plan_for_tests(&["tcp://configured.example:443"], false),
                ignores: DeclaredIgnores::default(),
                credential_plan: &credential_plan,
            },
            move |project_arg| {
                let _ = started_tx.send(true);
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release read");
                view_at(&store, project_arg)
            },
        );
        let reply = tokio::time::timeout(Duration::from_secs(5), client)
            .await
            .expect("client completes")
            .unwrap();
        assert!(
            matches!(
                reply,
                Reply::Grant {
                    result: GrantResult::QueuedForBoot { .. },
                    ..
                }
            ),
            "{reply:?}"
        );
        let (seen, updater) = recording_updater();
        egress
            .live()
            .allowances()
            .attach_and_flush(updater, &submit)
            .await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        let snapshot = egress.live().allowances().snapshot();
        assert_eq!(snapshot.session.len(), 1, "{snapshot:?}");
        assert_eq!(snapshot.session[0].revision, Some(2), "{snapshot:?}");
        egress.live().finish().await;
    }

    /// R6: a regular file at the sessions path blocks socket creation, yet the
    /// launch still reads the store and adopts recorded allowances with no live
    /// feed.
    #[tokio::test]
    async fn degraded_boot_without_sessions_dir_still_adopts() {
        let root = short_root();
        let project = project_at(root.path(), "project");
        let store = store_dir(root.path());
        seed_allowance(&store, &project, "adopted.example").await;
        let session = session_for(root.path(), &project, "ab12cd34ef56");
        let sessions_dir = session.sessions_dir();
        std::fs::create_dir_all(sessions_dir.parent().unwrap()).unwrap();
        std::fs::write(&sessions_dir, b"blocking regular file").unwrap();
        let credential_plan = credential_plan();
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_plan: &credential_plan,
            },
            move |project_arg| view_at(&store, project_arg),
        );
        let live = egress.live();
        assert!(live.refusals().is_none(), "degraded boot has no live feed");
        let snapshot = live.allowances().snapshot();
        assert_eq!(snapshot.project.len(), 1, "{snapshot:?}");
        assert_eq!(snapshot.project[0].revision, Some(1), "{snapshot:?}");
        let requests =
            crate::network_requests::NetworkRequests::parse(&["adopted.example".to_owned()])
                .unwrap();
        assert!(
            requests
                .iter()
                .all(|request| egress.network_plan().covers(request)),
            "the degraded launch still adopts the recorded allowance"
        );
        assert_eq!(
            std::fs::read(&sessions_dir).unwrap(),
            b"blocking regular file",
            "the blocking file is untouched and no socket was created"
        );
        live.finish().await;
    }

    /// `None` provenance means "no store path available"; an absent file with a
    /// known path is silent too. Neither emits a project-allowance header or a
    /// warning, and neither adopts anything.
    #[tokio::test]
    async fn no_store_path_and_absent_file_are_silent() {
        let root = short_root();
        let project = project_at(root.path(), "project");
        let session_1 = session_for(root.path(), &project, "111111111111");
        let credential_plan = credential_plan();
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session_1,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_plan: &credential_plan,
            },
            |_project| ProjectView::empty(),
        );
        let mut notices = Vec::new();
        egress
            .network_plan()
            .emit_launch_notices_to(&mut notices)
            .unwrap();
        let text = String::from_utf8(notices).unwrap();
        assert!(
            !text.contains("project allowance"),
            "no project-allowance notice without a store path: {text}"
        );
        assert!(
            egress.live().allowances().snapshot().project.is_empty(),
            "nothing was adopted without a store path"
        );
        let (_, _, warnings) = egress.into_parts();
        assert!(warnings.is_empty(), "{warnings:?}");

        let session_2 = session_for(root.path(), &project, "222222222222");
        let store = store_dir(root.path());
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session_2,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_plan: &credential_plan,
            },
            move |project_arg| view_at(&store, project_arg),
        );
        let mut notices = Vec::new();
        egress
            .network_plan()
            .emit_launch_notices_to(&mut notices)
            .unwrap();
        let text = String::from_utf8(notices).unwrap();
        assert!(
            !text.contains("project allowance"),
            "an absent file emits no project-allowance notice: {text}"
        );
        assert!(
            egress.live().allowances().snapshot().project.is_empty(),
            "an absent file adopts nothing"
        );
        let (_, _, warnings) = egress.into_parts();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}
