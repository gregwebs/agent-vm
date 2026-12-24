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
use crate::effective_egress::EgressNarrowing;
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
    pub(crate) credential_narrowing: EgressNarrowing,
}

impl SessionEgress {
    pub(crate) fn boot(inputs: SessionEgressInputs<'_>) -> Self {
        Self::boot_with_stores(
            inputs,
            crate::allowances::for_launch,
            crate::ignores::project_ignores_for_launch,
        )
    }

    /// Test seam: gate the store reads while the published socket is already
    /// listening. Production uses [`Self::boot`].
    #[cfg(test)]
    fn boot_with<F>(inputs: SessionEgressInputs<'_>, read_allowances: F) -> Self
    where
        F: FnOnce(&ProjectDir) -> ProjectView,
    {
        Self::boot_with_stores(inputs, read_allowances, |_| {
            crate::ignores::ProjectIgnoreView::empty()
        })
    }

    fn boot_with_stores<F, G>(
        inputs: SessionEgressInputs<'_>,
        read_allowances: F,
        read_ignores: G,
    ) -> Self
    where
        F: FnOnce(&ProjectDir) -> ProjectView,
        G: FnOnce(&ProjectDir) -> crate::ignores::ProjectIgnoreView,
    {
        let SessionEgressInputs {
            session,
            project,
            mut plan,
            ignores,
            credential_narrowing,
        } = inputs;
        let mut warnings = Vec::new();
        let live = LiveSession::start_with_prepared(session, || {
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
            let mut merged_ignores = ignores;
            let project_ignores = read_ignores(project);
            if let Some(notice) = project_ignores.notice() {
                warnings.push(format!("warning: {notice}"));
            }
            for record in project_ignores.records() {
                merged_ignores.insert_project(
                    record.destination(),
                    record.record_id().clone(),
                    record.source().to_owned(),
                );
            }
            let baseline = plan.live_policy_plan(recorded.file());
            let allowances =
                LiveAllowances::new(project, recorded.store_handle(), baseline, &adopted);
            (allowances, credential_narrowing, merged_ignores)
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
    use crate::egress_policy::Allowance;
    use crate::image_pin::ProjectId;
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

    fn credential_narrowing() -> EgressNarrowing {
        EgressNarrowing {
            credential_rules: true,
            github_repos: vec!["owner/repo".to_owned()],
        }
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
        let updater: PolicyUpdater = Arc::new(move |update| {
            let recorder = Arc::clone(&recorder);
            Box::pin(async move {
                recorder.lock().unwrap().push(update.policy);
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
        let expected_narrowing = credential_narrowing();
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
                credential_narrowing: expected_narrowing.clone(),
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

        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan: crate::network::plan_for_tests(&["tcp://configured.example:443"], false),
                ignores: DeclaredIgnores::default(),
                credential_narrowing: credential_narrowing(),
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
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan: crate::network::plan_for_tests(&["tcp://configured.example:443"], false),
                ignores: DeclaredIgnores::default(),
                credential_narrowing: credential_narrowing(),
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
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_narrowing: credential_narrowing(),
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
        let egress = SessionEgress::boot_with(
            SessionEgressInputs {
                session: &session_1,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_narrowing: credential_narrowing(),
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
                credential_narrowing: credential_narrowing(),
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

    fn ignore_store_dir(root: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = root.join("ignore-store");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn seed_project_ignore(
        store: &Path,
        project: &ProjectDir,
        name: &str,
        id: &crate::ignores::RecordId,
    ) {
        let project_id = crate::image_pin::ProjectId::of(project);
        handle_at(store)
            .record_path(
                project_id.as_str(),
                project.path(),
                &crate::ignores::IgnoredName::parse(name).unwrap(),
                id,
                1_000,
            )
            .unwrap();
    }

    fn handle_at(store: &Path) -> crate::ignores::store::Handle {
        crate::ignores::store::Handle::at_for_tests(store)
    }

    fn project_view_at(store: &Path, project: &ProjectDir) -> crate::ignores::ProjectIgnoreView {
        crate::ignores::store::view_at_for_tests(store, &crate::image_pin::ProjectId::of(project))
    }

    fn ingest_named_egress(live: &LiveSession, name: &str) -> crate::refusal::feed::IngestOutcome {
        use microsandbox::logs::{
            LogSource, NameSource, NetworkLogEvent, NetworkLogRecord, NetworkRefusal, RefusalLayer,
            RefusalSite,
        };
        let now_ms = crate::refusal::feed::now_ms();
        let record = NetworkLogRecord {
            v: 1,
            t: chrono::DateTime::from_timestamp_millis(now_ms).unwrap(),
            s: LogSource::Network,
            event: NetworkLogEvent::Refusal(NetworkRefusal {
                site: RefusalSite::TlsSni,
                layer: RefusalLayer::Tenant,
                protocol: microsandbox_types::Protocol::Tcp,
                dst_ip: Some("198.51.100.7".parse().unwrap()),
                dst_port: Some(443),
                name: Some(name.to_owned()),
                name_source: NameSource::Sni,
                revision: 1,
                credential: None,
                location: None,
                reason: None,
            }),
        };
        let feed = live.refusals().expect("a live refusal feed");
        let mut dirty = false;
        feed.ingest(&record, &mut dirty, now_ms)
            .expect("the refusal was ingested")
    }

    #[tokio::test]
    async fn project_ignore_applies_to_another_tool_and_not_to_another_project() {
        let root = short_root();
        let project = project_at(root.path(), "project");
        let other = project_at(root.path(), "other");
        let store = ignore_store_dir(root.path());
        let id = crate::ignores::RecordId::generate();
        seed_project_ignore(&store, &project, "quiet.example", &id);

        // First tool launch has a declaration for a different name; the project
        // store's record still applies to this tool.
        let mut declared = DeclaredIgnores::default();
        declared.insert_first_with_source(
            &crate::ignores::IgnoredName::parse("declared.example").unwrap(),
            "build",
            crate::ignores::DeclaredSource::built_in(),
        );
        let session_a = session_for(root.path(), &project, "aaaaaaaaaaaa");
        let egress = SessionEgress::boot_with_stores(
            SessionEgressInputs {
                session: &session_a,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: declared,
                credential_narrowing: credential_narrowing(),
            },
            |_| ProjectView::empty(),
            |project_arg| project_view_at(&store, project_arg),
        );
        assert!(matches!(
            ingest_named_egress(egress.live(), "quiet.example"),
            crate::refusal::feed::IngestOutcome::Quiet
        ));
        let snapshot = egress.live().refusals().unwrap().snapshot();
        let row = snapshot
            .entries
            .iter()
            .find(|entry| entry.destination_cell().contains("quiet.example"))
            .expect("the ignored row is recorded");
        assert_eq!(
            row.ignored.as_ref().map(|mark| mark.tool.as_str()),
            Some("project")
        );
        let page = egress.live().refusals().unwrap().ignore_page(None);
        assert!(
            page.rows.iter().any(|row| row.name == "quiet.example"
                && row.sources.iter().any(|source| matches!(
                    source,
                    crate::ignores::WireSource::Project { record_id } if record_id == id.as_str()
                ))),
            "the page carries the adopted project record: {page:?}"
        );
        egress.live().finish().await;

        // A different tool with no declarations also adopts the same row.
        let session_b = session_for(root.path(), &project, "bbbbbbbbbbbb");
        let egress = SessionEgress::boot_with_stores(
            SessionEgressInputs {
                session: &session_b,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_narrowing: credential_narrowing(),
            },
            |_| ProjectView::empty(),
            |project_arg| project_view_at(&store, project_arg),
        );
        assert!(matches!(
            ingest_named_egress(egress.live(), "quiet.example"),
            crate::refusal::feed::IngestOutcome::Quiet
        ));
        egress.live().finish().await;

        // Another project in the same store inherits nothing.
        let session_c = session_for(root.path(), &other, "cccccccccccc");
        let egress = SessionEgress::boot_with_stores(
            SessionEgressInputs {
                session: &session_c,
                project: &other,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_narrowing: credential_narrowing(),
            },
            |_| ProjectView::empty(),
            |project_arg| project_view_at(&store, project_arg),
        );
        assert!(matches!(
            ingest_named_egress(egress.live(), "quiet.example"),
            crate::refusal::feed::IngestOutcome::Announced { .. }
        ));
        let snapshot = egress.live().refusals().unwrap().snapshot();
        assert!(snapshot.entries.iter().all(|entry| entry.ignored.is_none()));
        egress.live().finish().await;
    }

    #[tokio::test]
    async fn corrupt_project_ignore_store_is_not_applied_named_once_and_untouched() {
        let root = short_root();
        let project = project_at(root.path(), "project");
        let store = ignore_store_dir(root.path());
        let file = store.join(crate::ignores::store::FILE);
        let corrupt = b"{not a store";
        std::fs::write(&file, corrupt).unwrap();
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::metadata(&file).unwrap();
        let before_ino = before.ino();
        let before_modified = before.modified().unwrap();

        let session = session_for(root.path(), &project, "dddddddddddd");
        let egress = SessionEgress::boot_with_stores(
            SessionEgressInputs {
                session: &session,
                project: &project,
                plan: crate::network::plan_for_tests(&[], false),
                ignores: DeclaredIgnores::default(),
                credential_narrowing: credential_narrowing(),
            },
            |_| ProjectView::empty(),
            |project_arg| project_view_at(&store, project_arg),
        );
        assert!(matches!(
            ingest_named_egress(egress.live(), "quiet.example"),
            crate::refusal::feed::IngestOutcome::Announced { .. }
        ));
        let snapshot = egress.live().refusals().unwrap().snapshot();
        assert!(snapshot.entries.iter().all(|entry| entry.ignored.is_none()));
        let (_, _, warnings) = egress.into_parts();
        let joined = warnings.join("\n");
        assert!(joined.contains("project ignores not applied"), "{joined}");
        assert_eq!(
            joined.matches(file.to_string_lossy().as_ref()).count(),
            1,
            "the file is named once: {joined}"
        );
        let after = std::fs::metadata(&file).unwrap();
        assert_eq!(after.ino(), before_ino);
        assert_eq!(after.modified().unwrap(), before_modified);
        assert_eq!(std::fs::read(&file).unwrap(), corrupt);
    }
}
