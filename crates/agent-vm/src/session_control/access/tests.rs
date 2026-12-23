//! Domain tests for session state, roster rules, resolution and refusal actions.

use super::super::{DirectoryObservation, LogObservation};
use super::*;
use crate::refusal::{Destination, EntryKey, Kind, SessionInfo};

mod ignores;

fn snapshot(
    id: &str,
    ended_ms: Option<i64>,
    socket: bool,
    entries: Vec<RefusalEntry>,
) -> SessionSnapshot {
    let mut snapshot = SessionSnapshot::new(SessionInfo {
        id: SessionId::parse(id).unwrap(),
        pid: 1,
        started_ms: 0,
        socket,
    });
    snapshot.ended_ms = ended_ms;
    snapshot.heartbeat_ms = None;
    snapshot.entries = entries;
    snapshot
}

fn entry(id: &str, ms: i64) -> RefusalEntry {
    RefusalEntry {
        id: id.to_owned(),
        key: EntryKey {
            kind: Kind::NetworkDenial,
            destination: Destination::Address {
                protocol: "tcp".into(),
                ip: Some("203.0.113.10".parse().unwrap()),
                port: Some(443),
            },
            credential: None,
        },
        layer: "tenant".into(),
        last_site: "tcp-syn".into(),
        last_ip: None,
        name: None,
        last_location: None,
        last_reason: None,
        last_revision: 1,
        count: 1,
        ignored: None,
        first_ms: ms,
        last_ms: ms,

        ..Default::default()
    }
}

fn build_roster(rows: Vec<SessionSnapshot>) -> SessionRoster {
    let discovery = Discovery {
        live: Vec::new(),
        logged: rows,
        unresponsive: Vec::new(),
        live_allowances: Vec::new(),
        evicted_sessions: 0,
        warnings: Vec::new(),
        directory: DirectoryObservation::Enumerated,
        log: LogObservation::Readable,
        unresolved: Vec::new(),
        directory_notice: None,
    };
    SessionRoster::of(&discovery, 0)
}

#[test]
fn state_offer_and_route_matrix() {
    let running = snapshot("aaaaaaaa", None, true, vec![]);
    assert_eq!(
        SessionState::of(&running, true, false, 0),
        SessionState::Running
    );
    assert_eq!(SessionState::Running.label(), "running");
    assert!(SessionState::Running.is_active());
    assert_eq!(
        SessionState::Running.allow_offer(),
        AllowOffer::SessionOrProject
    );
    assert_eq!(
        AllowOffer::SessionOrProject.route(AllowanceScope::Session),
        GrantRoute::Live(AllowanceScope::Session)
    );
    assert_eq!(
        AllowOffer::SessionOrProject.route(AllowanceScope::Project),
        GrantRoute::Live(AllowanceScope::Project)
    );
    assert_eq!(
        AllowOffer::SessionOrProject.route(AllowanceScope::All),
        GrantRoute::Refused(OfferRefusal::InvalidScope)
    );

    let ended = snapshot("bbbbbbbb", Some(1), true, vec![]);
    assert_eq!(
        SessionState::of(&ended, false, false, 0),
        SessionState::Ended
    );
    assert_eq!(SessionState::Ended.allow_offer(), AllowOffer::ProjectOnly);
    assert_eq!(
        AllowOffer::ProjectOnly.route(AllowanceScope::Project),
        GrantRoute::RecordOnly(AllowanceScope::Project)
    );
    assert_eq!(
        AllowOffer::ProjectOnly.route(AllowanceScope::Session),
        GrantRoute::Refused(OfferRefusal::SessionEnded)
    );

    assert_eq!(
        SessionState::of(&running, false, true, 0),
        SessionState::NotResponding
    );
    assert_eq!(SessionState::NotResponding.allow_offer(), AllowOffer::None);
    assert_eq!(
        AllowOffer::None.route(AllowanceScope::Session),
        GrantRoute::Refused(OfferRefusal::CannotConfirm)
    );

    let mut socketless = snapshot("cccccccc", None, false, vec![]);
    socketless.heartbeat_ms = Some(0);
    assert_eq!(
        SessionState::of(&socketless, false, false, 0),
        SessionState::RunningNoSocket
    );
    assert_eq!(
        SessionState::RunningNoSocket.label(),
        "running (no control socket)"
    );
    assert!(SessionState::RunningNoSocket.is_active());
    assert_eq!(
        SessionState::RunningNoSocket.allow_offer(),
        AllowOffer::None
    );
    assert_eq!(
        SessionState::RunningNoSocket.silent_reason(),
        Some(crate::allowances::SilentReason::HasNoControlSocket)
    );
    assert_eq!(
        SessionState::NotResponding.silent_reason(),
        Some(crate::allowances::SilentReason::NotResponding)
    );

    let fresh = snapshot("dddddddd", None, false, vec![]);
    assert_eq!(
        SessionState::of(&fresh, false, false, 0),
        SessionState::EndedUnclean
    );
    assert_eq!(SessionState::EndedUnclean.label(), "ended (unclean)");
    assert_eq!(
        SessionState::EndedUnclean.allow_offer(),
        AllowOffer::ProjectOnly
    );
}

#[test]
fn roster_live_wins_and_candidates_include_unresponsive() {
    let mut live = snapshot("aaaaaaaa", None, true, vec![]);
    live.rev = 7;
    let logged = snapshot("aaaaaaaa", Some(1), true, vec![]);
    let other = snapshot("bbbbbbbb", Some(1), true, vec![]);
    let discovery = Discovery {
        live: vec![live],
        logged: vec![logged, other],
        unresponsive: vec![SessionId::parse("cccccccc").unwrap()],
        live_allowances: Vec::new(),
        evicted_sessions: 0,
        warnings: Vec::new(),
        directory: DirectoryObservation::Enumerated,
        log: LogObservation::Readable,
        unresolved: Vec::new(),
        directory_notice: None,
    };
    let roster = SessionRoster::of(&discovery, 0);
    assert_eq!(roster.rows().len(), 2);
    assert_eq!(roster.rows()[0].state, SessionState::Running);
    assert_eq!(roster.rows()[0].snapshot.rev, 7);
    let candidates = roster.candidates(&discovery);
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[2].state, SessionState::NotResponding);
    let silent = roster.silent_sessions(&discovery);
    assert_eq!(silent.len(), 1);
    assert_eq!(silent[0].0.as_str(), "cccccccc");
    let siblings = roster.siblings(Some(&SessionId::parse("aaaaaaaa").unwrap()));
    assert_eq!(siblings.len(), 1);
    assert_eq!(siblings[0].id.as_str(), "bbbbbbbb");
}

#[test]
fn doubled_uses_whole_session_entries_not_a_display_window() {
    let roster = build_roster(vec![snapshot(
        "aaaaaaaa",
        Some(1),
        true,
        vec![
            entry("aaaaaaaa", 1),
            entry("aaaaaaaa", 2),
            entry("bbbbbbbb", 3),
        ],
    )]);
    let id = SessionId::parse("aaaaaaaa").unwrap();
    assert!(roster.doubled(&id, "aaaaaaaa"));
    assert!(!roster.doubled(&id, "bbbbbbbb"));
    let rows = roster.sessions_carrying("aaaaaaaa");
    assert_eq!(rows.len(), 1);
    assert!(rows[0].carries_refusal("bbbbbbbb"));
}

#[test]
fn shared_refusal_ids_over_selected_rows_only() {
    let a = SessionRow {
        snapshot: snapshot("aaaaaaaa", Some(1), true, vec![entry("deadbeef", 1)]),
        state: SessionState::Ended,
    };
    let b = SessionRow {
        snapshot: snapshot("bbbbbbbb", Some(1), true, vec![entry("deadbeef", 1)]),
        state: SessionState::Ended,
    };
    assert_eq!(
        shared_refusal_ids(&[a.clone(), b]),
        vec!["deadbeef".to_owned()]
    );
    assert!(shared_refusal_ids(&[a]).is_empty());
}

#[test]
fn refusal_selection_precedence() {
    let roster = build_roster(vec![
        snapshot(
            "aaaaaaaa",
            Some(1),
            true,
            vec![entry("deadbeef", 1), entry("deadbeef", 2)],
        ),
        snapshot("bbbbbbbb", Some(1), true, vec![entry("deadbeef", 1)]),
    ]);
    let id = RefusalId::parse("deadbeef").unwrap();
    assert!(matches!(
        roster.select_refusal(&id, None),
        Err(RefusalNotSelected::Ambiguous { .. })
    ));
    let a = SessionId::parse("aaaaaaaa").unwrap();
    assert!(matches!(
        roster.select_refusal(&id, Some(&a)),
        Err(RefusalNotSelected::Doubled { .. })
    ));
    let b = SessionId::parse("bbbbbbbb").unwrap();
    assert!(roster.select_refusal(&id, Some(&b)).is_ok());
    let unknown = SessionId::parse("cccccccc").unwrap();
    assert!(matches!(
        roster.select_refusal(&id, Some(&unknown)),
        Err(RefusalNotSelected::UnknownSession { .. })
    ));
    let missing = RefusalId::parse("12345678").unwrap();
    assert!(matches!(
        roster.select_refusal(&missing, None),
        Err(RefusalNotSelected::Missing { named: None, .. })
    ));
}

#[test]
fn legacy_revoke_resolution() {
    let mut active = snapshot("aaaaaaaa", None, false, vec![]);
    active.heartbeat_ms = Some(0);
    let roster = build_roster(vec![
        active.clone(),
        snapshot("bbbbbbbb", Some(2), true, vec![]),
    ]);
    let a = SessionId::parse("aaaaaaaa").unwrap();
    let b = SessionId::parse("bbbbbbbb").unwrap();
    assert!(matches!(
        roster.resolve_revoke(None),
        RevokeResolution::Target {
            validated_live: false,
            ..
        }
    ));
    assert!(matches!(
        roster.resolve_revoke(Some(&b)),
        RevokeResolution::Target { .. }
    ));
    let unknown = SessionId::parse("cccccccc").unwrap();
    assert!(matches!(
        roster.resolve_revoke(Some(&unknown)),
        RevokeResolution::Unknown { .. }
    ));
    let mut second = snapshot("bbbbbbbb", None, false, vec![]);
    second.heartbeat_ms = Some(0);
    let two = build_roster(vec![active, second]);
    assert!(matches!(
        two.resolve_revoke(None),
        RevokeResolution::Ambiguous { .. }
    ));
    let empty = build_roster(vec![]);
    assert!(matches!(
        empty.resolve_revoke(None),
        RevokeResolution::Offline
    ));
    let _ = a;
}

#[test]
fn refusal_action_uses_real_snapshots_and_order() {
    let entry = entry("deadbeef", 1);
    let session = SessionId::parse("aaaaaaaa").unwrap();
    let view = ProjectView::empty();
    assert!(matches!(
        refusal_action(
            &view,
            &entry,
            &session,
            AllowOffer::SessionOrProject,
            false,
            None
        ),
        RefusalAction::Offer {
            offer: AllowOffer::SessionOrProject,
            ..
        }
    ));
    assert!(matches!(
        refusal_action(
            &view,
            &entry,
            &session,
            AllowOffer::SessionOrProject,
            true,
            None
        ),
        RefusalAction::Doubled
    ));
    let bad = RefusalEntry {
        id: "not-an-id".into(),
        ..entry.clone()
    };
    assert!(matches!(
        refusal_action(
            &view,
            &bad,
            &session,
            AllowOffer::SessionOrProject,
            false,
            None
        ),
        RefusalAction::MalformedId
    ));
    let view = ProjectView::for_tests(&["tcp://[203.0.113.10/32]:443"], 1_000, None);
    let action = refusal_action(
        &view,
        &entry,
        &session,
        AllowOffer::SessionOrProject,
        false,
        None,
    );
    match action {
        RefusalAction::Recorded {
            destination,
            recorded_ms,
            note,
        } => {
            assert_eq!(destination.to_string(), "tcp://[203.0.113.10/32]:443");
            assert_eq!(recorded_ms, 1_000);
            assert!(matches!(note, RecordedNote::Allow(_)));
        }
        other => panic!("expected recorded, got {other:?}"),
    }
    let action = refusal_action(&view, &entry, &session, AllowOffer::None, false, None);
    assert!(matches!(
        action,
        RefusalAction::Recorded {
            note: RecordedNote::None,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// #875: durable selection, orchestration, and classified transport outcomes
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::allowances::{
    AllowanceScope, ProjectRecord, ProjectView, RevokeRecordOutcome, RevokeRecordScope, StoreHandle,
};
use crate::egress_policy::Allowance;
use crate::project::ProjectDir;
use crate::refusal::log::SessionsDir;
use crate::session::ProjectSession;
use crate::session_control::{
    RevokeAnswer, RevokeRecordAnswer, prepare_durable_revoke_at_state_root,
};

use super::revoke::{RevokeTransport, revoke_with_transport};
use super::{DurableRevokeRequest, RevokeRequest, SiblingContext};

const NOW: i64 = 1_760_000_000_000;
const DEST: &str = "tcp://[203.0.113.40/32]:443";

struct FakeTransport {
    record: Mutex<Option<RevokeRecordAnswer>>,
    v2: Mutex<Option<RevokeAnswer>>,
    record_calls: AtomicUsize,
    v2_calls: AtomicUsize,
}

impl FakeTransport {
    fn record(answer: RevokeRecordAnswer) -> Arc<Self> {
        Arc::new(Self {
            record: Mutex::new(Some(answer)),
            v2: Mutex::new(None),
            record_calls: AtomicUsize::new(0),
            v2_calls: AtomicUsize::new(0),
        })
    }
}

impl RevokeTransport for FakeTransport {
    fn revoke_record(
        &self,
        _path: &std::path::Path,
        _expected: &SessionId,
        _store: Option<&crate::allowances::StoreIdentity>,
        _destination: &Allowance,
        _scope: RevokeRecordScope,
    ) -> RevokeRecordAnswer {
        self.record_calls.fetch_add(1, Ordering::SeqCst);
        self.record
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| RevokeRecordAnswer::Indeterminate("no fake answer".to_owned()))
    }

    fn revoke_classified(
        &self,
        _path: &std::path::Path,
        _destination: &Allowance,
        _scope: AllowanceScope,
    ) -> RevokeAnswer {
        self.v2_calls.fetch_add(1, Ordering::SeqCst);
        self.v2
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| RevokeAnswer::Indeterminate("no fake v2 answer".to_owned()))
    }
}

fn project_and_store(root: &std::path::Path) -> (ProjectDir, StoreHandle, ProjectView) {
    let project = ProjectDir::from_path_for_tests(root).unwrap();
    let store_dir = root.join("store");
    std::fs::create_dir_all(&store_dir).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = StoreHandle::at_for_tests(&store_dir);
    let view =
        ProjectView::at_dir_for_tests(&store_dir, &crate::image_pin::ProjectId::of(&project));
    (project, store, view)
}

fn seed_record(store: &StoreHandle, project: &ProjectDir, destination: &Allowance) -> bool {
    ProjectRecord::new(store.clone(), project)
        .record_blocking(destination, 1_000)
        .is_ok()
}

fn stored(store_dir: &std::path::Path, project: &ProjectDir) -> bool {
    let view = ProjectView::at_dir_for_tests(store_dir, &crate::image_pin::ProjectId::of(project));
    !view.allowances().entries().is_empty()
}

async fn call_durable(
    root: &std::path::Path,
    project: &ProjectDir,
    view: &ProjectView,
    destination: &Allowance,
    wanted: Option<&SessionId>,
    transport: &impl RevokeTransport,
) -> RevokeReport {
    tokio::task::block_in_place(|| {
        let prepared =
            prepare_durable_revoke_at_state_root(project, root, NOW).expect("preparation succeeds");
        let request = RevokeRequest::Durable(DurableRevokeRequest {
            allowances: view,
            destination: destination.clone(),
            scope: RevokeRecordScope::Project,
            wanted,
            prepared,
        });
        let mut before = |_: &SiblingContext| Ok(());
        revoke_with_transport(request, &mut before, transport).expect("the revoke command succeeds")
    })
}

async fn live_target(
    root: &std::path::Path,
    project: &ProjectDir,
    store: &StoreHandle,
) -> crate::session_control::LiveSession {
    let session = ProjectSession::at_state_root(project, root);
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    crate::session_control::LiveSession::start(
        &session,
        crate::session_control::LiveSetup {
            project,
            store: store.clone(),
            plan,
            ignores: crate::ignores::DeclaredIgnores::default(),
            adopted: &[],
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_sessions_dir_prepared_durable_direct_deletes() {
    let root = tempfile::tempdir().unwrap();
    let (project, store, view) = project_and_store(root.path());
    let destination = Allowance::parse(DEST).unwrap();
    assert!(seed_record(&store, &project, &destination));
    let session = ProjectSession::at_state_root(&project, root.path());
    assert!(!session.sessions_dir().exists());
    let transport = FakeTransport::record(RevokeRecordAnswer::Indeterminate("unused".to_owned()));
    let report = call_durable(
        root.path(),
        &project,
        &view,
        &destination,
        None,
        &*transport,
    )
    .await;
    match report.outcome {
        super::RevokeOutcome::Offline { durable, .. } => {
            assert_eq!(durable, super::DurableDelete::Removed);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !stored(&root.path().join("store"), &project),
        "the record was deleted"
    );
    assert_eq!(transport.record_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_send_loss_indeterminate_classified() {
    let root = tempfile::tempdir().unwrap();
    let (project, store, view) = project_and_store(root.path());
    let live = live_target(root.path(), &project, &store).await;
    let destination = Allowance::parse(DEST).unwrap();
    assert!(seed_record(&store, &project, &destination));
    let transport = FakeTransport::record(RevokeRecordAnswer::Indeterminate(
        "the launcher closed after receiving the request".to_owned(),
    ));
    let report = call_durable(
        root.path(),
        &project,
        &view,
        &destination,
        None,
        &*transport,
    )
    .await;
    match report.outcome {
        super::RevokeOutcome::LiveIndeterminate {
            durable, protocol, ..
        } => {
            assert_eq!(
                durable,
                super::DurableDelete::Unknown,
                "row:revoke-record-indeterminate-misclassified a post-send loss is indeterminate, not no-peer"
            );
            assert_eq!(protocol, super::RevokeProtocol::V5);
        }
        other => panic!(
            "row:revoke-record-indeterminate-misclassified expected LiveIndeterminate, got {other:?}"
        ),
    }
    assert!(
        stored(&root.path().join("store"), &project),
        "no direct delete"
    );
    assert_eq!(transport.record_calls.load(Ordering::SeqCst), 1);
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_found_after_selected_live_never_deletes() {
    let root = tempfile::tempdir().unwrap();
    let (project, store, view) = project_and_store(root.path());
    let live = live_target(root.path(), &project, &store).await;
    let destination = Allowance::parse(DEST).unwrap();
    assert!(seed_record(&store, &project, &destination));
    let transport = FakeTransport::record(RevokeRecordAnswer::NoPeer(
        "connecting: no such file or directory".to_owned(),
    ));
    let report = call_durable(
        root.path(),
        &project,
        &view,
        &destination,
        None,
        &*transport,
    )
    .await;
    match report.outcome {
        super::RevokeOutcome::LiveUnavailable {
            durable, no_peer, ..
        } => {
            assert_eq!(durable, super::DurableDelete::NotRequested);
            assert!(
                no_peer,
                "row:revoke-record-not-found-misclassified NotFound is no-peer, not unavailable"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(
        stored(&root.path().join("store"), &project),
        "NotFound after selection deletes nothing"
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busy_connect_keeps_record() {
    let root = tempfile::tempdir().unwrap();
    let (project, store, view) = project_and_store(root.path());
    let live = live_target(root.path(), &project, &store).await;
    let destination = Allowance::parse(DEST).unwrap();
    assert!(seed_record(&store, &project, &destination));
    let transport = FakeTransport::record(RevokeRecordAnswer::Unavailable(
        "connecting: connection refused".to_owned(),
    ));
    let report = call_durable(
        root.path(),
        &project,
        &view,
        &destination,
        None,
        &*transport,
    )
    .await;
    match report.outcome {
        super::RevokeOutcome::LiveUnavailable {
            durable, no_peer, ..
        } => {
            assert_eq!(durable, super::DurableDelete::NotRequested);
            assert!(
                !no_peer,
                "row:revoke-record-unavailable-misclassified ConnectionRefused is Unavailable, not NoPeer"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(
        stored(&root.path().join("store"), &project),
        "a busy connect deletes nothing"
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_store_mismatch_refuses_without_deleting_both_records() {
    let root = tempfile::tempdir().unwrap();
    let (project, launcher_store, _) = project_and_store(root.path());
    let live = live_target(root.path(), &project, &launcher_store).await;
    let client_store_dir = root.path().join("client-store");
    std::fs::create_dir_all(&client_store_dir).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&client_store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let client_store = StoreHandle::at_for_tests(&client_store_dir);
    let client_view = ProjectView::at_dir_for_tests(
        &client_store_dir,
        &crate::image_pin::ProjectId::of(&project),
    );
    let destination = Allowance::parse(DEST).unwrap();
    assert!(seed_record(&launcher_store, &project, &destination));
    assert!(seed_record(&client_store, &project, &destination));
    let report = tokio::task::block_in_place(|| {
        let prepared =
            prepare_durable_revoke_at_state_root(&project, root.path(), NOW).expect("prepared");
        let request = RevokeRequest::Durable(DurableRevokeRequest {
            allowances: &client_view,
            destination: destination.clone(),
            scope: RevokeRecordScope::Project,
            wanted: None,
            prepared,
        });
        let mut before = |_: &SiblingContext| Ok(());
        crate::session_control::access::revoke(request, &mut before).expect("command")
    });
    match report.outcome {
        super::RevokeOutcome::LiveRefused {
            refusal, protocol, ..
        } => {
            assert_eq!(
                refusal,
                RevokeRefusal::StoreMismatch,
                "row:revoke-record-store-mismatch-misclassified a different store is StoreMismatch"
            );
            assert_eq!(protocol, super::RevokeProtocol::V5);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        stored(&root.path().join("store"), &project),
        "launcher store intact"
    );
    assert!(stored(&client_store_dir, &project), "client store intact");
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ended_log_target_with_unresolved_peer_refuses_without_deleting() {
    let root = tempfile::tempdir().unwrap();
    let (project, store, view) = project_and_store(root.path());
    let session = ProjectSession::at_state_root(&project, root.path());
    let dir = SessionsDir::open_or_create(&session.sessions_dir()).unwrap();
    let mut ended = snapshot("aaaaaaaa", Some(NOW - 1_000), true, vec![]);
    ended.info.socket = true;
    dir.write(&ended, NOW).unwrap();
    let listener =
        tokio::net::UnixListener::bind(dir.socket_path(&SessionId::parse("bbbbbbbb").unwrap()))
            .unwrap();
    let dropped = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let destination = Allowance::parse(DEST).unwrap();
    assert!(seed_record(&store, &project, &destination));
    let transport = FakeTransport::record(RevokeRecordAnswer::Outcome(
        RevokeRecordOutcome::Completed {
            removed: crate::allowances::RemovedRecord::Removed,
            result: crate::allowances::RevokeResult::Unconfirmed {
                destination: destination.to_string(),
                scope: AllowanceScope::Project,
                reason: crate::allowances::UnconfirmedReason::SandboxStarting,
            },
        },
    ));
    let wanted = SessionId::parse("aaaaaaaa").unwrap();
    let report = call_durable(
        root.path(),
        &project,
        &view,
        &destination,
        Some(&wanted),
        &*transport,
    )
    .await;
    match report.outcome {
        super::RevokeOutcome::SelectionUncertain { issues, .. } => {
            assert!(
                issues.iter().any(|(id, _)| id.as_str() == "bbbbbbbb"),
                "{issues:?}"
            );
        }
        other => panic!(
            "row:direct-delete-authorization-ignored an unresolved peer blocks direct delete: {other:?}"
        ),
    }
    assert!(
        stored(&root.path().join("store"), &project),
        "the record remains"
    );
    assert_eq!(transport.record_calls.load(Ordering::SeqCst), 0);
    dropped.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lone_socketless_or_fresh_log_writer_refuses() {
    for (index, socket_bit) in [false, true].into_iter().enumerate() {
        let root = tempfile::tempdir().unwrap();
        let (project, store, view) = project_and_store(root.path());
        let session = ProjectSession::at_state_root(&project, root.path());
        let dir = SessionsDir::open_or_create(&session.sessions_dir()).unwrap();
        let mut row = snapshot(
            if index == 0 { "cccccccc" } else { "dddddddd" },
            None,
            socket_bit,
            vec![],
        );
        row.heartbeat_ms = Some(NOW);
        dir.write(&row, NOW).unwrap();
        let destination = Allowance::parse(DEST).unwrap();
        assert!(seed_record(&store, &project, &destination));
        let transport =
            FakeTransport::record(RevokeRecordAnswer::Indeterminate("unused".to_owned()));
        let report = call_durable(
            root.path(),
            &project,
            &view,
            &destination,
            None,
            &*transport,
        )
        .await;
        match report.outcome {
            super::RevokeOutcome::SelectionUncertain { live, .. } => {
                assert_eq!(live.len(), 1, "{live:?}");
                let expected = if index == 0 {
                    super::LiveWriterSource::Socketless
                } else {
                    super::LiveWriterSource::FreshNonEndedLog
                };
                assert_eq!(live[0].source, expected);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            stored(&root.path().join("store"), &project),
            "no direct delete"
        );
        assert_eq!(transport.record_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reachable_peer_fresh_log_dedupes_but_other_fresh_writer_refuses() {
    for other_writer in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let (project, store, view) = project_and_store(root.path());
        let live = live_target(root.path(), &project, &store).await;
        let id = live.id().clone();
        let destination = Allowance::parse(DEST).unwrap();
        assert!(seed_record(&store, &project, &destination));
        let session = ProjectSession::at_state_root(&project, root.path());
        let dir = SessionsDir::open(&session.sessions_dir()).unwrap().unwrap();
        let mut own = snapshot(id.as_str(), None, true, vec![]);
        own.heartbeat_ms = Some(NOW);
        dir.write(&own, NOW).unwrap();
        if other_writer {
            let mut other = snapshot("eeeeeeee", None, true, vec![]);
            other.heartbeat_ms = Some(NOW);
            dir.write(&other, NOW).unwrap();
        }
        let transport = FakeTransport::record(RevokeRecordAnswer::Outcome(
            RevokeRecordOutcome::Completed {
                removed: crate::allowances::RemovedRecord::Absent,
                result: crate::allowances::RevokeResult::NotInSession {
                    destination: destination.to_string(),
                    scope: AllowanceScope::Project,
                    revision: None,
                    still_effective: false,
                },
            },
        ));
        let report = call_durable(
            root.path(),
            &project,
            &view,
            &destination,
            None,
            &*transport,
        )
        .await;
        if other_writer {
            match report.outcome {
                super::RevokeOutcome::SelectionUncertain { live, .. } => {
                    assert_eq!(live.len(), 2, "{live:?}");
                    assert!(
                        live.iter().any(|writer| {
                            writer.session.id == id
                                && writer.source == super::LiveWriterSource::ValidatedLive
                        }),
                        "{live:?}"
                    );
                    assert!(
                        live.iter().any(|writer| {
                            writer.session.id.as_str() == "eeeeeeee"
                                && writer.source == super::LiveWriterSource::FreshNonEndedLog
                        }),
                        "{live:?}"
                    );
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(transport.record_calls.load(Ordering::SeqCst), 0);
            assert!(stored(&root.path().join("store"), &project));
        } else {
            match report.outcome {
                super::RevokeOutcome::Live { .. } => {}
                other => {
                    panic!("a peer's own fresh log row must dedupe to ValidatedLive: {other:?}")
                }
            }
            assert_eq!(transport.record_calls.load(Ordering::SeqCst), 1);
        }
        live.finish().await;
    }
}

#[test]
fn ended_project_record_uses_post_preflight_clock() {
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    let root = tempfile::tempdir().unwrap();
    let (project, _store, view) = project_and_store(root.path());
    let roster = build_roster(vec![snapshot(
        "aaaaaaaa",
        Some(1),
        true,
        vec![entry("deadbeef", 0)],
    )]);
    let id = RefusalId::parse("deadbeef").unwrap();
    let now_ms = AtomicI64::new(100);
    let samples = AtomicUsize::new(0);
    let now = || {
        samples.fetch_add(1, Ordering::SeqCst);
        now_ms.load(Ordering::SeqCst)
    };
    let request = super::AllowRequest {
        dir: None,
        project: &project,
        allowances: &view,
        roster: &roster,
        id,
        wanted: None,
        scope: AllowanceScope::Project,
        now: &now,
    };
    let mut before = |_: &super::SiblingContext| {
        now_ms.store(700, Ordering::SeqCst);
        Ok(())
    };
    let report = super::allow(request, &mut before).expect("allow succeeds");
    match report.outcome {
        super::AllowOutcome::GrantRecorded {
            result: Ok(record), ..
        } => {
            assert_eq!(
                record.recorded_ms(),
                700,
                "the post-preflight write time was persisted"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(samples.load(Ordering::SeqCst), 1);
    let view = ProjectView::at_dir_for_tests(
        &root.path().join("store"),
        &crate::image_pin::ProjectId::of(&project),
    );
    assert_eq!(view.allowances().entries()[0].recorded_ms(), 700);

    // A failed preflight never samples the clock nor records.
    let failed_root = tempfile::tempdir().unwrap();
    let (failed_project, _store, failed_view) = project_and_store(failed_root.path());
    let failed_roster = build_roster(vec![snapshot(
        "bbbbbbbb",
        Some(1),
        true,
        vec![entry("deadbeee", 0)],
    )]);
    let failed_id = RefusalId::parse("deadbeee").unwrap();
    let failed_samples = AtomicUsize::new(0);
    let failed_now = || {
        failed_samples.fetch_add(1, Ordering::SeqCst);
        500
    };
    let failed_request = super::AllowRequest {
        dir: None,
        project: &failed_project,
        allowances: &failed_view,
        roster: &failed_roster,
        id: failed_id,
        wanted: None,
        scope: AllowanceScope::Project,
        now: &failed_now,
    };
    let mut failed_before =
        |_: &super::SiblingContext| -> anyhow::Result<()> { Err(anyhow::anyhow!("closed stdout")) };
    assert!(super::allow(failed_request, &mut failed_before).is_err());
    assert_eq!(failed_samples.load(Ordering::SeqCst), 0);
    let failed_view_store = ProjectView::at_dir_for_tests(
        &failed_root.path().join("store"),
        &crate::image_pin::ProjectId::of(&failed_project),
    );
    assert!(failed_view_store.allowances().entries().is_empty());
}

fn remove_discover_placeholder(path: &std::path::Path) {
    if path.file_name().and_then(|name| name.to_str()) == Some("deadbeef.sock") {
        let _ = std::fs::remove_file(path);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validated_named_peer_targets_on_partial_scan_domain() {
    let root = tempfile::tempdir().unwrap();
    let (project, store, view) = project_and_store(root.path());
    let live = live_target(root.path(), &project, &store).await;
    let id = live.id().clone();
    let destination = Allowance::parse(DEST).unwrap();
    assert!(seed_record(&store, &project, &destination));
    let session = ProjectSession::at_state_root(&project, root.path());
    let dir = SessionsDir::open(&session.sessions_dir()).unwrap().unwrap();
    std::fs::write(dir.path().join("deadbeef.sock"), b"placeholder").unwrap();
    crate::session_control::set_discover_before_metadata_hook_for_tests(Some(
        remove_discover_placeholder,
    ));
    let prepared = tokio::task::block_in_place(|| {
        prepare_durable_revoke_at_state_root(&project, root.path(), NOW)
    })
    .expect("prepared");
    crate::session_control::set_discover_before_metadata_hook_for_tests(None);
    assert!(
        prepared
            .warnings()
            .iter()
            .any(|warning| warning.contains("could not examine an entry")),
        "the partial scan notice is retained: {:?}",
        prepared.warnings()
    );
    match prepared.resolve(None) {
        super::RevokeResolution::SelectionUncertain {
            observation, live, ..
        } => {
            assert_eq!(
                observation,
                crate::session_control::DirectoryObservation::Partial
            );
            assert!(live.iter().any(|writer| {
                writer.session.id == id && writer.source == super::LiveWriterSource::ValidatedLive
            }));
        }
        _ => panic!("unqualified partial scan must refuse with uncertainty"),
    }
    match prepared.resolve(Some(&id)) {
        super::RevokeResolution::Target {
            row,
            validated_live,
        } => {
            assert_eq!(row.snapshot.info.id, id);
            assert!(validated_live);
        }
        _ => panic!("named validated peer targets on partial scan"),
    }
    let transport = FakeTransport::record(RevokeRecordAnswer::Outcome(
        RevokeRecordOutcome::Completed {
            removed: crate::allowances::RemovedRecord::Absent,
            result: crate::allowances::RevokeResult::NotInSession {
                destination: destination.to_string(),
                scope: AllowanceScope::Project,
                revision: None,
                still_effective: false,
            },
        },
    ));
    let request = RevokeRequest::Durable(DurableRevokeRequest {
        allowances: &view,
        destination: destination.clone(),
        scope: RevokeRecordScope::Project,
        wanted: Some(&id),
        prepared,
    });
    let mut before = |_: &SiblingContext| Ok(());
    let report =
        revoke_with_transport(request, &mut before, &*transport).expect("named target proceeds");
    assert!(matches!(report.outcome, super::RevokeOutcome::Live { .. }));
    assert_eq!(transport.record_calls.load(Ordering::SeqCst), 1);
    live.finish().await;
}
