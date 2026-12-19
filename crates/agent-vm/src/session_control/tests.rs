//! The protocol, the peer check, and discovery.
//!
//! Every case here runs the *production* accept loop and connection handler over
//! a real Unix socket in a real 0700 directory: the properties being asserted —
//! a race-free handoff, a slot kept free for `list`, a dropped silent client, a
//! deadline that holds against a hung server — are properties of that loop.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use microsandbox::logs::{LogSource, NetworkLogEvent, NetworkLogRecord, NetworkRefusal};
use microsandbox_types::Protocol;
use tokio::sync::watch;

use super::*;

// Synchronous client wrappers for the async tests: the production client is
// Tokio-free (#879), so each call runs on a blocking thread while the test's
// server task keeps polling.
async fn list(path: &std::path::Path) -> anyhow::Result<crate::refusal::SessionSnapshot> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || crate::session_control::list(&path))
        .await
        .unwrap()
}

async fn discover(dir: &SessionsDir, now_ms: i64) -> crate::session_control::Discovery {
    let dir = dir.clone();
    tokio::task::spawn_blocking(move || crate::session_control::discover(&dir, now_ms))
        .await
        .unwrap()
}

async fn discover_ignores(dir: &SessionsDir, now_ms: i64) -> crate::session_control::Discovery {
    let dir = dir.clone();
    tokio::task::spawn_blocking(move || crate::session_control::discover_ignores(&dir, now_ms))
        .await
        .unwrap()
}

async fn egress(path: &std::path::Path) -> anyhow::Result<crate::session_control::EgressAnswer> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || crate::session_control::egress(&path))
        .await
        .unwrap()
}

async fn ignores(
    path: &std::path::Path,
    expected: &SessionId,
) -> anyhow::Result<crate::session_control::IgnoresAnswer> {
    let path = path.to_path_buf();
    let expected = expected.clone();
    tokio::task::spawn_blocking(move || crate::session_control::ignores(&path, &expected))
        .await
        .unwrap()
}

async fn grant(
    path: &std::path::Path,
    destination: Option<&str>,
    scope: crate::allowances::AllowanceScope,
) -> anyhow::Result<crate::allowances::GrantResult> {
    let path = path.to_path_buf();
    let destination = destination.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        crate::session_control::grant(&path, destination.as_deref(), scope)
    })
    .await
    .unwrap()
}

use crate::refusal::SessionRefusals;
use crate::refusal::feed::LiveRefusals;
use crate::refusal::log::SessionsDir;

const SID: &str = "0a1b2c3d";

/// Start a session with an explicit `LiveSetup` over a temporary store. Every
/// test in this file starts a *real* server; none of them may touch the real
/// `~/.config/agent-vm`, which is why the store handle is a tempdir.
pub(crate) async fn start_live(session: &ProjectSession) -> LiveSession {
    let project = crate::project::ProjectDir::from_path_for_tests(&session.project_dir)
        .expect("a captured project");
    let store =
        crate::allowances::StoreHandle::at_for_tests(&session.project_dir.join("allowances-store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    LiveSession::start(
        session,
        LiveSetup {
            project: &project,
            store,
            plan,
            ignores: crate::ignores::DeclaredIgnores::default(),
            adopted: &[],
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    )
}
/// Like [`start_live`], but exposes a clone of the store handle's write counter.
fn start_live_with_store(
    session: &ProjectSession,
) -> (LiveSession, crate::allowances::StoreHandle) {
    let project = crate::project::ProjectDir::from_path_for_tests(&session.project_dir)
        .expect("a captured project");
    let store =
        crate::allowances::StoreHandle::at_for_tests(&session.project_dir.join("allowances-store"));
    let handle = store.clone();
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let live = LiveSession::start(
        session,
        LiveSetup {
            project: &project,
            store,
            plan,
            ignores: crate::ignores::DeclaredIgnores::default(),
            adopted: &[],
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    );
    (live, handle)
}

const BASE_MS: i64 = 1_760_000_000_000;

/// A refused `tls-sni` record for `port`, one second after the last.
fn record(offset_secs: i64, port: u16) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(BASE_MS + offset_secs * 1000).unwrap(),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site: microsandbox::logs::RefusalSite::TlsSni,
            layer: microsandbox::logs::RefusalLayer::Tenant,
            protocol: Protocol::Tcp,
            dst_ip: Some("198.51.100.7".parse().unwrap()),
            dst_port: Some(port),
            name: None,
            name_source: microsandbox::logs::NameSource::Absent,
            revision: 1,
            credential: None,
            location: None,
            reason: None,
        }),
    }
}

fn session(socket: bool) -> SessionRefusals {
    SessionRefusals::new(SessionInfo {
        id: SessionId::parse(SID).unwrap(),
        pid: 1,
        started_ms: 0,
        socket,
    })
}

/// A directory, a bound socket and the production accept loop, with the feed
/// driven directly so a test controls exactly when an update is published.
struct Harness {
    _root: tempfile::TempDir,
    live: Arc<LiveRefusals>,
    allowances: Arc<crate::allowances::LiveAllowances>,
    socket: PathBuf,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    offset: std::sync::atomic::AtomicI64,
}

impl Harness {
    async fn new() -> Self {
        Self::with_ignores(crate::ignores::DeclaredIgnores::default()).await
    }

    /// [`Self::new`] with the session's declared ignores fixed before the socket
    /// is served, which is the only moment a launch can fix them.
    async fn with_ignores(ignores: crate::ignores::DeclaredIgnores) -> Self {
        let root = tempfile::tempdir().unwrap();
        let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
        let live = LiveRefusals::new(session(true).with_ignores(ignores));
        let socket = dir.socket_path(&SessionId::parse(SID).unwrap());
        let listener = UnixListener::bind(&socket).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
        let store =
            crate::allowances::StoreHandle::at_for_tests(&root.path().join("allowances-store"));
        let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
        let allowances = crate::allowances::LiveAllowances::new(&project, store, plan, &[]);
        let narrowing = Arc::new(crate::effective_egress::EgressNarrowing {
            credential_rules: true,
            github_repos: vec!["owner/repo".to_owned()],
        });
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(serve(
            listener,
            Arc::clone(&live),
            Arc::clone(&allowances),
            narrowing,
            receiver,
            None,
        ));
        Self {
            _root: root,
            live,
            allowances,
            socket,
            stop,
            task,
            offset: std::sync::atomic::AtomicI64::new(0),
        }
    }

    fn ingest(&self, port: u16) -> u64 {
        let offset = self
            .offset
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut dirty = false;
        let changed = self
            .live
            .ingest(&record(offset + 1, port), &mut dirty, BASE_MS);
        assert!(changed.is_some(), "a new destination is a change");
        assert!(dirty, "a new destination dirties the record");
        self.live.snapshot().rev
    }

    async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// A client that reads NDJSON replies one line at a time.
///
/// One reader for the whole conversation on purpose: a `BufReader` built per line
/// can read past the line it returns and drop the rest with itself, so a reply the
/// server had already sent would look like the server closing — which is exactly
/// what a test of "the subscriber is told the session ended" must not mistake for
/// behaviour.
struct Client {
    path: PathBuf,
    reader: tokio::io::BufReader<UnixStream>,
}

impl Client {
    async fn connect(path: &std::path::Path) -> Self {
        let stream = UnixStream::connect(path).await.expect("a connection");
        Self {
            path: path.to_path_buf(),
            reader: tokio::io::BufReader::new(stream),
        }
    }

    async fn send(&mut self, text: &str) {
        tokio::io::AsyncWriteExt::write_all(self.reader.get_mut(), format!("{text}\n").as_bytes())
            .await
            .expect("the request is written");
    }

    /// The next reply, or `None` when the server closed.
    async fn reply_or_close(&mut self) -> Option<Reply> {
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::AsyncBufReadExt::read_line(&mut self.reader, &mut line),
        )
        .await
        .expect("a reply within 5 s")
        .expect("a readable reply");
        (!line.is_empty()).then(|| parse_reply(&self.path, &line).expect("a decodable reply"))
    }

    async fn reply(&mut self) -> Reply {
        self.reply_or_close()
            .await
            .expect("the server closed instead of replying")
    }
}

#[tokio::test]
async fn list_round_trips_a_snapshot() {
    let harness = Harness::new().await;
    harness.ingest(443);
    let expected = harness.live.snapshot();
    let snapshot = list(&harness.socket).await.expect("a list answer");
    assert_eq!(snapshot, expected);
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.info.id.as_str(), SID);
    harness.shutdown().await;
}

/// The handoff, with updates arriving *while* it happens.
///
/// The earlier version ingested only after the client had its snapshot, so the
/// window the handoff exists to close — an update landing between taking the
/// snapshot and subscribing — was never actually exercised. Here the producer
/// starts before the subscribe request and outlives it.
#[tokio::test]
async fn subscribe_handoff_loses_and_repeats_nothing_across_the_window() {
    let harness = std::sync::Arc::new(Harness::new().await);
    harness.ingest(1000);
    const UPDATES: u16 = 32;
    // Start ingesting before the client subscribes and keep going after it.
    let producer = {
        let harness = std::sync::Arc::clone(&harness);
        tokio::spawn(async move {
            for port in 0..UPDATES {
                tokio::time::sleep(Duration::from_millis(3)).await;
                harness.ingest(2000 + port);
            }
        })
    };
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":1,\"op\":\"subscribe\"}").await;

    // Every reported revision is one more than the last, whether it arrived in the
    // snapshot or in an update: across the handoff nothing is repeated and
    // nothing is skipped.
    let mut last = None;
    loop {
        let reply = tokio::time::timeout(Duration::from_secs(10), client.reply())
            .await
            .expect("a reply inside the deadline");
        let rev = match reply {
            Reply::Snapshot { session, .. } => session.rev,
            Reply::Update { update, .. } => {
                assert!(
                    last.is_some_and(|last| update.rev > last),
                    "no update repeats a revision: {} <= {last:?}",
                    update.rev
                );
                update.rev
            }
            other => panic!("only snapshots and updates here: {other:?}"),
        };
        if let Some(previous) = last {
            assert_eq!(
                rev,
                previous + 1,
                "no revision is skipped across the handoff"
            );
        }
        last = Some(rev);
        if rev >= harness.live.snapshot().rev {
            break;
        }
    }
    producer.await.expect("the producer did not panic");
    let final_rev = harness.live.snapshot().rev;
    // The producer may have moved on after the last reply; read to its end.
    while let Some(rev) = last.filter(|last| *last < final_rev) {
        let reply = tokio::time::timeout(Duration::from_secs(10), client.reply())
            .await
            .expect("a reply inside the deadline");
        let next = match reply {
            Reply::Update { update, .. } => update.rev,
            other => panic!("only updates left: {other:?}"),
        };
        assert!(next > rev, "{next} <= {rev}");
        last = Some(next);
    }
    assert_eq!(
        last,
        Some(harness.live.snapshot().rev),
        "the client ends where the server is"
    );
    let snapshot = harness.live.snapshot();
    assert_eq!(snapshot.entries.len(), 1 + usize::from(UPDATES));
    std::sync::Arc::try_unwrap(harness)
        .ok()
        .expect("the harness is free")
        .shutdown()
        .await;
}

/// The server's answer to a slow subscriber, over a real connection.
///
/// A subscriber that stops reading stops draining its subscription, so the
/// server falls behind and `broadcast` reports a lag. The answer must be a fresh
/// whole snapshot — the counters are absolute, so nothing the client missed stays
/// wrong — and not just a resumption of the update stream. (The previous version
/// of this case drove a bare `broadcast::Receiver` and so asserted Tokio's
/// behaviour rather than the server's reply.)
#[tokio::test]
async fn a_lagging_subscriber_is_resynced_with_a_whole_snapshot() {
    let harness = Harness::new().await;
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":1,\"op\":\"subscribe\"}").await;
    let Reply::Snapshot { session, .. } = client.reply().await else {
        panic!("the first reply is a snapshot");
    };
    assert!(session.entries.is_empty());

    // More updates than the ring buffer, while the client reads nothing: the
    // socket buffer fills and the connection stops draining the subscription.
    let updates = crate::refusal::feed::UPDATE_BUFFER as u16 + 44;
    for port in 1..=updates {
        harness.ingest(port);
    }
    let live = harness.live.snapshot();

    // The only later snapshot the protocol has is the resync: the client is told
    // it lagged and is handed every counter.
    let resync = loop {
        let reply = tokio::time::timeout(Duration::from_secs(10), client.reply())
            .await
            .expect("the connection is still there");
        if let Reply::Snapshot { session, .. } = reply {
            break session;
        }
    };
    assert_eq!(
        resync.entries.len(),
        usize::from(updates),
        "the resync carries every entry, not just the recent ones"
    );
    assert_eq!(resync.rev, live.rev, "and the current revision");
}

#[tokio::test]
async fn twelve_subscribers_leave_room_for_list() {
    let harness = Harness::new().await;
    let mut subscribers = Vec::new();
    for _ in 0..MAX_SUBSCRIBERS {
        let mut client = Client::connect(&harness.socket).await;
        client.send("{\"v\":1,\"op\":\"subscribe\"}").await;
        assert!(matches!(client.reply().await, Reply::Snapshot { .. }));
        subscribers.push(client);
    }
    // Every subscriber slot is taken, and `list` still answers.
    let snapshot = tokio::time::timeout(Duration::from_secs(5), list(&harness.socket))
        .await
        .expect("list is not queued behind the subscribers")
        .expect("list is answered");
    assert_eq!(snapshot.info.id.as_str(), SID);
    drop(subscribers);
    harness.shutdown().await;
}

#[tokio::test]
async fn a_silent_client_is_dropped() {
    let harness = Harness::new().await;
    let mut stream = UnixStream::connect(&harness.socket).await.unwrap();
    // Say nothing. The server's read deadline closes the connection.
    let mut buffer = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(6), stream.read(&mut buffer)).await;
    match read {
        Ok(Ok(0)) => {}
        Ok(Ok(_)) => panic!("a silent client must not be answered"),
        Ok(Err(_)) => {}
        Err(_) => panic!("a silent client must be dropped within the exchange deadline"),
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn unknown_version_gets_unsupported_version() {
    let harness = Harness::new().await;
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":9,\"op\":\"list\"}").await;
    match client.reply().await {
        Reply::Error {
            code, supported, ..
        } => {
            assert_eq!(code, "unsupported-version");
            assert_eq!(supported, Some(vec![1, 2, 3, 4, 5]));
        }
        other => panic!("{other:?}"),
    }
    // Garbage on the same socket kind gets `bad-request`, not a silent close.
    let mut client = Client::connect(&harness.socket).await;
    client.send("not json at all").await;
    match client.reply().await {
        Reply::Error { code, .. } => assert_eq!(code, "bad-request"),
        other => panic!("{other:?}"),
    }
    harness.shutdown().await;
}

/// The peer check is one comparison; the test drives it directly because a
/// second uid is not available in-process.
#[test]
fn peer_uid_mismatch_is_refused() {
    assert!(peer_is_allowed(501, 501));
    assert!(!peer_is_allowed(0, 501));
    assert!(!peer_is_allowed(501, 0));
}

#[tokio::test]
async fn stale_socket_is_removed_and_reported_ended() {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
    let id = SessionId::parse("deadbeef").unwrap();
    // A socket file with nothing listening: bind, then drop the listener.
    {
        let _listener = UnixListener::bind(dir.socket_path(&id)).unwrap();
    }
    let discovery = discover(&dir, BASE_MS).await;
    assert!(discovery.live.is_empty());
    assert!(
        !dir.socket_path(&id).exists(),
        "the stale socket is unlinked"
    );
    assert!(
        discovery.unresponsive.is_empty(),
        "a refused connection is not a hung session: {:?}",
        discovery.unresponsive
    );
}

#[tokio::test]
async fn a_symlinked_sock_is_never_connected_or_removed() {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
    let elsewhere = root.path().join("real.sock");
    let _listener = UnixListener::bind(&elsewhere).unwrap();
    let id = SessionId::parse("deadbeef").unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.socket_path(&id)).unwrap();
    let discovery = discover(&dir, BASE_MS).await;
    assert!(discovery.live.is_empty(), "a symlink is never dialed");
    assert!(
        std::fs::symlink_metadata(dir.socket_path(&id)).is_ok(),
        "a symlink is never removed"
    );
    assert!(discovery.unresponsive.is_empty());
}

#[tokio::test]
async fn discovery_meets_its_deadline_with_a_hung_server() {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
    let id = SessionId::parse("deadbeef").unwrap();
    // A server that accepts and never answers.
    let listener = UnixListener::bind(dir.socket_path(&id)).unwrap();
    let hung = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let started = Instant::now();
    let hung_discovery = discover(&dir, BASE_MS).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "discovery has a total deadline: {elapsed:?}"
    );
    assert_eq!(hung_discovery.unresponsive.len(), 1);
    assert!(hung_discovery.live.is_empty());
    assert!(
        dir.socket_path(&id).exists(),
        "a hung session is reported, not unlinked"
    );
    hung.abort();
    // A server that answers `list` and then goes silent must not cost a second
    // open-ended wait: the `allowances` answer is bounded by `EXCHANGE_TIMEOUT`
    // too, and its absence only means "no live allowances to show".
    std::fs::remove_file(dir.socket_path(&id)).unwrap();
    let answering = UnixListener::bind(dir.socket_path(&id)).unwrap();
    let answering_id = id.as_str().to_owned();
    let answering = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = answering.accept().await {
            let mut reader = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            use tokio::io::AsyncBufReadExt as _;
            use tokio::io::AsyncWriteExt as _;
            let _ = reader.read_line(&mut line).await;
            if line.contains("\"op\":\"list\"") {
                // Answer the list, then hold the connection so the next request
                // never gets an answer.
                let reply = serde_json::json!({
                    "reply": "session",
                    "v": 1,
                    "session": {
                        "info": {"id": answering_id, "pid": 1, "started_ms": BASE_MS, "socket": true},
                        "rev": 1, "ended_ms": null, "heartbeat_ms": null,
                        "suppressed": 0, "lost": 0, "gap": false, "entries": []
                    }
                })
                .to_string()
                    + "\n";
                let mut stream = reader.into_inner();
                let _ = stream.write_all(reply.as_bytes()).await;
                held.push(stream);
            }
        }
    });
    let started = Instant::now();
    let discovery = discover(&dir, BASE_MS).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "a silent `allowances` answer has its own bound: {elapsed:?}"
    );
    assert_eq!(
        discovery.live.len(),
        1,
        "the list answer is used: {:?}",
        discovery.warnings
    );
    assert!(
        discovery.live_allowances.is_empty(),
        "a session with no allowances answer contributes no live allowances"
    );
    answering.abort();
}

#[test]
fn socket_path_budget_boundary() {
    // 103 bytes fits on macOS, 104 does not; the predicate is the same proof the
    // runtime's own path check uses.
    let fits = PathBuf::from("/".to_owned() + &"a".repeat(102));
    let over = PathBuf::from("/".to_owned() + &"a".repeat(103));
    assert_eq!(fits.as_os_str().len(), 103);
    assert_eq!(over.as_os_str().len(), 104);
    assert!(crate::msb_install::unix_socket_path_fits(&fits));
    #[cfg(target_os = "macos")]
    assert!(!crate::msb_install::unix_socket_path_fits(&over));
}

#[tokio::test]
async fn overlong_path_degrades_with_one_notice() {
    // A state root deep enough that `<root>/<hash>.sessions/<sid>.sock` cannot be
    // bound. The session keeps its log and loses only the live view.
    let root = tempfile::tempdir().unwrap();
    let mut deep = root.path().to_path_buf();
    while deep.as_os_str().len() < 120 {
        deep.push("aaaaaaaaaaaaaaaaaaaa");
    }
    std::fs::create_dir_all(&deep).unwrap();
    let project = ProjectSession {
        project_dir: root.path().to_path_buf(),
        project_hash: "ab12cd34ef56".to_owned(),
        state_dir: deep.join("ab12cd34ef56"),
        sandbox_name: "agent-vm-ab12cd34ef56-1".to_owned(),
    };
    std::fs::create_dir_all(project.state_dir.parent().unwrap()).unwrap();
    let live = start_live(&project).await;
    assert!(
        !live.info.socket,
        "the socket was not bound, and the launch was not failed"
    );
    assert!(
        !project
            .sessions_dir()
            .join(format!("{}.sock", live.id().as_str()))
            .exists(),
        "no socket file was left behind"
    );
    // The log still exists, so `access` will list this session afterwards.
    live.finish().await;
    let dir = SessionsDir::open(&project.sessions_dir()).unwrap().unwrap();
    assert!(
        dir.read()
            .unwrap()
            .sessions
            .iter()
            .any(|session| session.info.id == *live.id()),
        "an over-long socket path costs the live view, not the record"
    );
}

#[tokio::test]
async fn a_session_with_a_socket_binds_it_at_start_and_unlinks_at_finish() {
    let root = tempfile::tempdir().unwrap();
    let project = ProjectSession {
        project_dir: root.path().to_path_buf(),
        project_hash: "ab12cd34ef56".to_owned(),
        state_dir: root.path().join("ab12cd34ef56"),
        sandbox_name: "agent-vm-ab12cd34ef56-1".to_owned(),
    };
    let live = start_live(&project).await;
    let socket = project
        .sessions_dir()
        .join(format!("{}.sock", live.id().as_str()));
    assert!(socket.exists(), "the socket is bound before create (AC9)");
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&socket).unwrap().uid(),
        crate::host_paths::current_euid()
    );
    // `list` answers for the session the launcher reserved.
    let snapshot = list(&socket).await.expect("a live answer");
    assert_eq!(snapshot.info.id, *live.id());
    live.finish().await;
    assert!(!socket.exists(), "finish unlinks its own socket");
    // The final record says the session ended.
    let dir = SessionsDir::open(&project.sessions_dir()).unwrap().unwrap();
    let logged = dir
        .read()
        .unwrap()
        .sessions
        .into_iter()
        .find(|session| session.info.id == *live.id())
        .expect("the session is in the log");
    assert!(
        logged.ended_ms.is_some(),
        "ended is persisted before remove"
    );
    // `finish` is idempotent: a second teardown path cannot move the record.
    live.finish().await;
}

#[tokio::test]
async fn discovery_sees_a_live_session_and_the_log_beside_it() {
    let root = tempfile::tempdir().unwrap();
    let project = ProjectSession {
        project_dir: root.path().to_path_buf(),
        project_hash: "ab12cd34ef56".to_owned(),
        state_dir: root.path().join("ab12cd34ef56"),
        sandbox_name: "agent-vm-ab12cd34ef56-1".to_owned(),
    };
    let live = start_live(&project).await;
    let dir = SessionsDir::open(&project.sessions_dir()).unwrap().unwrap();
    let discovery = discover(&dir, BASE_MS).await;
    assert_eq!(discovery.live.len(), 1);
    assert_eq!(discovery.live[0].info.id, *live.id());
    assert!(discovery.logged.iter().any(|s| s.info.id == *live.id()));
    live.finish().await;
}

/// A launch that errors before `create` never reaches a teardown, so `Drop` is
/// the only chance to leave no socket behind.
#[tokio::test]
async fn dropping_a_session_unlinks_its_socket() {
    let root = tempfile::tempdir().unwrap();
    let project = ProjectSession {
        project_dir: root.path().to_path_buf(),
        project_hash: "ab12cd34ef56".to_owned(),
        state_dir: root.path().join("ab12cd34ef56"),
        sandbox_name: "agent-vm-ab12cd34ef56-1".to_owned(),
    };
    let socket = {
        let live = start_live(&project).await;
        let socket = project
            .sessions_dir()
            .join(format!("{}.sock", live.id().as_str()));
        assert!(socket.exists());
        socket
    };
    assert!(
        !socket.exists(),
        "dropping the session unlinks its own socket"
    );
}

// -- the teardown path -----------------------------------------------------

/// A refused record stamped `now`, because a real `LiveSession` starts now and
/// ignores anything older (a reused sandbox name).
fn record_now(port: u16) -> NetworkLogRecord {
    let mut record = record(0, port);
    record.t = chrono::DateTime::from_timestamp_millis(crate::refusal::feed::now_ms()).unwrap();
    record
}

/// A cursor in the engine's own wire form, so a drained entry looks like one the
/// engine produced.
fn base64_cursor(offset: u64) -> microsandbox::logs::LogCursor {
    use base64::Engine as _;
    let mut bytes = vec![1u8];
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&offset.to_le_bytes());
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .parse()
        .expect("a cursor in the engine's encoding")
}

fn logs_entry(record: &NetworkLogRecord, offset: u64) -> microsandbox::logs::LogEntry {
    microsandbox::logs::LogEntry {
        timestamp: chrono::Utc::now(),
        source: LogSource::Network,
        session_id: None,
        data: serde_json::to_vec(record).unwrap().into(),
        cursor: base64_cursor(offset),
    }
}

pub(crate) fn project(root: &std::path::Path) -> ProjectSession {
    ProjectSession {
        project_dir: root.to_path_buf(),
        project_hash: "ab12cd34ef56".to_owned(),
        state_dir: root.join("ab12cd34ef56"),
        sandbox_name: "agent-vm-ab12cd34ef56-1".to_owned(),
    }
}

/// The `ended` reply a subscriber waits for. Nothing closes the broadcast
/// channel — `LiveState` owns the sender and every connection holds an `Arc` to
/// it — so the stop signal is the only thing that can deliver it, and aborting the
/// connections instead is what used to leave every subscriber hanging.
#[tokio::test]
async fn finish_tells_a_connected_subscriber_the_session_ended() {
    let root = tempfile::tempdir().unwrap();
    let live = start_live(&project(root.path())).await;
    let socket = project(root.path())
        .sessions_dir()
        .join(format!("{}.sock", live.id().as_str()));

    let mut client = Client::connect(&socket).await;
    client.send("{\"v\":1,\"op\":\"subscribe\"}").await;
    let Reply::Snapshot { session, .. } = client.reply().await else {
        panic!("the first reply is a snapshot");
    };
    assert!(session.ended_ms.is_none(), "the session is running");
    // One real update through the production ingest path, so the subscriber is
    // waiting in `updates.recv()` when the session ends.
    let mut dirty = false;
    assert!(
        live.live
            .as_ref()
            .expect("a session with a socket has a feed")
            .ingest(&record_now(443), &mut dirty, crate::refusal::feed::now_ms())
            .is_some()
    );
    let Reply::Update { update, .. } = client.reply().await else {
        panic!("the refusal is an update");
    };
    assert_eq!(update.entry.expect("an entry").count, 1);

    live.finish().await;

    // `ended` is also published as an ordinary update (`Update` carries no
    // `ended_ms`, so a client cannot tell the two apart), which is why the
    // explicit reply below is the only thing that says the session is over.
    let mut replies = Vec::new();
    let ended = loop {
        let reply = tokio::time::timeout(Duration::from_secs(5), client.reply())
            .await
            .unwrap_or_else(|_| panic!("the subscriber is told within the grace: {replies:?}"));
        if matches!(reply, Reply::Ended { .. }) {
            break reply;
        }
        replies.push(format!("{reply:?}"));
        assert!(replies.len() < 5, "{replies:?}");
    };
    assert!(matches!(ended, Reply::Ended { .. }));
}

/// AC7 is once per *session*, not once per reader. The drain used to build its
/// own `Hint`, so a refusal first read at teardown — or one the follower had
/// already reported, read again — printed a second line.
#[tokio::test]
async fn the_drain_prints_the_session_s_one_hint() {
    let root = tempfile::tempdir().unwrap();
    let mut live = start_live(&project(root.path())).await;
    let (hint, lines) = Hint::capture();
    live.hint = Arc::new(hint);
    // No `Sandbox` is available here, so the opener the drain shares is set
    // directly: it yields one refusal, which the drain is the first to read.
    let opener: Opener = Arc::new(|_options| {
        let entry = logs_entry(&record_now(443), 10);
        Box::pin(async move { Ok(Box::pin(futures::stream::iter(vec![Ok(entry)])) as LogStream) })
    });
    *lock(&live.open) = Some(opener);
    // A follower that has already stopped and left no cursor, so `finish` takes
    // the drain path.
    let (stop, _receiver) = watch::channel(false);
    *lock(&live.following) = Some(Following {
        stop,
        task: tokio::spawn(async { None }),
    });

    live.finish().await;

    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1, "{lines:?}");
}

/// A `finish` that was cancelled part-way has already set `finished` and may not
/// have unlinked the socket. `Drop` therefore decides from what it still holds,
/// not from the flag.
#[tokio::test]
async fn dropping_after_a_cancelled_finish_still_unlinks_the_socket() {
    let root = tempfile::tempdir().unwrap();
    let socket;
    {
        let live = start_live(&project(root.path())).await;
        socket = project(root.path())
            .sessions_dir()
            .join(format!("{}.sock", live.id().as_str()));
        assert!(socket.exists());
        // What a cancelled `finish` leaves behind: the flag set, the socket
        // bound, the accept loop still running.
        live.finished.store(true, Ordering::SeqCst);
        assert!(
            socket.exists(),
            "setting the flag alone does not unlink anything"
        );
    }
    assert!(
        !socket.exists(),
        "dropping the session unlinks the socket it still holds"
    );
}

/// A launch that errors before `create` never reaches a teardown, so `Drop` is
/// the only writer left for the record that says the session ended.
///
/// That record is best effort, and stays so: `Drop` may not block, so it offers
/// the final job and discards the `FinalWait` it gets back, and the
/// `agent-vm-refusal-log` writer writes it on its next iteration. It lands only
/// if that thread was spawned (a failed spawn is silent), scheduled while the
/// process is still alive, and its write succeeds; a launch that exits before the
/// thread runs leaves none, and nothing here can order that. What this asserts is
/// the part that is owed — the job survives `Drop`, so a process alive long
/// enough, as this one is, gets the record. A record that never comes while it is
/// alive is the regression below (#572, #588).
#[tokio::test]
async fn dropping_a_session_writes_a_record_that_says_it_ended() {
    let root = tempfile::tempdir().unwrap();
    let id;
    {
        let live = start_live(&project(root.path())).await;
        id = live.id().clone();
    }
    let dir = SessionsDir::open(&project(root.path()).sessions_dir())
        .unwrap()
        .unwrap();
    // 15 s of slack for a detached thread's first scheduling, not a write
    // guarantee. The work is bounded — the log's own `LOCK_WAIT` (1 s) plus the
    // write — and measures 30–50 ms idle and oversubscribed alike; the rest is
    // for the case that is not measurable, which is what the old 5 s assumed
    // away. The bound only bounds a hang.
    let bound = Duration::from_secs(15);
    let started = Instant::now();
    loop {
        let found = dir
            .read()
            .unwrap()
            .sessions
            .into_iter()
            .find(|session| session.info.id == id);
        // `and_then`, not `map`: a found session with no end is the case this
        // waits through, and `Some(None)` would look like success.
        if found
            .as_ref()
            .and_then(|session| session.ended_ms)
            .is_some()
        {
            break;
        }
        assert!(
            started.elapsed() < bound,
            "`Drop` left no final record for session {} after {:?}: expected the \
             session in the log with `ended_ms` set, read {found:?}",
            id.as_str(),
            started.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The window `Hidden` exists for: a socket that is bound but not yet listening
/// used to answer `ECONNREFUSED`, which discovery reads as stale and unlinks — so
/// the session read `ended (unclean)` for its whole life. The hidden name is
/// invisible to discovery, and the published name never refuses a connection.
#[tokio::test]
async fn a_socket_is_listening_before_its_name_appears() {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
    let id = SessionId::parse("deadbeef").unwrap();
    let hidden = Hidden::bind(&dir, &id).unwrap();

    // Not announced yet: discovery neither dials nor unlinks either name.
    let discovery = discover(&dir, BASE_MS).await;
    assert!(discovery.live.is_empty());
    assert!(discovery.unresponsive.is_empty());
    assert!(
        !dir.socket_path(&id).exists(),
        "the visible name is not there yet"
    );
    assert!(
        Hidden::tmp_path(&dir, &id).exists(),
        "the hidden name is left alone"
    );

    let listener = hidden.publish().unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
        std::fs::metadata(dir.socket_path(&id))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "the mode is set before the name appears"
    );

    // Published means listening: the first connect succeeds, so discovery reports
    // the session as busy rather than unlinking a socket that is about to serve.
    let discovery = discover(&dir, BASE_MS).await;
    assert_eq!(
        discovery.unresponsive.len(),
        1,
        "{:?}",
        discovery.unresponsive
    );
    assert!(
        dir.socket_path(&id).exists(),
        "a listening socket is never unlinked"
    );
    drop(listener);
}

/// A publish that cannot rename leaves no hidden name behind: nothing in
/// discovery can ever see or clean one up.
#[tokio::test]
async fn a_failed_publish_leaves_no_hidden_name() {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
    let id = SessionId::parse("deadbeef").unwrap();
    let hidden = Hidden::bind(&dir, &id).unwrap();
    // The rename cannot land on a directory.
    std::fs::create_dir(dir.socket_path(&id)).unwrap();
    let error = match hidden.publish() {
        Ok(_) => panic!("the rename cannot land"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("deadbeef.sock"), "{error}");
    assert!(
        !Hidden::tmp_path(&dir, &id).exists(),
        "the hidden name is gone"
    );
}

/// The staged bind arms its path guard immediately after our own `bind(2)`
/// succeeds: a later failure unlinks only our hidden tmp, a colliding name
/// belonging to another process is never unlinked, and the reservation redraws
/// away from that occupied candidate deterministically.
#[tokio::test]
async fn post_bind_failure_after_arm_and_addrinuse_collision() {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();

    // A forced post-bind failure after the guard is armed drops the guard and
    // unlinks the hidden tmp this process created.
    let failed_id = SessionId::parse("deadbeef").unwrap();
    let error = match Hidden::bind_staged(
        &dir,
        &failed_id,
        Some(std::io::Error::other("injected post-bind failure")),
    ) {
        Ok(_) => panic!("the injected post-bind failure must fail the bind"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("injected post-bind failure"),
        "{error}"
    );
    assert!(
        !Hidden::tmp_path(&dir, &failed_id).exists(),
        "the armed guard unlinked the hidden tmp"
    );

    // A successful bind has close-on-exec and nonblocking set on both the
    // creation and listener-conversion paths.
    let live_id = SessionId::parse("0badf00d").unwrap();
    let hidden = Hidden::bind(&dir, &live_id).unwrap();
    super::verify_socket_flags(&hidden.listener).expect("CLOEXEC and NONBLOCK are set");
    assert!(Hidden::tmp_path(&dir, &live_id).exists());
    drop(hidden);
    assert!(!Hidden::tmp_path(&dir, &live_id).exists());

    // An occupied hidden name makes bind fail with AddrInUse and is left intact:
    // no guard armed, nothing unlinked.
    let occupied_id = SessionId::parse("cafebabe").unwrap();
    let occupied_path = Hidden::tmp_path(&dir, &occupied_id);
    std::fs::write(&occupied_path, b"occupied").unwrap();
    let error = match Hidden::bind(&dir, &occupied_id) {
        Ok(_) => panic!("binding an occupied hidden name must fail"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "{error}");
    assert_eq!(std::fs::read(&occupied_path).unwrap(), b"occupied");

    // The reservation redraws from the forced occupied candidate to the next ID.
    let free_id = SessionId::parse("abc12345").unwrap();
    let mut draws = vec![occupied_id.clone(), free_id.clone()].into_iter();
    let reserved = dir
        .reserve_drawn_for_tests(
            0,
            1,
            true,
            || draws.next().unwrap(),
            |id| Hidden::bind(&dir, id),
        )
        .unwrap()
        .expect("a reservation after the redraw");
    assert_eq!(reserved.snapshot.info.id, free_id);
    assert_eq!(
        std::fs::read(&occupied_path).unwrap(),
        b"occupied",
        "the colliding name still belongs to its owner"
    );
    assert!(Hidden::tmp_path(&dir, &free_id).exists());
    drop(reserved);
    assert!(!Hidden::tmp_path(&dir, &free_id).exists());
}

// ---------------------------------------------------------------------------
// Group P: protocol v2 and the queued boot window (PR 2)
// ---------------------------------------------------------------------------

use std::sync::atomic::AtomicUsize;

/// A policy updater that counts its calls and confirms the next revision.
fn counting_updater(calls: Arc<AtomicUsize>) -> crate::allowances::PolicyUpdater {
    Arc::new(move |_policy| {
        let calls = Arc::clone(&calls);
        Box::pin(async move {
            let previous = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(previous as u64 + 2)
        })
    })
}

/// #631: `v: 3` adds exactly one op. `list`, `subscribe`, `grant`, `revoke` and
/// `allowances` keep working at v3, and neither older version can reach `egress`
/// — the request must not be guessed at.
#[tokio::test]
async fn protocol_v3_serves_egress_and_older_versions_refuse_it() {
    let harness = Harness::new().await;
    let calls = Arc::new(AtomicUsize::new(0));
    harness
        .allowances
        .attach_updater(counting_updater(Arc::clone(&calls)));

    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":3,\"op\":\"egress\"}").await;
    match client.reply().await {
        Reply::Egress { v, egress } => {
            assert_eq!(v, 3);
            assert_eq!(egress.policy_revision, Some(1));
            assert_eq!(
                egress.dns,
                crate::effective_egress::DnsAuthorization::Denied
            );
        }
        other => panic!("{other:?}"),
    }

    for version in [1, 2] {
        let mut client = Client::connect(&harness.socket).await;
        client
            .send(&format!("{{\"v\":{version},\"op\":\"egress\"}}"))
            .await;
        match client.reply().await {
            Reply::Error { code, .. } => assert_eq!(code, "bad-request", "v{version}"),
            other => panic!("{other:?}"),
        }
    }

    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":3,\"op\":\"list\"}").await;
    match client.reply().await {
        Reply::Session { v, .. } => assert_eq!(v, 3),
        other => panic!("{other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":3,\"op\":\"allowances\"}").await;
    match client.reply().await {
        Reply::Allowances { v, allowances } => {
            assert_eq!(v, 3);
            assert!(allowances.session.is_empty());
        }
        other => panic!("{other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client
        .send("{\"v\":3,\"op\":\"grant\",\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"session\"}")
        .await;
    match client.reply().await {
        Reply::Grant { v, result } => {
            assert_eq!(v, 3);
            assert!(matches!(
                result,
                crate::allowances::GrantResult::Applied { revision: 2, .. }
            ));
        }
        other => panic!("{other:?}"),
    }
    // `v: 3` also serves `revoke`: the address just granted comes back revoked in
    // a v3 reply.
    let mut client = Client::connect(&harness.socket).await;
    client
        .send("{\"v\":3,\"op\":\"revoke\",\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"session\"}")
        .await;
    match client.reply().await {
        Reply::Revoke { v, result } => {
            assert_eq!(v, 3);
            assert!(
                matches!(result, crate::allowances::RevokeResult::Revoked { .. }),
                "{result:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    // And `subscribe`: the first `session` reply is a v3 one.
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":3,\"op\":\"subscribe\"}").await;
    match client.reply().await {
        Reply::Snapshot { v, .. } => assert_eq!(v, 3),
        other => panic!("{other:?}"),
    }
    harness.shutdown().await;
}

/// A socket that answers whatever request it reads with `reply` and closes.
///
/// The write's result is ignored on purpose: a client that refuses a reply stops
/// reading, so the rest of a reply it refused has nowhere to go.
async fn answer_once(socket: &std::path::Path, reply: Vec<u8>) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(socket).unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reader = tokio::io::BufReader::new(&mut stream);
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
            .await
            .unwrap();
        drop(reader);
        let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, &reply).await;
        let _ = tokio::io::AsyncWriteExt::flush(&mut stream).await;
    })
}

/// #631 AC4: a launcher of the previous build answers `unsupported-version`,
/// which the client turns into "predates `access egress`" rather than an error.
#[tokio::test]
async fn egress_client_reports_a_pre_v3_launcher() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let served = answer_once(
        &socket,
        b"{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2]}\n"
            .to_vec(),
    )
    .await;
    match egress(&socket).await.unwrap() {
        EgressAnswer::PredatesEgress => {}
        EgressAnswer::Egress(egress) => panic!("{egress:?}"),
        EgressAnswer::NewerLauncher => panic!("a launcher that speaks v2 is not newer"),
    }
    served.await.unwrap();
}

/// #640: `unsupported-version` is split by the `supported` list. Only a maximum
/// above v3 means the launcher is newer, and nothing the reply *lacks* may be
/// read that way.
#[tokio::test]
async fn egress_client_reads_the_supported_list() {
    for (reply, newer) in [
        // A launcher that speaks only versions above this build's v3.
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[4,5]}\n",
            true,
        ),
        // The pre-v3 shape: no list at all. Older, never newer.
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\"}\n",
            false,
        ),
        // An empty list is as uninformative as a missing one.
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[]}\n",
            false,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("0000abcd.sock");
        let served = answer_once(&socket, reply.as_bytes().to_vec()).await;
        match egress(&socket).await.unwrap() {
            EgressAnswer::NewerLauncher => assert!(newer, "read as newer: {reply}"),
            EgressAnswer::PredatesEgress => assert!(!newer, "read as older: {reply}"),
            EgressAnswer::Egress(egress) => panic!("{egress:?}"),
        }
        served.await.unwrap();
    }
}

/// #639: a reply larger than the bound is refused, and the refusal carries none
/// of it. A same-user launcher must not be able to allocate freely either.
#[tokio::test]
async fn an_oversized_reply_is_refused_without_its_content() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let marker = "OVERSIZED-MARKER";
    // The marker sits in the `reply` tag, which serde would echo: a reply refused
    // by size must carry none of it.
    let mut reply = format!("{{\"reply\":\"{marker}");
    reply.push_str(&"x".repeat(MAX_REPLY_BYTES));
    reply.push_str("\",\"v\":1}\n");
    let served = answer_once(&socket, reply.into_bytes()).await;
    let error = list(&socket)
        .await
        .expect_err("a reply over the bound is refused");
    let text = format!("{error:#}");
    assert!(text.contains("larger than"), "{text}");
    assert!(!text.contains(marker), "the reply is not echoed: {text}");
    served.await.unwrap();
}

/// #639: a framing error ends a subscription.
///
/// The reviewer's case exactly: an oversized line immediately followed by a
/// well-formed reply. The rejected line's tail stays in the reader, so a
/// subscription that read on would hand a *suffix of that line* to the caller as
/// if it were the next reply — fabricated stream state. One error, then `None`.
#[tokio::test]
async fn an_oversized_reply_ends_the_subscription() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let mut reply = "x".repeat(MAX_REPLY_BYTES);
    reply.push_str("{\"reply\":\"ended\",\"v\":1}\n");
    let served = answer_once(&socket, reply.into_bytes()).await;
    {
        let stream = subscribe(&socket).await.expect("a subscription");
        futures::pin_mut!(stream);
        let error = stream
            .next()
            .await
            .expect("the framing error")
            .expect_err("the line is over the bound");
        assert!(format!("{error:#}").contains("larger than"), "{error:#}");
        assert!(
            stream.next().await.is_none(),
            "the subscription ended: no suffix of a rejected line is a reply"
        );
    }
    // The fake launcher's write may still be blocked on a buffer this process is
    // no longer draining; closing the subscription first is what lets it finish.
    served.await.unwrap();
}

/// #639: an undecodable reply is reported by path and a **bounded** cause. The
/// line itself is never quoted, and the part serde echoes — the unknown `reply`
/// tag — is cut at [`MAX_CAUSE_BYTES`], so a peer cannot choose how much text it
/// makes this process print.
#[tokio::test]
async fn an_undecodable_reply_is_reported_without_the_echoed_tag() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let marker = "TAIL-MARKER";
    // A JSON escape per repetition, so the wire form differs from the tag serde
    // echoes — which is the tag's own 20,000 ESC bytes, plus a marker at its end.
    let tag = format!("{}{marker}", "\\u001b".repeat(20_000));
    let line = format!("{{\"reply\":\"{tag}\",\"v\":3}}");
    let served = answer_once(&socket, format!("{line}\n").into_bytes()).await;
    let error = list(&socket)
        .await
        .expect_err("an undecodable reply is refused");
    let text = format!("{error:#}");
    assert!(
        text.contains("its launcher answered in a form this agent-vm cannot read ("),
        "{text}"
    );
    assert!(
        text.contains(&crate::one_line::path(&socket).to_string()),
        "{text}"
    );
    assert!(
        text.len() <= MAX_CAUSE_BYTES + 3 + crate::one_line::path(&socket).to_string().len() + 128,
        "{} bytes of message: {text:?}",
        text.len()
    );
    assert!(text.contains("..."), "the cause is marked cut: {text:?}");
    assert!(
        !text.contains(marker),
        "the echoed tag's tail is not printed: {text:?}"
    );
    assert!(!text.contains(&line), "the line is not quoted: {text}");
    served.await.unwrap();
}

/// #649: a reply of the wrong kind is reported by its kind, not its contents.
///
/// A peer answering a `list` with 256 allowances used to put every destination on
/// stderr, and the sink's escape expands what it is given fourfold. The message
/// names the kind and stays short.
#[tokio::test]
async fn a_mismatched_reply_is_reported_by_kind_not_by_its_entries() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let entries: Vec<String> = (0..256)
        .map(|n| {
            format!(
                "{{\"destination\":\"tcp://[203.0.113.{n}/32]:443\",\"granted_ms\":{n},\"revision\":{n}}}"
            )
        })
        .collect();
    let reply = format!(
        "{{\"reply\":\"allowances\",\"v\":2,\"allowances\":{{\"session\":[{}],\"project\":[]}}}}\n",
        entries.join(",")
    );
    let served = answer_once(&socket, reply.into_bytes()).await;
    let error = list(&socket)
        .await
        .expect_err("an allowances reply is not a list answer");
    let text = format!("{error:#}");
    // The kind and the path, and no slack for any entry: an exact equality is
    // what a Debug dump of the reply cannot satisfy.
    assert_eq!(
        text,
        format!(
            "{} answered an allowances reply instead of a session",
            crate::one_line::path(&socket)
        )
    );
    served.await.unwrap();
}

/// #649: the one peer field a mismatch message reports — an `error` reply's
/// `code` — is cut at [`MAX_CAUSE_BYTES`] and marked.
#[tokio::test]
async fn a_mismatched_error_reply_reports_a_bounded_code() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let marker = "CODE-MARKER";
    let code = format!("{}{marker}", "c".repeat(20_000));
    let reply = format!("{{\"reply\":\"error\",\"v\":2,\"code\":\"{code}\"}}\n");
    let served = answer_once(&socket, reply.into_bytes()).await;
    let error = list(&socket)
        .await
        .expect_err("an error reply is not a list answer");
    let text = format!("{error:#}");
    let prefix = format!(
        "{} answered an error reply (code ",
        crate::one_line::path(&socket)
    );
    assert!(text.starts_with(&prefix), "{text}");
    assert!(text.contains("..."), "the code is marked cut: {text:?}");
    assert!(
        !text.contains(marker),
        "the code's tail is not printed: {text:?}"
    );
    // Exactly the budget, its `...` mark, the closing paren and the fixed tail:
    // the message cannot grow past [`MAX_CAUSE_BYTES`] however long the peer's
    // code is.
    let suffix = ") instead of a session";
    assert_eq!(
        text.len(),
        prefix.len() + MAX_CAUSE_BYTES + 3 + suffix.len(),
        "{text}"
    );
    assert!(text.ends_with(suffix), "{text}");
    served.await.unwrap();
}

/// #631: the reply carries the narrowing fixed when the session started, and
/// never mutates afterward.
#[tokio::test]
async fn egress_carries_the_narrowing_fixed_at_session_start() {
    let harness = Harness::new().await;
    let expected = crate::effective_egress::EgressNarrowing {
        credential_rules: true,
        github_repos: vec!["owner/repo".to_owned()],
    };
    assert_ne!(
        expected,
        crate::effective_egress::EgressNarrowing::default()
    );
    let ask = || async {
        match egress(&harness.socket).await.expect("an egress answer") {
            EgressAnswer::Egress(egress) => egress.narrowing,
            EgressAnswer::PredatesEgress | EgressAnswer::NewerLauncher => {
                panic!("this build speaks v3")
            }
        }
    };
    assert_eq!(ask().await, expected);
    assert_eq!(ask().await, expected, "the narrowing does not change");
    harness.shutdown().await;
}

#[tokio::test]
async fn scope_wire_spelling_rejects_all_for_grant_and_unknown_scopes() {
    let harness = Harness::new().await;
    for line in [
        "{\"v\":2,\"op\":\"grant\",\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"all\"}",
        "{\"v\":2,\"op\":\"grant\",\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"bogus\"}",
        "{\"v\":2,\"op\":\"revoke\",\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"bogus\"}",
    ] {
        let mut client = Client::connect(&harness.socket).await;
        client.send(line).await;
        match client.reply().await {
            Reply::Error { code, .. } => assert_eq!(code, "bad-request", "{line}"),
            other => panic!("{line}: {other:?}"),
        }
    }
    harness.shutdown().await;
}

/// P1: `v: 1` and `v: 2` coexist; an unknown version is answered with the list of
/// versions even when it carries extra fields; a `v: 1` mutation is refused; and
/// discovery keeps `live` and `unresponsive` disjoint.
#[tokio::test]
async fn protocol_v1_and_v2_coexist_and_reject_unknown_versions() {
    let harness = Harness::new().await;
    let calls = Arc::new(AtomicUsize::new(0));
    harness
        .allowances
        .attach_updater(counting_updater(Arc::clone(&calls)));

    // `v: 1` list and subscribe answer with `v: 1`.
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":1,\"op\":\"list\"}").await;
    match client.reply().await {
        Reply::Session { v, .. } => assert_eq!(v, 1, "a v1 client sees v1 replies"),
        other => panic!("{other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":1,\"op\":\"subscribe\"}").await;
    match client.reply().await {
        Reply::Snapshot { v, .. } => assert_eq!(v, 1),
        other => panic!("{other:?}"),
    }

    // A `v: 1` mutation does not exist in version 1.
    let mut client = Client::connect(&harness.socket).await;
    client
        .send("{\"v\":1,\"op\":\"grant\",\"destination\":\"tcp://[203.0.113.10/32]:443\"}")
        .await;
    match client.reply().await {
        Reply::Error { code, .. } => assert_eq!(code, "bad-request"),
        other => panic!("{other:?}"),
    }

    // An unknown version, with extra fields, is `unsupported-version`, not
    // `bad-request`: the lenient probe runs first.
    let mut client = Client::connect(&harness.socket).await;
    client
        .send("{\"v\":9,\"op\":\"list\",\"future\":{\"a\":1}}")
        .await;
    match client.reply().await {
        Reply::Error {
            code, supported, ..
        } => {
            assert_eq!(code, "unsupported-version");
            assert_eq!(supported, Some(vec![1, 2, 3, 4, 5]));
        }
        other => panic!("{other:?}"),
    }

    // `v: 2` list, grant and allowances.
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":2,\"op\":\"list\"}").await;
    match client.reply().await {
        Reply::Session { v, .. } => assert_eq!(v, 2),
        other => panic!("{other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client
        .send("{\"v\":2,\"op\":\"grant\",\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"session\"}")
        .await;
    match client.reply().await {
        Reply::Grant {
            v,
            result: crate::allowances::GrantResult::Applied { revision, .. },
        } => {
            assert_eq!(v, 2);
            assert_eq!(revision, 2);
        }
        other => panic!("{other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":2,\"op\":\"allowances\"}").await;
    match client.reply().await {
        Reply::Allowances { v, allowances } => {
            assert_eq!(v, 2);
            assert_eq!(allowances.session.len(), 1);
            assert_eq!(
                allowances.session[0].destination,
                crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap()
            );
        }
        other => panic!("{other:?}"),
    }

    // Disjoint discovery: bound sockets that answer are `live`; one that does
    // not is `unresponsive`; only the live ones have a live allowance view.
    let session = ProjectSession {
        project_dir: harness._root.path().to_path_buf(),
        project_hash: "ab12cd34ef56".to_owned(),
        // `sessions_dir` replaces the state dir's file name, so this puts the
        // second session's socket in the harness's own `<hash>.sessions`.
        state_dir: harness._root.path().join("state"),
        sandbox_name: "agent-vm-ab12cd34ef56-2".to_owned(),
    };
    let second = start_live(&session).await;
    let dir = SessionsDir::open(&harness._root.path().join("ab12cd34ef56.sessions"))
        .unwrap()
        .unwrap();
    let hung_id = SessionId::parse("00000009").unwrap();
    let listener = UnixListener::bind(dir.socket_path(&hung_id)).unwrap();
    let held = tokio::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    });
    let discovery = discover(&dir, BASE_MS).await;
    let live_ids: Vec<SessionId> = discovery.live.iter().map(|s| s.info.id.clone()).collect();
    assert!(
        live_ids.contains(&SessionId::parse(SID).unwrap()),
        "{live_ids:?}"
    );
    assert!(live_ids.contains(second.id()), "{live_ids:?}");
    assert_eq!(discovery.unresponsive, vec![hung_id.clone()]);
    assert!(
        discovery.live.iter().all(|s| s.info.id != hung_id),
        "the hung session is never also live"
    );
    assert_eq!(discovery.live_allowances.len(), live_ids.len());
    held.abort();
    second.finish().await;
    harness.shutdown().await;
}

/// P1b: a `v: 2` grant names a destination. One that names none is a refusal in
/// the grant vocabulary, so the reply shape a client already handles is unchanged.
#[tokio::test]
async fn a_grant_that_names_no_destination_is_refused() {
    let harness = Harness::new().await;
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":2,\"op\":\"grant\"}").await;
    match client.reply().await {
        Reply::Grant {
            v,
            result: crate::allowances::GrantResult::Refused { reason },
        } => {
            assert_eq!(v, 2);
            assert_eq!(
                reason,
                crate::allowances::GrantRefusalReason::NotAllowable {
                    message: "the request names no destination".to_owned()
                }
            );
        }
        other => panic!("{other:?}"),
    }
    harness.shutdown().await;
}

/// #570 retired the refusal-ID form of `grant`: the v2 request names a
/// destination and nothing else. `Request` denies unknown fields, so a client
/// built against the old shape is refused as `bad-request` **before** any
/// mutation — including when it also sends a valid destination, which is the
/// case that would otherwise slip through and apply a grant.
#[tokio::test]
async fn a_grant_that_still_sends_a_refusal_id_is_refused_before_any_mutation() {
    let harness = Harness::new().await;
    let destination = "tcp://[203.0.113.10/32]:443";
    for line in [
        "{\"v\":2,\"op\":\"grant\",\"id\":\"ab12cd34ef56\"}".to_owned(),
        format!(
            "{{\"v\":2,\"op\":\"grant\",\"id\":\"ab12cd34ef56\",\"destination\":\"{destination}\"}}"
        ),
    ] {
        let mut client = Client::connect(&harness.socket).await;
        client.send(&line).await;
        match client.reply().await {
            Reply::Error { code, .. } => assert_eq!(code, "bad-request", "{line}"),
            other => panic!("{line}: {other:?}"),
        }
    }
    // The refused field was not silently ignored: nothing was granted.
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":2,\"op\":\"allowances\"}").await;
    match client.reply().await {
        Reply::Allowances { allowances, .. } => assert!(
            allowances.session.iter().all(|entry| entry.destination
                != crate::egress_policy::Allowance::parse(destination).unwrap()),
            "a refused request still granted {destination}"
        ),
        other => panic!("{other:?}"),
    }
    harness.shutdown().await;
}

/// P2: a grant before the runtime is attached is queued; the flush either
/// promotes it or drops it with a notice naming the destination.
#[tokio::test]
async fn grant_before_follow_is_queued_for_boot_and_applied_or_dropped_with_notice_on_follow() {
    // Part A: a queued grant is promoted by the flush.
    let harness = Harness::new().await;
    let queued = grant(
        &harness.socket,
        Some("tcp://[203.0.113.10/32]:443"),
        crate::allowances::AllowanceScope::Session,
    )
    .await
    .unwrap();
    assert!(
        matches!(queued, crate::allowances::GrantResult::QueuedForBoot { .. }),
        "{queued:?}"
    );
    let calls = Arc::new(AtomicUsize::new(0));
    assert!(
        harness
            .allowances
            .attach_updater(counting_updater(Arc::clone(&calls))),
        "the queued grant is waiting"
    );
    assert!(harness.allowances.flush_queued().await.is_empty());
    let snapshot = harness.allowances.snapshot();
    assert_eq!(snapshot.session.len(), 1);
    assert_eq!(snapshot.session[0].revision, Some(2));

    // Part B: a failing flush drops both queued tables and names each.
    let harness = Harness::new().await;
    grant(
        &harness.socket,
        Some("tcp://[198.51.100.0/24]:443"),
        crate::allowances::AllowanceScope::Project,
    )
    .await
    .unwrap();
    grant(
        &harness.socket,
        Some("tcp://[203.0.113.0/24]:443"),
        crate::allowances::AllowanceScope::Session,
    )
    .await
    .unwrap();
    let failing: crate::allowances::PolicyUpdater = Arc::new(|_policy| {
        Box::pin(async move { Err(microsandbox::MicrosandboxError::ControlStateChanged) })
    });
    assert!(harness.allowances.attach_updater(failing));
    let warnings = harness.allowances.flush_queued().await;
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings.iter().any(
            |line| line.contains("project grant was recorded when queued")
                && line.contains("future launches use the current store")
        ),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("no project record was written")),
        "{warnings:?}"
    );
    assert!(harness.allowances.snapshot().session.is_empty());
    assert!(harness.allowances.snapshot().project.is_empty());
    harness.shutdown().await;
}

/// P3: two concurrent identical grants call the runtime once and store one entry.
#[tokio::test]
async fn concurrent_grants_on_socket_are_idempotent_first_writer_wins() {
    let harness = Harness::new().await;
    let calls = Arc::new(AtomicUsize::new(0));
    harness
        .allowances
        .attach_updater(counting_updater(Arc::clone(&calls)));
    let socket = harness.socket.clone();
    let first = tokio::spawn(async move {
        grant(
            &socket,
            Some("tcp://[203.0.113.10/32]:443"),
            crate::allowances::AllowanceScope::Session,
        )
        .await
    });
    let socket = harness.socket.clone();
    let second = tokio::spawn(async move {
        grant(
            &socket,
            Some("tcp://[203.0.113.10/32]:443"),
            crate::allowances::AllowanceScope::Session,
        )
        .await
    });
    let (a, b) = (
        first.await.unwrap().unwrap(),
        second.await.unwrap().unwrap(),
    );
    assert!(
        matches!(a, crate::allowances::GrantResult::Applied { .. }),
        "{a:?}"
    );
    assert!(
        matches!(b, crate::allowances::GrantResult::Applied { .. }),
        "{b:?}"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the duplicate grant did not swap the policy again"
    );
    assert_eq!(harness.allowances.snapshot().session.len(), 1);
    harness.shutdown().await;
}

// ------------------------------------------------ ADR-0070 D2 teardown ownership

/// Marks that the monitor task was destroyed, and tells the test.
struct SetOnDrop(
    Arc<std::sync::atomic::AtomicBool>,
    Option<tokio::sync::oneshot::Sender<()>>,
);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(sender) = self.1.take() {
            let _ = sender.send(());
        }
    }
}

/// A monitor task that runs until it is cancelled, plus the receipt proving it was.
async fn stalled_monitor() -> (
    crate::resources::ResourceMonitor,
    tokio::sync::oneshot::Receiver<()>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (receipt_tx, receipt_rx) = tokio::sync::oneshot::channel();
    let owned = Arc::clone(&dropped);
    let task = tokio::spawn(async move {
        let _receipt = SetOnDrop(owned, Some(receipt_tx));
        let _ = entered_tx.send(());
        std::future::pending::<()>().await;
    });
    entered_rx.await.expect("the monitor task started");
    (
        crate::resources::ResourceMonitor::from_task_for_tests(task),
        receipt_rx,
        dropped,
    )
}

/// The stub a lifecycle test delegates to: it records the order, refuses to run
/// before the monitor is joined, and checks the feed closed the socket.
struct StubTeardown {
    steps: std::sync::Mutex<Vec<&'static str>>,
    monitor_dropped: Arc<std::sync::atomic::AtomicBool>,
    socket: PathBuf,
    stop_fails: bool,
    /// A direct `remove` (no before-remove hook) deliberately leaves the feed alone.
    feed_finishes_first: bool,
    /// How long `remove` takes; `None` is instantaneous.
    slow_remove: Option<Duration>,
}

impl StubTeardown {
    fn new(
        monitor_dropped: Arc<std::sync::atomic::AtomicBool>,
        socket: PathBuf,
        stop_fails: bool,
    ) -> Self {
        Self {
            steps: std::sync::Mutex::new(Vec::new()),
            monitor_dropped,
            socket,
            stop_fails,
            feed_finishes_first: true,
            slow_remove: None,
        }
    }

    fn without_before_remove(mut self) -> Self {
        self.feed_finishes_first = false;
        self
    }

    /// For the one test whose join cannot finish: it asserts the *bound*, not the ordering,
    /// which the three joinable-monitor tests above already pin.
    /// Make `remove` take real time, to model an operation that needs its full budget.
    fn with_slow_remove(mut self, delay: Duration) -> Self {
        self.slow_remove = Some(delay);
        self
    }

    fn without_monitor_assertion(self) -> Self {
        self.monitor_dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self
    }

    fn record(&self, step: &'static str) {
        assert!(
            self.monitor_dropped
                .load(std::sync::atomic::Ordering::SeqCst),
            "{step} ran before the memory monitor was joined"
        );
        self.steps.lock().unwrap().push(step);
    }

    fn steps(&self) -> Vec<&'static str> {
        self.steps.lock().unwrap().clone()
    }
}

impl crate::teardown::ExecTeardown for StubTeardown {
    async fn stop_and_wait(&self) -> Result<()> {
        self.record("stop");
        if self.stop_fails {
            anyhow::bail!("stop failed");
        }
        Ok(())
    }
    async fn stop_only(&self) -> Result<()> {
        self.record("stop-only");
        Ok(())
    }
    async fn kill_with_timeout(&self, _timeout: Duration) -> Result<()> {
        self.record("kill");
        Ok(())
    }
    async fn wait(&self) -> Result<()> {
        self.record("wait");
        Ok(())
    }
    async fn remove(&self) -> Result<()> {
        if let Some(delay) = self.slow_remove {
            tokio::time::sleep(delay).await;
        }
        self.record("remove");
        // The feed's own teardown step unlinks the socket, so this is proof the
        // before-remove hook ran first rather than a second imitation of it.
        if self.feed_finishes_first {
            assert!(
                !self.socket.exists(),
                "removal began before the refusal feed finished"
            );
        }
        Ok(())
    }
}

/// Stage the SDK upstream of a real `finish`: a follower that has already stopped
/// and left no cursor, and an opener that is the drain's own read.
///
/// This stages only the runtime, not `finish`, the socket, the writer or the
/// cleanup: the record the session persists is the one this opener yields, and
/// the two events are recorded from inside the production calls.
pub(crate) fn stage_drain(live: &LiveSession, event: Arc<dyn Fn(&'static str) + Send + Sync>) {
    let (stop, mut receiver) = watch::channel(false);
    let stopped = Arc::clone(&event);
    let task = tokio::spawn(async move {
        let heard = receiver.changed().await.is_ok() && *receiver.borrow();
        assert!(heard, "the follower must be stopped before the drain");
        stopped("producer-stopped");
        None
    });
    *lock(&live.following) = Some(Following { stop, task });
    let drained = Arc::clone(&event);
    let opener: Opener = Arc::new(move |options| {
        assert!(!options.follow, "the drain must not follow");
        assert!(
            matches!(options.start, microsandbox::logs::LogStreamStart::Beginning),
            "the drain reads from the beginning"
        );
        drained("drain");
        let entry = logs_entry(&record_now(8443), 10);
        Box::pin(async move { Ok(Box::pin(futures::stream::iter(vec![Ok(entry)])) as LogStream) })
    });
    *lock(&live.open) = Some(opener);
}

pub(crate) fn socket_of(session: &ProjectSession, live: &LiveSession) -> PathBuf {
    session
        .sessions_dir()
        .join(format!("{}.sock", live.id().as_str()))
}

#[tokio::test]
async fn memory_monitor_stops_before_ordinary_forced_and_failed_teardown() {
    use crate::teardown::{TeardownMode, cleanup_exec_sandbox_failures};
    for (mode, stop_fails, expected) in [
        (TeardownMode::Ordinary, false, Vec::<&str>::new()),
        (TeardownMode::Ordinary, true, vec!["stop: stop failed"]),
        (TeardownMode::Forced, false, Vec::<&str>::new()),
    ] {
        let root = tempfile::tempdir().unwrap();
        let session = project(root.path());
        let live = start_live(&session).await;
        let socket = socket_of(&session, &live);
        let (monitor, receipt, dropped) = stalled_monitor().await;
        let stub = StubTeardown::new(Arc::clone(&dropped), socket.clone(), stop_fails);
        let teardown = LaunchTeardown::new(&stub, &live, monitor);
        let failures = cleanup_exec_sandbox_failures(&teardown, mode).await;
        assert_eq!(failures, expected, "{mode:?} stop_fails={stop_fails}");
        receipt.await.expect("the monitor task was destroyed");
        let steps = stub.steps();
        assert_eq!(
            *steps.last().expect("a teardown step"),
            "remove",
            "{mode:?}"
        );
        assert!(steps.contains(&"stop") == !matches!(mode, TeardownMode::Forced));
        assert_eq!(
            steps.contains(&"kill"),
            stop_fails || matches!(mode, TeardownMode::Forced)
        );
        assert!(
            !socket.exists(),
            "{mode:?}: the feed finished before removal"
        );
        live.finish().await;
    }
}

#[tokio::test]
async fn memory_monitor_is_joined_even_when_before_remove_is_cancelled() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (monitor, receipt, dropped) = stalled_monitor().await;
    let stub =
        StubTeardown::new(Arc::clone(&dropped), socket.clone(), false).without_before_remove();
    let teardown = LaunchTeardown::new(&stub, &live, monitor);
    {
        // An enclosing teardown timeout cancels the first hook after it requested the
        // abort; a `take()` based stop would have detached the task here.
        let stopping = crate::teardown::ExecTeardown::stop_and_wait(&teardown);
        let mut stopping = std::pin::pin!(stopping);
        assert!(futures::poll!(&mut stopping).is_pending());
    }
    assert!(stub.steps().is_empty(), "no operation ran before removal");
    {
        let removing = crate::teardown::ExecTeardown::remove(&teardown);
        let mut removing = std::pin::pin!(removing);
        // The retained handle is still being joined, so removal cannot delegate yet.
        assert!(futures::poll!(&mut removing).is_pending());
        assert!(stub.steps().is_empty());
        removing.await.expect("removal after the join");
    }
    receipt.await.expect("the monitor task was destroyed");
    assert_eq!(stub.steps(), vec!["remove"]);
    // And the defensive path: a fresh teardown joins the monitor before removing.
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let (monitor, receipt, dropped) = stalled_monitor().await;
    let socket = socket_of(&session, &live);
    let stub = StubTeardown::new(Arc::clone(&dropped), socket, false).without_before_remove();
    let teardown = LaunchTeardown::new(&stub, &live, monitor);
    crate::teardown::ExecTeardown::remove(&teardown)
        .await
        .expect("remove");
    receipt.await.expect("the monitor task was destroyed");
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    live.finish().await;
}

#[tokio::test]
async fn launch_teardown_drop_aborts_memory_monitor_on_early_return() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (monitor, receipt, dropped) = stalled_monitor().await;
    let stub = StubTeardown::new(Arc::clone(&dropped), socket.clone(), false);
    let teardown = LaunchTeardown::new(&stub, &live, monitor);
    // The early legacy return path: the guard is dropped without any cleanup call.
    drop(teardown);
    receipt
        .await
        .expect("the aborted monitor task was destroyed");
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    // No teardown ran, so the temporary session is finished here rather than leaked.
    live.finish().await;
    assert!(!socket.exists());
}

/// A blocking task that stays running until the test releases it, so "unjoinable" is a state
/// the test controls rather than a race against a sleep.
struct Unjoinable {
    release: Arc<std::sync::atomic::AtomicBool>,
    finished: Arc<std::sync::atomic::AtomicBool>,
}

impl Unjoinable {
    fn is_finished(&self) -> bool {
        self.finished.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Let the blocking task end, so the runtime's shutdown is not held up by it.
    fn release(&self) {
        self.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..200 {
            if self.is_finished() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// A monitor whose join cannot finish while [`Unjoinable::release`] has not been called.
///
/// `abort()` does not interrupt a blocking task that has started, but it *does* cancel one that
/// has not been scheduled yet — so the handshake comes first and the task then runs until the
/// test says otherwise. That makes "the join could not finish" deterministic instead of a
/// margin between two sleeps, and it stands in for the unresponsive task review B2 describes.
fn unjoinable_monitor() -> (
    crate::resources::ResourceMonitor,
    tokio::sync::oneshot::Receiver<()>,
    Unjoinable,
) {
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let task_release = Arc::clone(&release);
    let task_finished = Arc::clone(&finished);
    let monitor = crate::resources::ResourceMonitor::from_task_for_tests(
        tokio::task::spawn_blocking(move || {
            let _ = started_tx.send(());
            // Bounded as well: a failing assertion must not leave this thread spinning and
            // hang the test binary's shutdown, so it gives up long after any real cleanup.
            let give_up = std::time::Instant::now() + Duration::from_secs(60);
            while !task_release.load(std::sync::atomic::Ordering::SeqCst)
                && std::time::Instant::now() < give_up
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            task_finished.store(true, std::sync::atomic::Ordering::SeqCst);
        }),
    );
    (monitor, started_rx, Unjoinable { release, finished })
}

#[test]
fn the_monitor_join_bound_is_below_every_teardown_budget() {
    use crate::teardown::{
        EXEC_KILL_TIMEOUT, EXEC_REAP_TIMEOUT, EXEC_REMOVE_TIMEOUT, EXEC_STOP_TIMEOUT,
    };
    // A hook awaits the join *inside* its own budget, so the join must be able to expire well
    // before the smallest one or it would turn into `remove: timed out` with the VM left
    // behind (#258).
    let smallest = EXEC_KILL_TIMEOUT
        .min(EXEC_REAP_TIMEOUT)
        .min(EXEC_REMOVE_TIMEOUT)
        .min(EXEC_STOP_TIMEOUT);
    assert!(
        crate::resources::MONITOR_JOIN_TIMEOUT < smallest,
        "the monitor join bound must stay under the smallest teardown budget"
    );
    // The join runs inside each operation's outer deadline, so that deadline is extended by
    // exactly the join's bound: the operation keeps its whole budget.
    assert_eq!(
        crate::teardown::EXEC_MONITOR_JOIN_ALLOWANCE,
        crate::resources::MONITOR_JOIN_TIMEOUT
    );
}

#[tokio::test]
async fn teardown_join_is_bounded_and_still_removes_the_sandbox() {
    use crate::teardown::{TeardownMode, cleanup_exec_sandbox_failures};
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let stub =
        StubTeardown::new(Arc::clone(&dropped), socket.clone(), false).without_monitor_assertion();
    let (monitor, task_started, unjoinable) = unjoinable_monitor();
    let teardown = LaunchTeardown::new(&stub, &live, monitor);
    task_started.await.expect("the blocking task is running");

    // The task cannot finish until the test releases it, so a join that returns *now* can only
    // have returned on its own deadline. No sleep margin is involved.
    teardown.stop_resources().await;
    assert!(
        !unjoinable.is_finished(),
        "the join waited for the task instead of expiring on its own deadline"
    );
    assert!(
        stub.steps().is_empty(),
        "the join alone must not run a teardown operation"
    );

    // The bounded join left the handle retained, so the hooks still join it before
    // delegating; and because the join can expire early, the sandbox is still removed and no
    // step reports a timeout.
    let failures = cleanup_exec_sandbox_failures(&teardown, TeardownMode::Forced).await;
    assert!(
        failures.is_empty(),
        "a slow join must not become a teardown failure: {failures:?}"
    );
    assert_eq!(stub.steps().last(), Some(&"remove"));
    assert!(!socket.exists());
    live.finish().await;
    unjoinable.release();
}

#[tokio::test]
async fn a_slow_join_does_not_consume_the_operations_own_budget() {
    use crate::teardown::{TeardownMode, cleanup_exec_sandbox_failures};
    // The case the review asks for: an unjoinable monitor plus a `remove` that needs more than
    // the time left over if the join came out of its budget (`EXEC_REMOVE_TIMEOUT` minus the
    // join) but less than the budget itself. The deadline must be
    // `budget + EXEC_MONITOR_JOIN_ALLOWANCE`, or this remove is cut off and the sandbox is
    // left behind.
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let stub = StubTeardown::new(Arc::clone(&dropped), socket.clone(), false)
        .without_monitor_assertion()
        .with_slow_remove(Duration::from_millis(3500));
    let (monitor, task_started, unjoinable) = unjoinable_monitor();
    let teardown = LaunchTeardown::new(&stub, &live, monitor);
    task_started.await.expect("the blocking task is running");

    let failures = cleanup_exec_sandbox_failures(&teardown, TeardownMode::Forced).await;
    assert!(
        !unjoinable.is_finished(),
        "the monitor stayed unjoinable for the whole cleanup, so every step paid the join"
    );
    assert!(
        failures.is_empty(),
        "the operation must keep its own budget around the join: {failures:?}"
    );
    assert_eq!(stub.steps().last(), Some(&"remove"));
    assert!(!socket.exists());
    live.finish().await;
    unjoinable.release();
}

#[test]
fn the_socket_closes_before_the_notifier_finishes() {
    // B5: `close_socket` must come *before* the notifier's teardown, so `ended`
    // classification and grant refusal are already effective when any banner claims
    // the session's end. The final write comes first, because only a persisted record
    // may be followed by a final post (R9).
    // The split is at the test *module*: `session_control.rs` carries `#[cfg(test)]`
    // accessors earlier in the file.
    let source = include_str!("../session_control.rs");
    let production = &source[..source
        .find("#[cfg(test)]\nmod tests;")
        .expect("session_control.rs has a test module")];
    let position = |needle| {
        production
            .find(needle)
            .unwrap_or_else(|| panic!("{needle} is part of the teardown"))
    };
    let persist = position("persister.post_final(snapshot.clone())");
    let notifier = position("self.finish_notifier(snapshot, final_status).await");
    // The last `close_socket` call is the one in `finish`: the degraded path's comes
    // earlier, and the definition is not a call.
    let close = production
        .rfind("self.close_socket().await;")
        .expect("the teardown closes the socket");
    assert!(
        persist < close,
        "the final record is written before the socket closes"
    );
    assert!(
        close < notifier,
        "the socket closes before any banner claims the session's end"
    );
}

/// F1 (B5): the mutation gate closes *before* the final record is written, so a
/// grant that arrives in the persist window is refused with a reason and leaves
/// nothing behind. Without the gate it was `Applied` for a session whose own record
/// already said it had ended, and the next launch could read a record that never
/// described what happened.
#[tokio::test]
async fn a_grant_during_the_final_persist_is_refused_and_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let live = start_live(&project(root.path())).await;
    let socket = project(root.path())
        .sessions_dir()
        .join(format!("{}.sock", live.id().as_str()));
    let destination = "tcp://[203.0.113.10/32]:443";
    // Park the writer, so `finish` is provably inside its persist when the grant
    // arrives: `post_final` is offered, nothing is written, and the socket is still
    // bound (it is closed only after the wait).
    let writer = live
        .persister
        .as_ref()
        .expect("a session with a socket persists")
        .handle();
    assert!(
        writer.hold_writer(crate::refusal::feed::FINAL_WAIT),
        "the writer parks instead of taking the final job"
    );
    let allowance = async {
        // `ended` is recorded after the gate and before the persist, which is parked
        // above, so waiting for it is waiting for exactly the window in the finding.
        let refusals = live.refusals().expect("a session with a socket has a feed");
        let deadline = Instant::now() + Duration::from_secs(10);
        while refusals.snapshot().ended_ms.is_none() {
            assert!(
                Instant::now() < deadline,
                "the teardown never reached its record"
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let result = grant(
            &socket,
            Some(destination),
            crate::allowances::AllowanceScope::Session,
        )
        .await
        .expect("the control socket still answers");
        // The persist is what this raced; let it finish now rather than at its bound.
        writer.release_writer();
        result
    };
    let ((), result) = tokio::join!(live.finish(), allowance);

    let crate::allowances::GrantResult::Refused { reason } = &result else {
        panic!("a grant during the final persist must be refused: {result:?}");
    };
    assert_eq!(
        reason,
        &crate::allowances::GrantRefusalReason::SessionEnding,
        "the refusal names the session's end"
    );
    // The operator reads it as a refusal with a reason, not as a success.
    let report = result.report(
        "session 0a1b2c3d",
        crate::allowances::AllowanceScope::Session,
    );
    assert_eq!(report.code, 1, "{report:?}");
    assert!(
        report.text.contains("has ended"),
        "the sentence says why: {report:?}"
    );
    // And nothing was accepted: the session holds nothing and recorded nothing for
    // the next launch, so the record and the acceptances agree.
    let destination =
        crate::egress_policy::Allowance::parse(destination).expect("a canonical destination");
    assert!(
        !live.allowances().answered(&destination),
        "the refused grant left the destination neither held nor recorded"
    );
    assert!(
        live.allowances().snapshot().session.is_empty(),
        "{:?}",
        live.allowances().snapshot().session
    );
}

/// F1's other half: the gate is for mutations arriving from *outside*. The prompt's
/// own answer was given while the question was up, and R29 says the session's end does
/// not cancel it — its project record may land late.
#[tokio::test]
async fn the_session_s_own_answer_is_not_refused_by_its_own_ending() {
    let root = tempfile::tempdir().unwrap();
    let live = start_live(&project(root.path())).await;
    let refusals = live.refusals().expect("a session with a socket has a feed");
    // A `tcp-syn` refusal is the one an `s`/`p` answer can actually turn into an
    // allowance, so this resolves to the same destination the socket test uses.
    let mut record = record_now(443);
    let NetworkLogEvent::Refusal(refusal) = &mut record.event else {
        panic!("the helper builds a refusal");
    };
    refusal.site = microsandbox::logs::RefusalSite::TcpSyn;
    let mut dirty = false;
    assert!(
        refusals
            .ingest(&record, &mut dirty, crate::refusal::feed::now_ms())
            .is_some()
    );
    let entry_id = refusals.snapshot().entries[0].id.clone();
    let submit: crate::allowances::AllowanceNoticeSubmitter = Arc::new(|_: &str| {});
    live.allowances().end_mutations_and_settle(&submit).await;
    let grant = live
        .allowances()
        .grant_unless_answered(
            &refusals,
            &entry_id,
            crate::allowances::AllowanceScope::Project,
            crate::refusal::feed::now_ms(),
        )
        .await;
    assert!(
        matches!(
            &grant,
            crate::allowances::PromptGrant::Reached(
                crate::allowances::GrantResult::QueuedForBoot { .. }
                    | crate::allowances::GrantResult::Applied { .. }
                    | crate::allowances::GrantResult::NextLaunch { .. }
            )
        ),
        "an answer the operator already gave is not refused by the ending: {grant:?}"
    );
    live.finish().await;
}

/// T-snap-1 (ADR-0088 B4): the two worst snapshots — 512 maximal marked rows and
/// the near-cap mixed one — fit the `Session` and `Snapshot` replies after
/// encoding, and decode back with every entry, count and mark.
///
/// The bounds are §2.4's: 560,438 / 560,439 for the marked case (311 bytes of
/// framing, 512 maximal 1,093-byte rows and 511 commas, plus the reply's own one
/// byte for the `Snapshot` tag) and 1,048,374 / 1,048,375 for the mixed one.
#[tokio::test]
async fn marked_and_mixed_snapshots_fit_the_reply_bound() {
    let marked = crate::refusal::tests::maximal_marked_snapshot();
    let session_reply = Reply::Session {
        v: CLIENT_READ_VERSION,
        session: marked.clone(),
    }
    .encode();
    let snapshot_reply = Reply::Snapshot {
        v: CLIENT_READ_VERSION,
        session: marked.clone(),
    }
    .encode();
    assert!(
        session_reply.len() <= 560_438,
        "a session reply: {} bytes",
        session_reply.len()
    );
    assert!(
        snapshot_reply.len() <= 560_439,
        "a snapshot reply: {} bytes",
        snapshot_reply.len()
    );
    assert!(session_reply.len() <= MAX_REPLY_BYTES);
    for bytes in [&session_reply, &snapshot_reply] {
        let mut reader = tokio::io::BufReader::new(&bytes[..]);
        let line = read_reply_line(std::path::Path::new("<test>"), &mut reader)
            .await
            .expect("a reply this build wrote is a reply it reads")
            .expect("one line");
        let decoded: Reply = serde_json::from_str(&line).expect("the reply decodes");
        let session = match decoded {
            Reply::Session { session, .. } | Reply::Snapshot { session, .. } => session,
            other => panic!("unexpected reply: {}", other.kind()),
        };
        assert_eq!(session.entries, marked.entries, "every mark recovered");
    }

    // The near-cap mixed snapshot, whose rows are larger but fewer bytes in total
    // than a forged unguarded input could reach.
    let mixed = crate::refusal::tests::near_cap_mixed();
    // The bound is pinned here as the documented literal, not read back from the
    // implementation: a change to the constant has to be a change to this line.
    assert_eq!(mixed.row_bound, 2_046);
    assert_eq!(
        mixed.snapshot.entries.len(),
        mixed.intended_rows,
        "every row the fixture meant to admit was admitted"
    );
    assert_eq!(
        mixed.admitted_row_bytes, mixed.row_bound,
        "a row at exactly the bound is admitted, so the guard is `>`, not `>=`"
    );
    assert_eq!(mixed.lost, 2, "the over-limit new row and update are lost");
    assert_eq!(
        mixed.accepted_before, mixed.accepted_after,
        "neither over-limit attempt changes an accepted row"
    );
    assert!(
        mixed.update_was_entryless,
        "a refused update publishes no row"
    );
    assert!(
        mixed.update_left_row_unchanged,
        "and leaves the row it aimed at byte for byte as it was"
    );
    assert!(
        mixed.widened_row_bytes > mixed.row_bound,
        "the same-key update really does cross the bound: {}",
        mixed.widened_row_bytes
    );
    assert_eq!(mixed.solo_lost, 1, "and with room the guard refuses it");
    assert_eq!(mixed.solo_entries, 0);
    assert_eq!(
        mixed.unmarked_row_bytes,
        mixed.row_bound - crate::ignores::MAX_ENCODED_MARK_BYTES + 1
    );
    assert_eq!(mixed.marked_row_bytes, mixed.row_bound + 1);
    let session_reply = Reply::Session {
        v: CLIENT_READ_VERSION,
        session: mixed.snapshot.clone(),
    }
    .encode();
    let snapshot_reply = Reply::Snapshot {
        v: CLIENT_READ_VERSION,
        session: mixed.snapshot.clone(),
    }
    .encode();
    assert!(
        session_reply.len() <= 1_048_374,
        "a mixed session reply: {} bytes",
        session_reply.len()
    );
    assert!(
        snapshot_reply.len() <= 1_048_375,
        "a mixed snapshot reply: {} bytes",
        snapshot_reply.len()
    );
    for bytes in [&session_reply, &snapshot_reply] {
        let mut reader = tokio::io::BufReader::new(&bytes[..]);
        let line = read_reply_line(std::path::Path::new("<test>"), &mut reader)
            .await
            .expect("readable")
            .expect("one line");
        let decoded: Reply = serde_json::from_str(&line).expect("the reply decodes");
        let session = match decoded {
            Reply::Session { session, .. } | Reply::Snapshot { session, .. } => session,
            other => panic!("unexpected reply: {}", other.kind()),
        };
        assert_eq!(session.entries, mixed.snapshot.entries);
        assert_eq!(session.lost, mixed.snapshot.lost);
        // The clipping-boundary labels come back exactly as the mark clipped them:
        // a prefix that ends on byte 64, and one that had to lose its last scalar.
        let marks: Vec<&str> = session
            .entries
            .iter()
            .filter_map(|entry| entry.ignored.as_ref().map(|mark| mark.tool.as_str()))
            .filter(|tool| tool.starts_with('a') || tool.starts_with('.'))
            .collect();
        for expected in &mixed.boundary_marks {
            assert!(
                marks.contains(&expected.as_str()),
                "the boundary label {expected:?} survived the reply: {marks:?}"
            );
        }
    }
}

// -- v4 `ignores` (#904 PR 1) ----------------------------------------------

/// A `Reply::Ignores` line, newline-framed, from a raw page value.
fn refuses_reply(page: serde_json::Value) -> String {
    format!(
        "{}\n",
        serde_json::json!({"reply": "ignores", "v": SESSION_IGNORE_VERSION, "page": page})
    )
}

/// A page value with one `tool` source per row.
fn page_value(
    session: &str,
    generation: u64,
    capabilities: &[&str],
    rows: &[(&str, &str, bool)],
    more: bool,
) -> serde_json::Value {
    serde_json::json!({
        "session": session,
        "generation": generation,
        "capabilities": capabilities,
        "rows": rows
            .iter()
            .map(|(name, label, clipped)| serde_json::json!({
                "name": name,
                "sources": [{"kind": "tool", "label": label, "clipped": clipped}],
            }))
            .collect::<Vec<_>>(),
        "more": more,
    })
}

/// A launcher that answers the next `answers` requests on one socket, one
/// connection each, and then stops accepting.
///
/// `answers` is consumed in order, so the first connection gets the first answer;
/// `None` closes the connection without a line, which is the EOF case.
async fn scripted_ignores(
    dir: &SessionsDir,
    id: &SessionId,
    answers: Vec<Option<String>>,
) -> (
    tokio::task::JoinHandle<()>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let listener = UnixListener::bind(dir.socket_path(id)).unwrap();
    // Every request this peer was actually sent, so a case can assert the cursor
    // it received and the number of pages it was asked for.
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        for answer in answers {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            let _ = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut request).await;
            recorded.lock().unwrap().push(request.trim_end().to_owned());
            let mut stream = reader.into_inner();
            if let Some(answer) = answer {
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, answer.as_bytes()).await;
            }
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        }
    });
    (task, requests)
}

/// Ask `ignores` against a scripted launcher in its own private directory.
///
/// A fresh directory per case, because two scripted listeners for the same path
/// would collide: aborting the task does not synchronously unbind its socket.
async fn ask_scripted(
    id: &SessionId,
    answers: Vec<Option<String>>,
) -> (Result<IgnoresAnswer>, Vec<String>) {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
    let (task, requests) = scripted_ignores(&dir, id, answers).await;
    let socket = dir.socket_path(id);
    let answer = ignores(&socket, id).await;
    task.abort();
    let seen = requests.lock().unwrap().clone();
    (answer, seen)
}

#[tokio::test]
async fn v4_ignores_is_read_only_and_older_versions_reject_it() {
    let harness = Harness::with_ignores(crate::ignores::DeclaredIgnores::for_tests(&[
        ("x.example", "agy"),
        ("a.example", "build"),
    ]))
    .await;
    harness.ingest(443);
    let before = harness.live.snapshot();
    let id = SessionId::parse(SID).unwrap();

    // No older version can reach the operation, and the refusal is the shared
    // `bad-request` rather than an empty page.
    for version in [1u32, 2, 3] {
        let mut client = Client::connect(&harness.socket).await;
        client
            .send(&format!("{{\"v\":{version},\"op\":\"ignores\"}}"))
            .await;
        match client.reply().await {
            Reply::Error { code, .. } => assert_eq!(code, "bad-request", "v{version}"),
            other => panic!("v{version} was served {other:?}"),
        }
    }

    // The page itself: canonical order, one tool source, and no mutation shape.
    let mut client = Client::connect(&harness.socket).await;
    client
        .send(&format!("{{\"v\":{IGNORES_VERSION},\"op\":\"ignores\"}}"))
        .await;
    match client.reply().await {
        Reply::Ignores { v, page } => {
            assert_eq!(v, IGNORES_VERSION);
            let names: Vec<&str> = page.rows.iter().map(|row| row.name.as_str()).collect();
            assert_eq!(names, vec!["a.example", "x.example"]);
            assert_eq!(page.session, id);
            assert_eq!(
                page.generation, 0,
                "an immutable set advertises no generation"
            );
            assert!(page.capabilities.is_empty(), "read-only advertises nothing");
            assert!(!page.more);
            for row in &page.rows {
                let [crate::ignores::WireSource::Tool { label, clipped }] = row.sources.as_slice()
                else {
                    panic!("one tool source per name");
                };
                assert!(!*clipped);
                let expected = match row.name.as_str() {
                    "a.example" => "build",
                    "x.example" => "agy",
                    other => panic!("unexpected name {other}"),
                };
                assert_eq!(label, expected);
            }
        }
        other => panic!("{other:?}"),
    }

    // `v: 4` still serves every earlier operation, at its own version.
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":4,\"op\":\"list\"}").await;
    match client.reply().await {
        Reply::Session { v, session } => {
            assert_eq!(v, 4);
            assert_eq!(session.info.id, id);
        }
        other => panic!("{other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":4,\"op\":\"egress\"}").await;
    match client.reply().await {
        Reply::Egress { v, .. } => assert_eq!(v, 4),
        other => panic!("{other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":4,\"op\":\"allowances\"}").await;
    match client.reply().await {
        Reply::Allowances { v, .. } => assert_eq!(v, 4),
        other => panic!("{other:?}"),
    }

    // An unrelated field, a noncanonical cursor and an empty one are all refused:
    // the cursor is a name this build could have returned, or nothing.
    for bad in [
        "{\"v\":4,\"op\":\"ignores\",\"future\":1}",
        "{\"v\":4,\"op\":\"ignores\",\"after\":\"X.Example\"}",
        "{\"v\":4,\"op\":\"ignores\",\"after\":\"x.example.\"}",
        "{\"v\":4,\"op\":\"ignores\",\"after\":\"\"}",
        "{\"v\":4,\"op\":\"ignores\",\"after\":\"192.0.2.1\"}",
        "{\"v\":4,\"op\":\"ignores\",\"after\":null,\"scope\":\"session\"}",
    ] {
        let mut client = Client::connect(&harness.socket).await;
        client.send(bad).await;
        match client.reply().await {
            Reply::Error { code, .. } => assert_eq!(code, "bad-request", "{bad}"),
            other => panic!("{bad} answered {other:?}"),
        }
    }

    // A valid cursor selects the page after it.
    let mut client = Client::connect(&harness.socket).await;
    client
        .send(&format!(
            "{{\"v\":{IGNORES_VERSION},\"op\":\"ignores\",\"after\":\"a.example\"}}"
        ))
        .await;
    match client.reply().await {
        Reply::Ignores { page, .. } => {
            let names: Vec<&str> = page.rows.iter().map(|row| row.name.as_str()).collect();
            assert_eq!(names, vec!["x.example"]);
        }
        other => panic!("{other:?}"),
    }

    // Nothing moved: no entry, no revision, no capability.
    assert_eq!(harness.live.snapshot(), before);
    harness.shutdown().await;

    // A real round trip over a real page boundary: 513 names needs a second
    // request carrying the cursor, so a client that dropped `after` (or a server
    // that ignored it) returns the first page twice or stops at 512.
    let mut declared = crate::ignores::DeclaredIgnores::default();
    for index in 0..=crate::ignores::PAGE_NAMES {
        declared.insert_first_with_source(
            &crate::ignores::IgnoredName::parse(&format!("host{index:04}.example")).unwrap(),
            "agy",
            crate::ignores::DeclaredSource::built_in(),
        );
    }
    let harness = Harness::with_ignores(declared).await;
    match ignores(&harness.socket, &id).await.expect("the real pages") {
        IgnoresAnswer::Adopted(rows) => {
            assert_eq!(
                rows.len(),
                crate::ignores::PAGE_NAMES + 1,
                "every name once"
            );
            let names: Vec<&str> = rows.iter().map(|row| row.name().as_str()).collect();
            for (index, name) in names.iter().enumerate() {
                assert_eq!(
                    *name,
                    format!("host{index:04}.example"),
                    "in canonical order"
                );
            }
        }
        other => panic!("{other:?}"),
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn worst_ignore_page_fits_one_reply() {
    // 512 maximal names: four labels, the first three at the 63-byte limit.
    let mut declared = crate::ignores::DeclaredIgnores::default();
    for index in 0..crate::ignores::PAGE_NAMES {
        // Not all digits: a numeric final label reads as an address attempt,
        // which an ignore correctly refuses.
        let tail = format!("h{index:060}");
        let name = format!(
            "{}.{}.{}.{tail}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63)
        );
        assert_eq!(name.len(), 253, "a maximal name");
        // A label that expands twofold in JSON: 64 bytes of quote and backslash.
        let label = format!("{}{}", "\"".repeat(32), "\\".repeat(32));
        assert_eq!(label.len(), 64);
        declared.insert_first_with_source(
            &crate::ignores::IgnoredName::parse(&name).unwrap(),
            &label,
            crate::ignores::DeclaredSource::built_in(),
        );
    }
    let id = SessionId::parse(SID).unwrap();
    let page = declared.page(&id, None);
    assert_eq!(page.rows.len(), crate::ignores::PAGE_NAMES);
    assert!(!page.more, "exactly one page is not more than one page");
    let reply = Reply::Ignores {
        v: IGNORES_VERSION,
        page: page.clone(),
    };
    let encoded = reply.encode();
    assert!(
        encoded.len() <= MAX_REPLY_BYTES,
        "the worst page is {} bytes, over the {MAX_REPLY_BYTES}-byte reply bound",
        encoded.len()
    );
    assert!(encoded.ends_with(b"\n"));
    assert_eq!(
        encoded.iter().filter(|byte| **byte == b'\n').count(),
        1,
        "one newline-framed reply"
    );
    // The page this build wrote is a page it reads.
    let (rows, more) = page.checked(&id, None, 4).expect("a page this build wrote");
    assert_eq!(rows.len(), crate::ignores::PAGE_NAMES);
    assert!(!more);
}

/// A valid page whose names run `prefix0000.example`, `prefix0001.example`, … from
/// `start`, so every page in a fixture is a page this build would accept.
fn page_run(prefix: &str, start: usize, count: usize, more: bool) -> serde_json::Value {
    page_run_owned(prefix, start, count, more).0
}

/// [`page_run`] and the names it contains, for asserting the cursor.
fn page_run_owned(
    prefix: &str,
    start: usize,
    count: usize,
    more: bool,
) -> (serde_json::Value, Vec<String>) {
    let names: Vec<(String, String, bool)> = (start..start + count)
        .map(|index| {
            (
                format!("{prefix}{index:04}.example"),
                "agy".to_owned(),
                false,
            )
        })
        .collect();
    let borrowed: Vec<(&str, &str, bool)> = names
        .iter()
        .map(|(name, label, clipped)| (name.as_str(), label.as_str(), *clipped))
        .collect();
    (
        page_value("aaaabbbb", 0, &[], &borrowed, more),
        names.into_iter().map(|(name, _, _)| name).collect(),
    )
}

/// Every rejection below is a **valid page except for the one fault under test**:
/// a page that is already invalid for another reason would satisfy `is_err()`
/// without exercising the rule it names.
///
/// The scripted peer records what it was sent, so the cases can also assert the
/// cursor the client actually transmitted — a client that dropped `after` would
/// otherwise pass every negative case while returning the wrong set.
#[tokio::test]
async fn ignore_pages_fail_closed_on_incomplete_or_mixed_snapshots() {
    let id = SessionId::parse("aaaabbbb").unwrap();
    let full = crate::ignores::PAGE_NAMES;

    // A page for another session is refused: it says nothing about this one.
    let (answer, _) = ask_scripted(
        &id,
        vec![Some(refuses_reply(page_value(
            "ccccdddd",
            0,
            &[],
            &[("a.example", "agy", false)],
            false,
        )))],
    )
    .await;
    assert!(
        answer.is_err(),
        "a page for another session is not this one"
    );

    // A `v: 4` operation whose reply is not at `v: 4`. The page itself is valid,
    // so only the version check can refuse it.
    let valid = page_value("aaaabbbb", 0, &[], &[("a.example", "agy", false)], false);
    let wrong_version = format!(
        "{}\n",
        serde_json::json!({"reply": "ignores", "v": 3, "page": valid.clone()})
    );
    let (answer, _) = ask_scripted(&id, vec![Some(wrong_version)]).await;
    assert!(answer.is_err(), "a v3 ignores reply is not a v4 answer");

    // An empty continuation: the preceding page is a genuine full page, so only
    // the empty continuation itself can be refused.
    let (first, first_names) = page_run_owned("a", 0, full, true);
    let (answer, seen) = ask_scripted(
        &id,
        vec![
            Some(refuses_reply(first)),
            Some(refuses_reply(page_value("aaaabbbb", 0, &[], &[], false))),
        ],
    )
    .await;
    assert!(answer.is_err(), "an empty continuation is not an end");
    assert_eq!(seen.len(), 2, "the client asked for the continuation");
    assert!(
        seen[1].contains(&format!("\"after\":\"{}\"", first_names[full - 1])),
        "the continuation carried the last returned name: {}",
        seen[1]
    );

    // A page that repeats the cursor: same generation, a valid page, one name at
    // or below the cursor, so only the cross-page progress rule can refuse it.
    let (answer, _) = ask_scripted(
        &id,
        vec![
            Some(refuses_reply(page_run("a", 0, full, true))),
            Some(refuses_reply(page_run("a", full - 1, 2, false))),
        ],
    )
    .await;
    assert!(
        answer.is_err(),
        "a page that repeats the cursor is not progress"
    );

    // Within one page: a repeated name, an out-of-order pair, a non-canonical
    // spelling, a control label, an oversized label, and a second source kind.
    let long_label = "x".repeat(65);
    for (why, bad_page) in [
        (
            "a repeated name",
            page_value(
                "aaaabbbb",
                0,
                &[],
                &[("a.example", "agy", false), ("a.example", "agy", false)],
                false,
            ),
        ),
        (
            "an out-of-order pair",
            page_value(
                "aaaabbbb",
                0,
                &[],
                &[("b.example", "agy", false), ("a.example", "agy", false)],
                false,
            ),
        ),
        (
            "a non-canonical spelling",
            page_value("aaaabbbb", 0, &[], &[("A.Example", "agy", false)], false),
        ),
        (
            "a trailing-dot spelling",
            page_value("aaaabbbb", 0, &[], &[("a.example.", "agy", false)], false),
        ),
        (
            "a control label",
            page_value(
                "aaaabbbb",
                0,
                &[],
                &[("a.example", "a\u{7}b", false)],
                false,
            ),
        ),
        (
            "an oversized label",
            page_value(
                "aaaabbbb",
                0,
                &[],
                &[("a.example", long_label.as_str(), false)],
                false,
            ),
        ),
        (
            "`more` without a full page",
            page_value("aaaabbbb", 0, &[], &[("a.example", "agy", false)], true),
        ),
    ] {
        let (answer, _) = ask_scripted(&id, vec![Some(refuses_reply(bad_page))]).await;
        assert!(answer.is_err(), "{why} must be refused");
    }

    // A second source kind is a version this build does not read.
    let mut two_sources = page_value("aaaabbbb", 0, &[], &[("a.example", "agy", false)], false);
    two_sources["rows"][0]["sources"] = serde_json::json!([
        {"kind": "tool", "label": "agy", "clipped": false},
        {"kind": "project", "record_id": "x"}
    ]);
    let (answer, _) = ask_scripted(&id, vec![Some(refuses_reply(two_sources))]).await;
    assert!(answer.is_err(), "an unknown source kind is not adopted");

    // A generation that changes and then holds: the read restarts once and
    // returns the **second** generation only, cursors included.
    let (gen_one, gen_one_names) = {
        let names: Vec<(String, String, bool)> = (0..full)
            .map(|index| (format!("a{index:04}.example"), "agy".to_owned(), false))
            .collect();
        let borrowed: Vec<(&str, &str, bool)> = names
            .iter()
            .map(|(name, label, clipped)| (name.as_str(), label.as_str(), *clipped))
            .collect();
        (
            page_value("aaaabbbb", 1, &[], &borrowed, true),
            names
                .into_iter()
                .map(|(name, _, _)| name)
                .collect::<Vec<_>>(),
        )
    };
    let (gen_two_second, gen_two_second_names) = {
        let names: Vec<(String, String, bool)> = (0..full)
            .map(|index| (format!("b{index:04}.example"), "agy".to_owned(), false))
            .collect();
        let borrowed: Vec<(&str, &str, bool)> = names
            .iter()
            .map(|(name, label, clipped)| (name.as_str(), label.as_str(), *clipped))
            .collect();
        (
            page_value("aaaabbbb", 2, &[], &borrowed, true),
            names
                .into_iter()
                .map(|(name, _, _)| name)
                .collect::<Vec<_>>(),
        )
    };
    let gen_two_tail = page_value(
        "aaaabbbb",
        2,
        &[],
        &[("b9999.example", "agy", false)],
        false,
    );
    let (answer, seen) = ask_scripted(
        &id,
        vec![
            // Attempt one: a full page of generation 1, then a generation-2 page.
            Some(refuses_reply(gen_one.clone())),
            Some(refuses_reply(gen_two_second.clone())),
            // Attempt two: the same generation, from the start, to the end.
            Some(refuses_reply(gen_two_second.clone())),
            Some(refuses_reply(gen_two_tail)),
        ],
    )
    .await;
    match answer.expect("one restart is allowed") {
        IgnoresAnswer::Adopted(rows) => {
            let names: Vec<&str> = rows.iter().map(|row| row.name().as_str()).collect();
            assert_eq!(
                names.len(),
                full + 1,
                "the restart's set only, not the two spliced: {}",
                names.len()
            );
            assert_eq!(names[0], gen_two_second_names[0]);
            assert_eq!(names[full - 1], gen_two_second_names[full - 1]);
            assert_eq!(names[full], "b9999.example");
            assert!(
                !names.iter().any(|name| *name == gen_one_names[0]),
                "no row from the discarded generation survives"
            );
        }
        _ => panic!("a readable set"),
    }
    // Four pages, and the cursor is the last name of each page actually returned.
    assert_eq!(seen.len(), 4, "one restart re-read the set: {seen:?}");
    assert_eq!(seen[0], "{\"v\":5,\"op\":\"ignores\"}");
    assert!(
        seen[1].contains(&format!("\"after\":\"{}\"", gen_one_names[full - 1])),
        "{}",
        seen[1]
    );
    assert_eq!(
        seen[2], seen[0],
        "the restart begins at the start, with no cursor"
    );
    assert!(
        seen[3].contains(&format!("\"after\":\"{}\"", gen_two_second_names[full - 1])),
        "{}",
        seen[3]
    );

    // A second change fails: the generation moved again after the restart.
    let third = page_value(
        "aaaabbbb",
        3,
        &[],
        &[("c9999.example", "agy", false)],
        false,
    );
    let (answer, seen) = ask_scripted(
        &id,
        vec![
            Some(refuses_reply(gen_one.clone())),
            Some(refuses_reply(gen_two_second.clone())),
            Some(refuses_reply(gen_two_second.clone())),
            Some(refuses_reply(third)),
        ],
    )
    .await;
    assert!(answer.is_err(), "a second generation change is not merged");
    assert!(seen.len() >= 3, "{seen:?}");

    // The page budget is one budget per session, counted across a restart. The
    // fixture spends 254 pages on one generation and then changes it, so the
    // restart happens *inside* the budget; a valid terminating page is also
    // waiting, so a client that started a fresh count after the restart would
    // complete the read and pass — which is why the case asserts the budget
    // reason and the exact request count, not merely `is_err()`.
    let mut over_budget = Vec::new();
    for page_index in 0..MAX_IGNORE_PAGES {
        let names: Vec<(String, String, bool)> = (0..full)
            .map(|offset| {
                (
                    format!("p{:06}.example", page_index * full + offset),
                    "agy".to_owned(),
                    false,
                )
            })
            .collect();
        let borrowed: Vec<(&str, &str, bool)> = names
            .iter()
            .map(|(name, label, clipped)| (name.as_str(), label.as_str(), *clipped))
            .collect();
        // The generation changes on the 255th page: a restart, then more pages.
        let generation = if page_index < MAX_IGNORE_PAGES - 2 {
            0
        } else {
            1
        };
        over_budget.push(Some(refuses_reply(page_value(
            "aaaabbbb",
            generation,
            &[],
            &borrowed,
            true,
        ))));
    }
    over_budget.push(Some(refuses_reply(page_value(
        "aaaabbbb",
        1,
        &[],
        &[("zzzz.example", "agy", false)],
        false,
    ))));
    let (answer, seen) = ask_scripted(&id, over_budget).await;
    let error = answer.expect_err("the page budget is not a truncation point");
    assert!(
        format!("{error:#}").contains("more ignore pages"),
        "the reason is the budget, not a transport failure: {error:#}"
    );
    assert_eq!(
        seen.len(),
        MAX_IGNORE_PAGES,
        "exactly the budget was spent across the restart, and neither the next \
         page nor the terminating page was asked for"
    );

    // A change that arrives on the very last page this build reads: there is no
    // budget left to reread, so the reason must name the change. Reporting "too
    // many pages" here would name a cause that is not the one that stopped it.
    let mut last_page_change = Vec::new();
    for page_index in 0..MAX_IGNORE_PAGES - 1 {
        let names: Vec<(String, String, bool)> = (0..full)
            .map(|offset| {
                (
                    format!("q{:06}.example", page_index * full + offset),
                    "agy".to_owned(),
                    false,
                )
            })
            .collect();
        let borrowed: Vec<(&str, &str, bool)> = names
            .iter()
            .map(|(name, label, clipped)| (name.as_str(), label.as_str(), *clipped))
            .collect();
        last_page_change.push(Some(refuses_reply(page_value(
            "aaaabbbb",
            0,
            &[],
            &borrowed,
            true,
        ))));
    }
    let changed: Vec<(String, String, bool)> = (0..full)
        .map(|offset| (format!("r{offset:04}.example"), "agy".to_owned(), false))
        .collect();
    let borrowed: Vec<(&str, &str, bool)> = changed
        .iter()
        .map(|(name, label, clipped)| (name.as_str(), label.as_str(), *clipped))
        .collect();
    last_page_change.push(Some(refuses_reply(page_value(
        "aaaabbbb",
        1,
        &[],
        &borrowed,
        true,
    ))));
    // A terminating page, so a client that tried to continue would succeed.
    last_page_change.push(Some(refuses_reply(page_value(
        "aaaabbbb",
        1,
        &[],
        &[("zzzz.example", "agy", false)],
        false,
    ))));
    let (answer, seen) = ask_scripted(&id, last_page_change).await;
    let error = answer.expect_err("a change with no budget left is not a listing");
    assert!(
        format!("{error:#}").contains("changed its ignores on the last page"),
        "the reason names the change, not the page count: {error:#}"
    );
    assert_eq!(
        seen.len(),
        MAX_IGNORE_PAGES,
        "and the budget was the whole read"
    );

    // EOF before the first answer.
    let (answer, _) = ask_scripted(&id, vec![None]).await;
    assert!(answer.is_err(), "no answer is not an empty set");

    // A reply larger than the bound, and **otherwise valid**: the page decodes if
    // the byte limit is removed, so only the limit can refuse it, and its payload
    // never reaches the message.
    // A fixed size, never the bound itself: a padding derived from
    // `MAX_REPLY_BYTES` grows with any mutation of it and would refuse itself
    // again, proving nothing. 4 MiB is above the 1 MiB bound and below any
    // plausible "raise the bound" mutant.
    let padding = "x".repeat(4 * 1024 * 1024);
    let mut oversized_page = page_value("aaaabbbb", 0, &[], &[("a.example", "agy", false)], false);
    oversized_page["padding"] = serde_json::Value::String(padding);
    let oversized = format!(
        "{}\n",
        serde_json::json!({"reply": "ignores", "v": 4, "page": oversized_page})
    );
    let (answer, _) = ask_scripted(&id, vec![Some(oversized)]).await;
    let error = answer.expect_err("an oversized line is refused");
    assert!(
        format!("{error:#}").contains("larger than"),
        "the reason is the size: {error:#}"
    );
    assert!(
        !format!("{error:#}").contains("xxxx"),
        "the payload is not echoed: {error:#}"
    );

    // A peer that delays past the exchange deadline fails, and the whole read is
    // bounded rather than hanging.
    let slow_root = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(slow_root.path().join("dddddddd.sock")).unwrap();
    let slow = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let delayed = SessionId::parse("dddddddd").unwrap();
    let started = Instant::now();
    let answer = ignores(&slow_root.path().join("dddddddd.sock"), &delayed).await;
    assert!(answer.is_err(), "a delayed peer is not a listing");
    assert!(
        started.elapsed() < IGNORES_READ_TIMEOUT + Duration::from_secs(2),
        "the read is bounded"
    );
    slow.abort();
}

/// A `v`-versioned `Session` reply line for `id`, with `rev` as its marker.
///
/// `rev` is what makes a retained snapshot **attributable**: when one peer answers
/// with another's snapshot, identical-looking rows cannot say which socket the
/// accepted one came from.
fn session_reply_line_with(version: u32, id: &SessionId, rev: u64) -> String {
    let mut snapshot = SessionSnapshot::new(SessionInfo {
        id: id.clone(),
        pid: 4242,
        started_ms: 0,
        socket: true,
    });
    snapshot.rev = rev;
    Reply::Session {
        v: version,
        session: snapshot,
    }
    .encode()
    .into_iter()
    .map(char::from)
    .collect()
}

fn session_reply_line(version: u32, id: &SessionId) -> String {
    session_reply_line_with(version, id, 1)
}

/// A launcher that answers one `list` request with `answer`, optionally waiting on
/// a gate first and unlocking another server when its own answer is written.
async fn gated_list(
    socket: PathBuf,
    answer: String,
    gate: Option<Gate>,
    unlock: Option<Arc<tokio::sync::Notify>>,
) -> tokio::task::JoinHandle<()> {
    gated_list_with(socket, answer, gate, unlock, None).await
}

/// [`gated_list`] with a shared `inflight` barrier: the peer does not answer until
/// **both** requests have arrived, which is a property of the client (it issued
/// both probes concurrently), not of the servers' write order.
async fn gated_list_with(
    socket: PathBuf,
    answer: String,
    gate: Option<Gate>,
    unlock: Option<Arc<tokio::sync::Notify>>,
    inflight: Option<Arc<tokio::sync::Barrier>>,
) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut reader = tokio::io::BufReader::new(stream);
        let mut request = String::new();
        let _ = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut request).await;
        if let Some(inflight) = inflight {
            inflight.wait().await;
        }
        if let Some(gate) = gate {
            gate.wait().await;
        }
        let mut stream = reader.into_inner();
        let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, answer.as_bytes()).await;
        if let Some(unlock) = unlock {
            // `notify_one` stores a permit, so it cannot lose a race with a waiter
            // that has not registered yet.
            unlock.notify_one();
        }
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
    })
}

/// How one order is forced: a gate on each server, and the unlock it fires.
#[derive(Clone)]
enum Gate {
    Notify(Arc<tokio::sync::Notify>),
    Barrier(Arc<tokio::sync::Barrier>),
}

impl Gate {
    async fn wait(self) {
        match self {
            Gate::Notify(notify) => notify.notified().await,
            Gate::Barrier(barrier) => {
                barrier.wait().await;
            }
        }
    }
}

/// The legacy `list` contract, pinned: it never read the reply's version and never
/// compared the snapshot's ID to the socket's filename, so both answers are
/// accepted. `access ignores` is the command that tightened those rules, and it
/// must not have tightened them for anyone else.
#[tokio::test]
async fn legacy_list_keeps_its_existing_reply_contract() {
    for (version, claimed) in [(1u32, "0000bbbb"), (2, SID), (3, "0000cccc")] {
        let root = tempfile::tempdir().unwrap();
        let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
        let socket_id = SessionId::parse("0000aaaa").unwrap();
        let claimed = SessionId::parse(claimed).unwrap();
        let task = gated_list(
            dir.socket_path(&socket_id),
            session_reply_line(version, &claimed),
            None,
            None,
        )
        .await;
        let snapshot = list(&dir.socket_path(&socket_id))
            .await
            .expect("the legacy client accepts the reply it always did");
        assert_eq!(snapshot.info.id, claimed, "v{version}");
        task.abort();
    }
}

/// R2's completion order: the classification and the observed set must not depend
/// on which probe settled first.
///
/// Each order is forced by a dependency, never by timing: the server that settles
/// last waits on the other's permit, and the interleaved case makes both wait for
/// each other so the two requests are genuinely in flight together. The assertion
/// is the whole `Discovery`, so a run in which A's snapshot leaks into `live` — or
/// in which B's own probe is skipped because A claimed B — fails in every order.
#[tokio::test]
async fn ignores_probe_completion_order_cannot_change_the_answer() {
    let a = SessionId::parse("0000aaaa").unwrap();
    let b = SessionId::parse("0000bbbb").unwrap();
    // A answers with B's snapshot (wrong session), and separately with its own at
    // a version this build's discovery does not accept (wrong version).
    // A's forged B snapshot and B's own are otherwise identical; only `rev` tells
    // them apart, so the retained row's `rev` says which socket supplied it.
    for (a_line, expected) in [
        (session_reply_line_with(1, &b, 11), ProbeIssue::WrongSession),
        (session_reply_line_with(2, &a, 22), ProbeIssue::WrongVersion),
    ] {
        for order in ["first", "last", "interleaved"] {
            let root = tempfile::tempdir().unwrap();
            let dir =
                SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();
            let notify = Arc::new(tokio::sync::Notify::new());
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let (a_gate, a_unlock, b_gate, b_unlock) = match order {
                "first" => (
                    None,
                    Some(Arc::clone(&notify)),
                    Some(Gate::Notify(Arc::clone(&notify))),
                    None,
                ),
                "last" => (
                    Some(Gate::Notify(Arc::clone(&notify))),
                    None,
                    None,
                    Some(Arc::clone(&notify)),
                ),
                "interleaved" => (
                    Some(Gate::Barrier(Arc::clone(&barrier))),
                    None,
                    Some(Gate::Barrier(Arc::clone(&barrier))),
                    None,
                ),
                other => panic!("unhandled order {other}"),
            };
            // Both peers wait until both requests have arrived: the client must
            // have issued them concurrently, whatever order they finish in.
            let inflight = Arc::new(tokio::sync::Barrier::new(2));
            let a_task = gated_list_with(
                dir.socket_path(&a),
                a_line.clone(),
                a_gate,
                a_unlock,
                Some(Arc::clone(&inflight)),
            )
            .await;
            let b_task = gated_list_with(
                dir.socket_path(&b),
                session_reply_line_with(1, &b, 77),
                b_gate,
                b_unlock,
                Some(Arc::clone(&inflight)),
            )
            .await;
            let discovery =
                tokio::time::timeout(Duration::from_secs(10), discover_ignores(&dir, BASE_MS))
                    .await
                    .expect("the probes settle without each other");
            a_task.abort();
            b_task.abort();

            assert_eq!(
                discovery.unresolved,
                vec![(a.clone(), expected)],
                "{order}: A is the only unresolved session"
            );
            assert!(
                discovery.live.iter().all(|session| session.info.id == b),
                "{order}: only B's own socket establishes B"
            );
            assert_eq!(discovery.live.len(), 1, "{order}: B is listed exactly once");
            assert_eq!(
                discovery.live[0].rev, 77,
                "{order}: the retained snapshot is B's own, not A's copy"
            );
            assert_eq!(discovery.unresponsive, vec![a.clone()], "{order}");
            assert!(!discovery.directory_notice.is_some(), "{order}");
            assert_eq!(discovery.directory, DirectoryObservation::Enumerated);
            assert_eq!(discovery.log, LogObservation::InitiallyAbsent);
        }
    }
}

// ---------------------------------------------------------------------------
// #874 checkpoint 1: boot-to-runtime cutover lifecycle tests
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SubmittedNotice {
    warning: String,
    op_lock_held: bool,
    state_mutex_available: bool,
}

fn notice_observer(
    allowances: &Arc<crate::allowances::LiveAllowances>,
) -> (Arc<std::sync::Mutex<Vec<SubmittedNotice>>>, SessionObserver) {
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&observed);
    let controller = Arc::clone(allowances);
    let observer: SessionObserver = Box::new(move |observation| {
        if let Observation::AllowanceNotice(warning) = observation {
            let (op_lock_held, state_mutex_available) =
                controller.notice_submission_lock_state_for_tests();
            seen.lock().unwrap().push(SubmittedNotice {
                warning: warning.to_owned(),
                op_lock_held,
                state_mutex_available,
            });
        }
    });
    (observed, observer)
}

fn notice_warnings(submitted: &[SubmittedNotice]) -> Vec<String> {
    submitted
        .iter()
        .map(|entry| entry.warning.clone())
        .collect()
}

fn assert_submission_lock_boundary(submitted: &[SubmittedNotice]) {
    for notice in submitted {
        assert!(
            notice.op_lock_held,
            "the allowance notice {:?} was submitted after op_lock was released: op_lock must remain held when each allowance notice is submitted",
            notice.warning
        );
        assert!(
            notice.state_mutex_available,
            "the allowance notice {:?} was submitted while the state mutex was held: the state mutex must be released before each allowance notice is submitted",
            notice.warning
        );
    }
}

fn project_store_dir(session: &ProjectSession) -> PathBuf {
    session.project_dir.join("allowances-store")
}

fn project_record_destinations(session: &ProjectSession) -> Vec<String> {
    let project = crate::project::ProjectDir::from_path_for_tests(&session.project_dir).unwrap();
    let view = crate::allowances::ProjectView::at_dir_for_tests(
        &project_store_dir(session),
        &crate::image_pin::ProjectId::of(&project),
    );
    view.allowances()
        .destinations()
        .map(|destination| destination.to_string())
        .collect()
}

async fn delete_project_record(session: &ProjectSession, destination: &str) -> bool {
    let project = crate::project::ProjectDir::from_path_for_tests(&session.project_dir).unwrap();
    let record = crate::allowances::ProjectRecord::new(
        crate::allowances::StoreHandle::at_for_tests(&project_store_dir(session)),
        &project,
    );
    let destination = crate::egress_policy::Allowance::parse(destination).unwrap();
    record.forget(&destination).await.unwrap()
}

async fn queue_grant(
    socket: &std::path::Path,
    destination: &str,
    scope: crate::allowances::AllowanceScope,
) {
    let queued = grant(socket, Some(destination), scope).await.unwrap();
    assert!(
        matches!(queued, crate::allowances::GrantResult::QueuedForBoot { .. }),
        "{queued:?}"
    );
}

fn no_dropped_rows(egress: &crate::effective_egress::EffectiveEgress, dropped: &[&str]) {
    for row in &egress.rows {
        let cell = row.destination.cell();
        for destination in dropped {
            assert!(!cell.contains(destination), "{cell} in {egress:?}");
        }
    }
}

/// Teardown wins `op_lock` before the scheduled attach task runs: `finish` drops
/// the pending queue with one submitted notice per entry, restores the baseline,
/// and the delayed task later no-ops without duplicate submissions.
#[tokio::test]
async fn teardown_wins_op_lock_settles_pending_queue_and_submits_notices() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let mut live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (observed, observer) = notice_observer(live.allowances());
    live.observe_for_tests(observer);

    let session_dest = "tcp://[203.0.113.30/32]:443";
    let project_dest = "tcp://[198.51.100.31/32]:443";
    queue_grant(
        &socket,
        session_dest,
        crate::allowances::AllowanceScope::Session,
    )
    .await;
    queue_grant(
        &socket,
        project_dest,
        crate::allowances::AllowanceScope::Project,
    )
    .await;

    let mut gate = live.arm_scheduled_attach_gate();
    let calls = Arc::new(AtomicUsize::new(0));
    live.schedule_allowance_attach_for_tests(counting_updater(Arc::clone(&calls)));
    tokio::time::timeout(Duration::from_secs(5), gate.wait_started())
        .await
        .expect("the scheduled attach task reached the gate");

    tokio::time::timeout(Duration::from_secs(10), live.finish())
        .await
        .expect("finish does not wait for the scheduled attach task");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the updater was never called"
    );
    let snapshot = live.allowances().snapshot();
    assert!(snapshot.session.is_empty(), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
    let egress = live.allowances().effective_egress(Default::default());
    no_dropped_rows(&egress, &["203.0.113.30", "198.51.100.31"]);

    let submitted = observed.lock().unwrap().clone();
    assert_eq!(
        submitted.len(),
        2,
        "one submission per entry: {submitted:?}"
    );
    assert_submission_lock_boundary(&submitted);
    let warnings = notice_warnings(&submitted);
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("203.0.113.30") && line.contains("no project record")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().any(|line| line.contains("198.51.100.31")
            && line.contains("project grant was recorded when queued")
            && line.contains("future launches use the current store")),
        "{warnings:?}"
    );

    gate.release();
    tokio::time::timeout(Duration::from_secs(5), gate.wait_completed())
        .await
        .expect("the delayed attach task completes after release");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the delayed attach task made no updater call"
    );
    assert_eq!(
        observed.lock().unwrap().len(),
        2,
        "the delayed attach task submitted no duplicate notice"
    );
}

/// Attach wins `op_lock` and its updater fails: the attach task submits one
/// notice per dropped entry at the shared seam before releasing the lock, so
/// `finish` cannot pass settlement before submission and submits no duplicate.
#[tokio::test]
async fn attach_wins_failed_flush_submits_notices_before_finish_returns() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let mut live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (observed, observer) = notice_observer(live.allowances());
    live.observe_for_tests(observer);

    let session_dest = "tcp://[203.0.113.32/32]:443";
    let project_dest = "tcp://[198.51.100.33/32]:443";
    for (dest, scope) in [
        (session_dest, crate::allowances::AllowanceScope::Session),
        (project_dest, crate::allowances::AllowanceScope::Project),
    ] {
        queue_grant(&socket, dest, scope).await;
    }

    let (entered_tx, mut entered_rx) = watch::channel(false);
    let (release_tx, release_rx) = watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in_updater = Arc::clone(&calls);
    let updater: crate::allowances::PolicyUpdater = Arc::new(move |_policy| {
        let entered_tx = entered_tx.clone();
        let mut release_rx = release_rx.clone();
        let calls = Arc::clone(&calls_in_updater);
        Box::pin(async move {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = entered_tx.send(true);
            let _ = release_rx.wait_for(|released| *released).await;
            Err(microsandbox::MicrosandboxError::ControlStateChanged)
        })
    });

    let mut gate = live.arm_scheduled_attach_gate();
    live.schedule_allowance_attach_for_tests(updater);
    tokio::time::timeout(Duration::from_secs(5), gate.wait_started())
        .await
        .expect("the scheduled attach task reached the gate");
    gate.release();
    let _ = tokio::time::timeout(Duration::from_secs(5), entered_rx.wait_for(|v| *v))
        .await
        .expect("the updater is running while holding op_lock");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish was polled and is waiting on op_lock while the flush runs"
    );
    let _ = release_tx.send(true);
    tokio::time::timeout(Duration::from_secs(10), finish)
        .await
        .expect("finish completes after the failed flush releases op_lock");

    let submitted = observed.lock().unwrap().clone();
    assert_eq!(
        submitted.len(),
        2,
        "one submission per entry: {submitted:?}"
    );
    assert_submission_lock_boundary(&submitted);
    let warnings = notice_warnings(&submitted);
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("203.0.113.32") && line.contains("no project record")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().any(|line| line.contains("198.51.100.33")
            && line.contains("project grant was recorded when queued")
            && line.contains("future launches use the current store")),
        "{warnings:?}"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the updater ran exactly once"
    );
    let snapshot = live.allowances().snapshot();
    assert!(snapshot.session.is_empty(), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
    let egress = live.allowances().effective_egress(Default::default());
    no_dropped_rows(&egress, &["203.0.113.32", "198.51.100.33"]);

    tokio::time::timeout(Duration::from_secs(5), gate.wait_completed())
        .await
        .expect("the scheduled attach task completes");
    assert_eq!(
        observed.lock().unwrap().len(),
        2,
        "finish submitted no duplicate notice"
    );
}

/// Attach-failure notices observed with no competing `finish` waiter: a
/// `try_lock` probe must see `op_lock` still held, so an unlock-before-submit
/// regression cannot hide behind a queued waiter acquiring the permit.
#[tokio::test]
async fn attach_failed_flush_notices_hold_op_lock_without_a_finish_waiter() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let mut live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (observed, observer) = notice_observer(live.allowances());
    live.observe_for_tests(observer);

    let session_dest = "tcp://[203.0.113.34/32]:443";
    let project_dest = "tcp://[198.51.100.35/32]:443";
    queue_grant(
        &socket,
        session_dest,
        crate::allowances::AllowanceScope::Session,
    )
    .await;
    queue_grant(
        &socket,
        project_dest,
        crate::allowances::AllowanceScope::Project,
    )
    .await;

    let (entered_tx, mut entered_rx) = watch::channel(false);
    let (release_tx, release_rx) = watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in_updater = Arc::clone(&calls);
    let updater: crate::allowances::PolicyUpdater = Arc::new(move |_policy| {
        let entered_tx = entered_tx.clone();
        let mut release_rx = release_rx.clone();
        let calls = Arc::clone(&calls_in_updater);
        Box::pin(async move {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = entered_tx.send(true);
            let _ = release_rx.wait_for(|released| *released).await;
            Err(microsandbox::MicrosandboxError::ControlStateChanged)
        })
    });

    let mut gate = live.arm_scheduled_attach_gate();
    live.schedule_allowance_attach_for_tests(updater);
    tokio::time::timeout(Duration::from_secs(5), gate.wait_started())
        .await
        .expect("the scheduled attach task reached the gate");
    gate.release();
    let _ = tokio::time::timeout(Duration::from_secs(5), entered_rx.wait_for(|v| *v))
        .await
        .expect("the updater is running while holding op_lock");
    let _ = release_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), gate.wait_completed())
        .await
        .expect("the scheduled attach task completes without teardown");

    let submitted = observed.lock().unwrap().clone();
    assert_eq!(
        submitted.len(),
        2,
        "one submission per entry: {submitted:?}"
    );
    assert_submission_lock_boundary(&submitted);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let snapshot = live.allowances().snapshot();
    assert!(snapshot.session.is_empty(), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
}

/// Dropping the owner without `finish` abandons the gated scheduled attach
/// without waiting on `op_lock`: the task stops with no updater call or notice,
/// the socket is unlinked, and the durable project record remains.
#[tokio::test]
async fn dropped_session_abandons_scheduled_attach_without_updater_call_or_notice() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let mut live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let socket_path = socket.clone();
    let (observed, observer) = notice_observer(live.allowances());
    live.observe_for_tests(observer);

    let session_dest = "tcp://[203.0.113.36/32]:443";
    let project_dest = "tcp://[198.51.100.37/32]:443";
    queue_grant(
        &socket,
        session_dest,
        crate::allowances::AllowanceScope::Session,
    )
    .await;
    queue_grant(
        &socket,
        project_dest,
        crate::allowances::AllowanceScope::Project,
    )
    .await;
    assert_eq!(
        project_record_destinations(&session),
        vec![project_dest.to_owned()]
    );

    let mut gate = live.arm_scheduled_attach_gate();
    let calls = Arc::new(AtomicUsize::new(0));
    live.schedule_allowance_attach_for_tests(counting_updater(Arc::clone(&calls)));
    tokio::time::timeout(Duration::from_secs(5), gate.wait_started())
        .await
        .expect("the scheduled attach task reached the gate");
    assert!(socket_path.exists());

    drop(live);
    assert!(!socket_path.exists(), "drop unlinks the published socket");
    gate.release();
    tokio::time::timeout(Duration::from_secs(5), gate.wait_completed())
        .await
        .expect("the abandoned attach task stops after release");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the abandoned task made no updater call"
    );
    assert!(
        observed.lock().unwrap().is_empty(),
        "the abandoned task submitted no notice: {:?}",
        observed.lock().unwrap()
    );
    assert_eq!(
        project_record_destinations(&session),
        vec![project_dest.to_owned()],
        "the durable project record remains"
    );
}

/// Cancelling `finish` while it waits on an in-flight attach's `op_lock`
/// abandons late submission: releasing the updater with a failure makes no
/// second call and submits no notice, while the durable project record remains.
#[tokio::test]
async fn cancelled_finish_fences_late_attach_failure_notice() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let mut live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (observed, observer) = notice_observer(live.allowances());
    live.observe_for_tests(observer);

    let session_dest = "tcp://[203.0.113.38/32]:443";
    let project_dest = "tcp://[198.51.100.39/32]:443";
    queue_grant(
        &socket,
        session_dest,
        crate::allowances::AllowanceScope::Session,
    )
    .await;
    queue_grant(
        &socket,
        project_dest,
        crate::allowances::AllowanceScope::Project,
    )
    .await;
    assert_eq!(
        project_record_destinations(&session),
        vec![project_dest.to_owned()]
    );

    let (entered_tx, mut entered_rx) = watch::channel(false);
    let (release_tx, release_rx) = watch::channel(false);
    let (returned_tx, mut returned_rx) = watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in_updater = Arc::clone(&calls);
    let updater: crate::allowances::PolicyUpdater = Arc::new(move |_policy| {
        let entered_tx = entered_tx.clone();
        let mut release_rx = release_rx.clone();
        let returned_tx = returned_tx.clone();
        let calls = Arc::clone(&calls_in_updater);
        Box::pin(async move {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = entered_tx.send(true);
            let _ = release_rx.wait_for(|released| *released).await;
            let _ = returned_tx.send(true);
            Err(microsandbox::MicrosandboxError::ControlStateChanged)
        })
    });

    let mut gate = live.arm_scheduled_attach_gate();
    live.schedule_allowance_attach_for_tests(updater);
    tokio::time::timeout(Duration::from_secs(5), gate.wait_started())
        .await
        .expect("the scheduled attach task reached the gate");
    gate.release();
    let _ = tokio::time::timeout(Duration::from_secs(5), entered_rx.wait_for(|v| *v))
        .await
        .expect("the updater is running while holding op_lock");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish was polled and is waiting on op_lock while the flush runs"
    );
    drop(finish);
    let _ = release_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), returned_rx.wait_for(|v| *v))
        .await
        .expect("the in-flight updater returned its failure");
    tokio::time::timeout(Duration::from_secs(5), gate.wait_completed())
        .await
        .expect("the attach task completes after cancellation");

    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the updater ran exactly once"
    );
    assert!(
        observed.lock().unwrap().is_empty(),
        "no late notice is submitted after cancellation: {:?}",
        observed.lock().unwrap()
    );
    assert_eq!(
        project_record_destinations(&session),
        vec![project_dest.to_owned()],
        "the durable project record remains"
    );

    let fresh = "tcp://[203.0.113.44/32]:443";
    let refused = grant(
        &socket,
        Some(fresh),
        crate::allowances::AllowanceScope::Session,
    )
    .await
    .expect("the still-open socket answers");
    assert_eq!(
        refused,
        crate::allowances::GrantResult::Refused {
            reason: crate::allowances::GrantRefusalReason::SessionEnding
        },
        "a cancelled finish refuses a fresh session mutation"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the in-flight flush was the only updater call"
    );
    let snapshot = live.allowances().snapshot();
    assert!(
        snapshot.session.iter().all(
            |entry| entry.destination != crate::egress_policy::Allowance::parse(fresh).unwrap()
        ),
        "the refused fresh mutation was not queued: {snapshot:?}"
    );
}

/// Cancelling `finish` before the scheduled attach installs its updater leaves
/// the session alive but terminal for mutations: releasing the attach install
/// gate installs no updater, and a fresh socket grant is refused without a
/// queued reply or updater call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_abandons_before_updater_install_and_refuses_fresh_mutation() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in_attach = Arc::clone(&calls);
    let mut install = live.allowances().arm_install_gate_for_tests();
    let allowances = Arc::clone(live.allowances());
    let submit = live.allowance_notice_submitter();
    let attach = tokio::spawn(async move {
        allowances
            .attach_and_flush(counting_updater(calls_in_attach), &submit)
            .await;
    });
    tokio::time::timeout(Duration::from_secs(5), install.wait_entered())
        .await
        .expect("the attach reached updater installation");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused attach"
    );
    drop(finish);
    install.release();
    tokio::time::timeout(Duration::from_secs(5), attach)
        .await
        .expect("the abandoned attach returns after the install gate")
        .unwrap();
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "an abandoned attach calls no updater"
    );
    assert!(
        live.allowances()
            .effective_egress(Default::default())
            .policy_revision
            .is_none(),
        "an abandoned attach installs no updater"
    );

    let fresh = "tcp://[203.0.113.45/32]:443";
    let refused = grant(
        &socket,
        Some(fresh),
        crate::allowances::AllowanceScope::Session,
    )
    .await
    .expect("the still-open socket answers");
    assert_eq!(
        refused,
        crate::allowances::GrantResult::Refused {
            reason: crate::allowances::GrantRefusalReason::SessionEnding
        },
        "a cancelled finish before attachment refuses a fresh session mutation"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the refused fresh mutation made no updater call"
    );
    let snapshot = live.allowances().snapshot();
    assert!(snapshot.session.is_empty(), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
}

fn assert_deleted_project_notice(
    submitted: &[SubmittedNotice],
    session_dest: &str,
    project_dest: &str,
) {
    assert_eq!(submitted.len(), 2, "one notice per entry: {submitted:?}");
    let warnings = notice_warnings(submitted);
    let recent_project: Vec<&String> = warnings
        .iter()
        .filter(|line| line.contains(project_dest))
        .collect();
    assert_eq!(recent_project.len(), 1, "{warnings:?}");
    let project_line = recent_project[0];
    assert!(
        project_line.contains("project grant was recorded when queued")
            && project_line.contains("future launches use the current store"),
        "the notice reports the proven fact about the record: {project_line}"
    );
    assert!(
        !project_line.contains("still carries") && !project_line.contains("next launch"),
        "the notice makes no claim that the record is still present: {project_line}"
    );
    let recent_session: Vec<&String> = warnings
        .iter()
        .filter(|line| line.contains(session_dest))
        .collect();
    assert_eq!(recent_session.len(), 1, "{warnings:?}");
    assert!(
        recent_session[0].contains("no project record was written"),
        "{}",
        recent_session[0]
    );
}

/// A record deleted between queueing and settlement is not claimed as present
/// by a failed-flush notice and is not recreated by settlement.
#[tokio::test]
async fn deleted_project_record_is_not_claimed_or_recreated_by_failed_flush() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let mut live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (observed, observer) = notice_observer(live.allowances());
    live.observe_for_tests(observer);

    let session_dest = "tcp://[203.0.113.40/32]:443";
    let project_dest = "tcp://[198.51.100.41/32]:443";
    queue_grant(
        &socket,
        session_dest,
        crate::allowances::AllowanceScope::Session,
    )
    .await;
    queue_grant(
        &socket,
        project_dest,
        crate::allowances::AllowanceScope::Project,
    )
    .await;
    assert_eq!(
        project_record_destinations(&session),
        vec![project_dest.to_owned()]
    );
    assert!(
        delete_project_record(&session, project_dest).await,
        "the queued project record is deleted before settlement"
    );
    assert!(project_record_destinations(&session).is_empty());

    let failing: crate::allowances::PolicyUpdater = Arc::new(|_policy| {
        Box::pin(async move { Err(microsandbox::MicrosandboxError::ControlStateChanged) })
    });
    let mut gate = live.arm_scheduled_attach_gate();
    live.schedule_allowance_attach_for_tests(failing);
    tokio::time::timeout(Duration::from_secs(5), gate.wait_started())
        .await
        .expect("the scheduled attach task reached the gate");
    gate.release();
    tokio::time::timeout(Duration::from_secs(5), gate.wait_completed())
        .await
        .expect("the failed flush completes");

    let submitted = observed.lock().unwrap().clone();
    assert_deleted_project_notice(&submitted, session_dest, project_dest);
    assert!(
        project_record_destinations(&session).is_empty(),
        "settlement did not recreate the deleted record"
    );
}

/// Teardown discard after a delete reports the same proven fact and does not
/// recreate the record.
#[tokio::test]
async fn deleted_project_record_is_not_claimed_or_recreated_by_teardown_discard() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let mut live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let (observed, observer) = notice_observer(live.allowances());
    live.observe_for_tests(observer);

    let session_dest = "tcp://[203.0.113.42/32]:443";
    let project_dest = "tcp://[198.51.100.43/32]:443";
    queue_grant(
        &socket,
        session_dest,
        crate::allowances::AllowanceScope::Session,
    )
    .await;
    queue_grant(
        &socket,
        project_dest,
        crate::allowances::AllowanceScope::Project,
    )
    .await;
    assert_eq!(
        project_record_destinations(&session),
        vec![project_dest.to_owned()]
    );
    assert!(
        delete_project_record(&session, project_dest).await,
        "the queued project record is deleted before teardown"
    );
    assert!(project_record_destinations(&session).is_empty());

    live.finish().await;

    let submitted = observed.lock().unwrap().clone();
    assert_deleted_project_notice(&submitted, session_dest, project_dest);
    assert!(
        project_record_destinations(&session).is_empty(),
        "teardown did not recreate the deleted record"
    );
}

// ---------------------------------------------------------------------------
// #874 checkpoint 4: RAII socket owner abandonment and unwind cleanup
// ---------------------------------------------------------------------------

fn has_published_socket(dir: &SessionsDir) -> bool {
    std::fs::read_dir(dir.path())
        .map(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.ends_with(".sock"))
            })
        })
        .unwrap_or(false)
}

/// Dropping a hidden bind, a published socket, or `Running` unlinks exactly the
/// path that stage owns; a panic inside a stage unwinds and unlinks too.
#[tokio::test]
async fn abandoned_hidden_bind_and_published_socket_are_unlinked() {
    let root = tempfile::tempdir().unwrap();
    let dir = SessionsDir::open_or_create(&root.path().join("ab12cd34ef56.sessions")).unwrap();

    let hidden_id = SessionId::parse("deadbeef").unwrap();
    let hidden = Hidden::bind(&dir, &hidden_id).unwrap();
    assert!(Hidden::tmp_path(&dir, &hidden_id).exists());
    drop(hidden);
    assert!(!Hidden::tmp_path(&dir, &hidden_id).exists());

    let published_id = SessionId::parse("feedface").unwrap();
    let published = Hidden::bind(&dir, &published_id)
        .unwrap()
        .publish()
        .unwrap();
    assert!(dir.socket_path(&published_id).exists());
    drop(published);
    assert!(!dir.socket_path(&published_id).exists());

    let running_id = SessionId::parse("0badcafe").unwrap();
    let published = Hidden::bind(&dir, &running_id).unwrap().publish().unwrap();
    let project_dir = root.path().join("project");
    std::fs::create_dir_all(&project_dir).unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(&project_dir).unwrap();
    let store = crate::allowances::StoreHandle::at_for_tests(&root.path().join("store"));
    let allowances = crate::allowances::LiveAllowances::new(
        &project,
        store,
        crate::network::plan_for_tests(&[], false).live_policy_plan(None),
        &[],
    );
    let running = published.into_running(
        LiveRefusals::new(session(true)),
        allowances,
        Arc::new(crate::effective_egress::EgressNarrowing::default()),
        None,
    );
    assert!(dir.socket_path(&running_id).exists());
    drop(running);
    assert!(!dir.socket_path(&running_id).exists());

    let unwind_id = SessionId::parse("cafed00d").unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let hidden = Hidden::bind(&dir, &unwind_id).unwrap();
        let _published = hidden.publish().unwrap();
        panic!("stage unwind");
    }));
    assert!(result.is_err(), "the injected panic unwinds");
    assert!(
        !dir.socket_path(&unwind_id).exists(),
        "the published path is unlinked on unwind"
    );
}

/// A panic inside the synchronous `start_with` read closure unwinds through the
/// published `SocketPath` guard and leaves no visible socket behind. This
/// proves pre-handoff unlink only; post-transfer image -> credentials -> socket
/// order is covered by the `prepare` drop-order tests.
#[tokio::test]
async fn pre_handoff_unwind_unlinks_published_socket() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ =
            LiveSession::start_with(&session, crate::ignores::DeclaredIgnores::default(), || {
                panic!("pre-handoff prepare unwind");
            });
    }));
    assert!(result.is_err(), "the prepare closure panic unwinds");
    let dir = SessionsDir::open_or_create(&session.sessions_dir()).unwrap();
    assert!(
        !has_published_socket(&dir),
        "no published socket survives the pre-handoff unwind"
    );
}

// ---------------------------------------------------------------------------
// #874 follow-up review 2: terminal mutation admission and wire compatibility
// ---------------------------------------------------------------------------

/// Finding 1 (queued): a project grant for an already-held queued entry pauses
/// after its store write; cancelling `finish` wins admission, so the entry stays
/// in the session table, no `QueuedForBoot`/`Applied` is reported, and the store
/// was written once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_leaves_queued_entry_unchanged_after_store_write() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store_writes) = start_live_with_store(&session);
    let destination = "tcp://[203.0.113.70/32]:443";
    let controller = Arc::clone(live.allowances());

    let queued = controller
        .grant(
            Some(destination),
            crate::allowances::AllowanceScope::Session,
            1_000,
        )
        .await;
    assert!(
        matches!(queued, crate::allowances::GrantResult::QueuedForBoot { .. }),
        "{queued:?}"
    );

    let mut gate = controller.arm_store_post_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(live.allowances());
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the project grant is paused after its store write");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused grant"
    );
    drop(finish);
    gate.release();
    let result = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert_eq!(
        result,
        crate::allowances::GrantResult::NextLaunch {
            destination: destination.to_owned(),
            recorded_ms: 1_000,
            reason: crate::allowances::NextLaunchReason::SessionEnding,
        },
        "the abandoned grant reports only its durable result"
    );
    let snapshot = controller.snapshot();
    assert_eq!(snapshot.session.len(), 1, "{snapshot:?}");
    assert_eq!(snapshot.session[0].destination.to_string(), destination);
    assert_eq!(snapshot.session[0].revision, None, "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
    assert_eq!(
        store_writes.record_writes_for_tests(),
        1,
        "one store write, no fallback rewrite"
    );
}

/// Finding 1 (confirmed): the same post-write admission check on the confirmed
/// retry branch leaves both tables unchanged and makes no updater call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_leaves_confirmed_entry_unchanged_after_store_write() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store_writes) = start_live_with_store(&session);
    let destination = "tcp://[203.0.113.71/32]:443";
    let controller = Arc::clone(live.allowances());
    let calls = Arc::new(AtomicUsize::new(0));
    controller.attach_updater(counting_updater(Arc::clone(&calls)));

    let applied = controller
        .grant(
            Some(destination),
            crate::allowances::AllowanceScope::Session,
            1_000,
        )
        .await;
    assert!(
        matches!(
            applied,
            crate::allowances::GrantResult::Applied { revision: 2, .. }
        ),
        "{applied:?}"
    );

    let mut gate = controller.arm_store_post_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(live.allowances());
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the confirmed-entry project grant is paused after its store write");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused grant"
    );
    drop(finish);
    gate.release();
    let result = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert!(
        matches!(
            result,
            crate::allowances::GrantResult::NextLaunch {
                reason: crate::allowances::NextLaunchReason::SessionEnding,
                ..
            }
        ),
        "the abandoned confirmed-entry grant reports only its durable result: {result:?}"
    );
    let snapshot = controller.snapshot();
    assert_eq!(snapshot.session.len(), 1, "{snapshot:?}");
    assert_eq!(snapshot.session[0].revision, Some(2), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(store_writes.record_writes_for_tests(), 1);
}

/// Finding 2: the pre-attach fresh project grant pauses after its only store
/// write; abandonment wins, a concurrent delete removes the record, and the
/// handler neither rewrites it nor changes the live tables.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_pre_attach_grant_does_not_rewrite_deleted_record() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store) = start_live_with_store(&session);
    let destination = "tcp://[203.0.113.72/32]:443";
    let controller = Arc::clone(live.allowances());

    let mut gate = controller.arm_store_post_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(live.allowances());
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the pre-attach project grant is paused after its store write");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused grant"
    );
    drop(finish);
    let project = crate::project::ProjectDir::from_path_for_tests(&session.project_dir).unwrap();
    let removed = crate::allowances::ProjectRecord::new(store.clone(), &project)
        .forget(&crate::egress_policy::Allowance::parse(destination).unwrap())
        .await
        .unwrap();
    assert!(removed, "the record was deleted before the handler resumed");
    gate.release();
    let result = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert!(
        matches!(
            result,
            crate::allowances::GrantResult::NextLaunch {
                reason: crate::allowances::NextLaunchReason::SessionEnding,
                ..
            }
        ),
        "{result:?}"
    );
    assert_eq!(
        store.record_writes_for_tests(),
        1,
        "the fallback reported the receipt instead of writing again"
    );
    assert!(
        project_record_destinations(&session).is_empty(),
        "the deleted record was not recreated"
    );
    let snapshot = controller.snapshot();
    assert!(snapshot.session.is_empty(), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
}

/// Finding 2 (live branch): a socket grant refused at dispatch admission writes
/// no record, while the authorized prompt answer still records once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_grant_dispatch_admission_separates_socket_refusal_from_prompt_recording() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store) = start_live_with_store(&session);
    let controller = Arc::clone(live.allowances());
    let calls = Arc::new(AtomicUsize::new(0));
    controller.attach_updater(counting_updater(Arc::clone(&calls)));
    let destination = "tcp://[203.0.113.73/32]:443";
    let refusals = live.refusals().expect("a session with a socket has a feed");

    let mut gate = controller.arm_grant_dispatch_admission_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(live.allowances());
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the live grant is paused before dispatch admission");
    controller.abandon_attachment();
    gate.release();
    let refused = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert_eq!(
        refused,
        crate::allowances::GrantResult::Refused {
            reason: crate::allowances::GrantRefusalReason::SessionEnding,
        },
        "a socket request with no admitted dispatch is refused without a record"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(store.record_writes_for_tests(), 0);
    assert!(project_record_destinations(&session).is_empty());

    // The authorized prompt answer on an abandoned session still records once.
    let mut refusal = record_now(443);
    let NetworkLogEvent::Refusal(event) = &mut refusal.event else {
        panic!("the helper builds a refusal");
    };
    event.site = microsandbox::logs::RefusalSite::TcpSyn;
    event.dst_ip = Some("203.0.113.74".parse().unwrap());
    let mut dirty = false;
    assert!(
        refusals
            .ingest(&refusal, &mut dirty, crate::refusal::feed::now_ms())
            .is_some()
    );
    let id = refusals.snapshot().entries[0].id.clone();
    let recorded = controller
        .grant_unless_answered(
            &refusals,
            &id,
            crate::allowances::AllowanceScope::Project,
            3_000,
        )
        .await;
    assert!(
        matches!(
            recorded,
            crate::allowances::PromptGrant::Reached(crate::allowances::GrantResult::NextLaunch {
                reason: crate::allowances::NextLaunchReason::SessionEnding,
                ..
            })
        ),
        "{recorded:?}"
    );
    assert_eq!(store.record_writes_for_tests(), 1);
    assert_eq!(
        project_record_destinations(&session),
        vec!["tcp://[203.0.113.74/32]:443".to_owned()]
    );
}

/// Finding 4: ordinary settlement sets `ending`, so a socket revoke of a
/// confirmed entry is refused while `finish` is paused in its final persist and
/// makes no updater call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_revoke_during_finish_persist_is_refused_without_updater_call() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let socket = socket_of(&session, &live);
    let calls = Arc::new(AtomicUsize::new(0));
    live.allowances()
        .attach_updater(counting_updater(Arc::clone(&calls)));
    let destination = "tcp://[203.0.113.75/32]:443";
    let applied = grant(
        &socket,
        Some(destination),
        crate::allowances::AllowanceScope::Session,
    )
    .await
    .expect("the grant answers");
    assert!(
        matches!(
            applied,
            crate::allowances::GrantResult::Applied { revision: 2, .. }
        ),
        "{applied:?}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let writer = live
        .persister
        .as_ref()
        .expect("a session with a socket persists")
        .handle();
    assert!(
        writer.hold_writer(crate::refusal::feed::FINAL_WAIT),
        "the writer parks instead of taking the final job"
    );
    let revoke = async {
        let refusals = live.refusals().expect("a session with a socket has a feed");
        let deadline = Instant::now() + Duration::from_secs(10);
        while refusals.snapshot().ended_ms.is_none() {
            assert!(
                Instant::now() < deadline,
                "the teardown never reached its record"
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let destination = crate::egress_policy::Allowance::parse(destination).unwrap();
        let socket = socket.clone();
        let answer = tokio::task::spawn_blocking(move || {
            crate::session_control::revoke_classified(
                &socket,
                &destination,
                crate::allowances::AllowanceScope::All,
            )
        })
        .await
        .expect("the classified revoke task completes");
        writer.release_writer();
        match answer {
            crate::session_control::RevokeAnswer::Outcome(result) => result,
            other => panic!("expected an outcome, got {other:?}"),
        }
    };
    let ((), result) = tokio::join!(live.finish(), revoke);
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "row:ending-ignored-by-socket-revoke the refused revoke made no updater call"
    );
    match result {
        crate::allowances::RevokeResult::Unconfirmed {
            destination: revoked,
            reason,
            ..
        } => {
            assert_eq!(revoked, destination);
            assert!(
                reason.line().contains("this session has ended"),
                "the wire reply decodes to an existing reason carrying the ending sentence: {reason:?}"
            );
        }
        other => panic!("expected an unconfirmed session-ending revoke, got {other:?}"),
    }
}

#[allow(dead_code)]
mod legacy {
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(tag = "reply", rename_all = "kebab-case")]
    pub(super) enum Reply {
        Grant { v: u32, result: GrantResult },
        Revoke { v: u32, result: RevokeResult },
    }

    #[derive(Debug, Deserialize)]
    pub(super) enum AllowanceScope {
        Session,
        Project,
        All,
    }

    #[derive(Debug, Deserialize)]
    pub(super) enum GrantResult {
        Applied {
            destination: String,
            revision: u64,
            recorded_ms: i64,
        },
        AppliedNotRecorded {
            destination: String,
            revision: u64,
            recorded_ms: i64,
            message: String,
        },
        NextLaunch {
            destination: String,
            recorded_ms: i64,
            reason: NextLaunchReason,
        },
        QueuedForBoot {
            destination: String,
            scope: AllowanceScope,
            recorded_ms: i64,
        },
        Refused {
            reason: GrantRefusalReason,
        },
    }

    #[derive(Debug, Deserialize)]
    pub(super) enum NextLaunchReason {
        RuntimeUnsupported,
        InterceptedPortsFixedAtLaunch,
    }

    #[derive(Debug, Deserialize)]
    pub(super) enum GrantRefusalReason {
        HostProxyInUse,
        InterceptedPortsFixedAtLaunch,
        NotAllowable { message: String },
        RuntimeFailed { message: String },
        Store { message: String },
        Full { limit: usize },
        SessionEnding,
    }

    #[derive(Debug, Deserialize)]
    pub(super) enum RevokeResult {
        Revoked {
            destination: String,
            scope: AllowanceScope,
            revision: Option<u64>,
            still_effective: bool,
        },
        NotInSession {
            destination: String,
            scope: AllowanceScope,
            revision: Option<u64>,
            still_effective: bool,
        },
        Unconfirmed {
            destination: String,
            scope: AllowanceScope,
            reason: UnconfirmedReason,
        },
    }

    #[derive(Debug, Deserialize)]
    pub(super) enum UnconfirmedReason {
        RuntimeUnsupported { message: String },
        SandboxStarting,
        RuntimeFailed { message: String },
        PolicyNotDerivable { clause: String },
        BootPending,
    }
}

/// Finding 5: SessionEnding terminal mutation responses are serialized only in
/// shapes the base closed decoder accepts, across every existing mutation
/// version.
#[tokio::test]
async fn session_ending_mutation_replies_decode_with_legacy_closed_enums() {
    let harness = Harness::new().await;
    let submit: crate::allowances::AllowanceNoticeSubmitter = Arc::new(|_: &str| {});
    harness.allowances.end_mutations_and_settle(&submit).await;
    let destination = "tcp://[203.0.113.76/32]:443";
    for version in 2..=4u32 {
        // Socket grant after ending returns the existing SessionEnding refusal.
        let grant_request = Request {
            v: version,
            op: "grant".to_owned(),
            destination: Some(destination.to_owned()),
            scope: Some("project".to_owned()),
        };
        let grant_reply =
            super::mutations::handle_request(version, &grant_request, &harness.allowances).await;
        let line = String::from_utf8(grant_reply.encode()).unwrap();
        let decoded: legacy::Reply = serde_json::from_str(&line).unwrap_or_else(|error| {
            panic!("v{version} grant reply not legacy-decodable: {line}: {error}")
        });
        assert!(
            matches!(
                decoded,
                legacy::Reply::Grant {
                    v,
                    result: legacy::GrantResult::Refused {
                        reason: legacy::GrantRefusalReason::SessionEnding
                    }
                } if v == version
            ),
            "{line}"
        );

        // Socket revoke after ending carries the existing RuntimeFailed reason.
        let revoke_request = Request {
            v: version,
            op: "revoke".to_owned(),
            destination: Some(destination.to_owned()),
            scope: Some("all".to_owned()),
        };
        let revoke_reply =
            super::mutations::handle_request(version, &revoke_request, &harness.allowances).await;
        let line = String::from_utf8(revoke_reply.encode()).unwrap();
        let decoded: legacy::Reply = serde_json::from_str(&line).unwrap_or_else(|error| {
            panic!(
                "row:review3-revoke-handler-omits-wire-mapping v{version} revoke reply not legacy-decodable: {line}: {error}"
            )
        });
        assert!(
            matches!(
                decoded,
                legacy::Reply::Revoke {
                    v,
                    result: legacy::RevokeResult::Unconfirmed {
                        reason: legacy::UnconfirmedReason::RuntimeFailed { message },
                        ..
                    }
                } if v == version && message.contains("this session has ended")
            ),
            "{line}"
        );
    }
    harness.shutdown().await;
}

/// Finding 3: a paused post-write project grant that abandonment turns into a
/// receipt is driven through the real mutation handler; its wire reply is
/// legacy-decodable, so removing the handler's mapping call fails this test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_write_project_grant_reply_decodes_with_legacy_closed_enums() {
    let destination = "tcp://[203.0.113.77/32]:443";
    for version in 2..=4u32 {
        let harness = Harness::new().await;
        let mut gate = harness.allowances.arm_store_post_write_gate_for_tests();
        let request = Request {
            v: version,
            op: "grant".to_owned(),
            destination: Some(destination.to_owned()),
            scope: Some("project".to_owned()),
        };
        let allowances = Arc::clone(&harness.allowances);
        let handling = tokio::spawn(async move {
            super::mutations::handle_request(version, &request, &allowances).await
        });
        tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
            .await
            .expect("the project grant is paused after its store write");
        harness.allowances.abandon_attachment();
        gate.release();
        let reply = tokio::time::timeout(Duration::from_secs(5), handling)
            .await
            .expect("the handled grant completes")
            .unwrap();
        let line = String::from_utf8(reply.encode()).unwrap();
        let decoded: legacy::Reply = serde_json::from_str(&line).unwrap_or_else(|error| {
            panic!(
                "v{version} post-write project grant reply not legacy-decodable: {line}: {error}"
            )
        });
        assert!(
            matches!(
                decoded,
                legacy::Reply::Grant {
                    v,
                    result: legacy::GrantResult::Refused {
                        reason: legacy::GrantRefusalReason::SessionEnding
                    }
                } if v == version
            ),
            "{line}"
        );
        harness.shutdown().await;
    }
}

/// Finding 1: a socket project grant parked at the pre-write admission gate is
/// refused without a store write when cancelling `finish` wins abandonment; an
/// authorized prompt answer parked at the same gate records once for the next
/// launch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_pre_write_gate_refuses_socket_write_and_allows_one_authorized_record() {
    // Socket request: no write is admitted when abandonment wins first.
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store) = start_live_with_store(&session);
    let controller = Arc::clone(live.allowances());
    let destination = "tcp://[203.0.113.80/32]:443";
    let mut gate = controller.arm_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(&controller);
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the socket project grant is paused before its store write");
    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused grant"
    );
    drop(finish);
    gate.release();
    let refused = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert_eq!(
        refused,
        crate::allowances::GrantResult::Refused {
            reason: crate::allowances::GrantRefusalReason::SessionEnding,
        },
        "the socket request loses write admission to abandonment"
    );
    assert_eq!(
        store.record_writes_for_tests(),
        0,
        "the refused socket request wrote no project record"
    );
    assert!(project_record_destinations(&session).is_empty());
    let snapshot = controller.snapshot();
    assert!(snapshot.session.is_empty(), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");

    // Authorized prompt answer: same pre-write gate schedule, one record.
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store) = start_live_with_store(&session);
    let refusals = live.refusals().expect("a session with a socket has a feed");
    let controller = Arc::clone(live.allowances());
    let mut refusal = record_now(443);
    let NetworkLogEvent::Refusal(event) = &mut refusal.event else {
        panic!("the helper builds a refusal");
    };
    event.site = microsandbox::logs::RefusalSite::TcpSyn;
    event.dst_ip = Some("203.0.113.81".parse().unwrap());
    let mut dirty = false;
    assert!(
        refusals
            .ingest(&refusal, &mut dirty, crate::refusal::feed::now_ms())
            .is_some()
    );
    let id = refusals.snapshot().entries[0].id.clone();
    let mut gate = controller.arm_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(&controller);
        let refusals = Arc::clone(&refusals);
        let id = id.clone();
        async move {
            controller
                .grant_unless_answered(
                    &refusals,
                    &id,
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the authorized prompt grant is paused before its store write");
    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the authorized grant"
    );
    drop(finish);
    gate.release();
    let recorded = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the prompt grant completes")
        .unwrap();
    assert!(
        matches!(
            recorded,
            crate::allowances::PromptGrant::Reached(crate::allowances::GrantResult::NextLaunch {
                reason: crate::allowances::NextLaunchReason::SessionEnding,
                ..
            })
        ),
        "{recorded:?}"
    );
    assert_eq!(
        store.record_writes_for_tests(),
        1,
        "the authorized project answer wrote exactly one project record"
    );
    assert_eq!(
        project_record_destinations(&session),
        vec!["tcp://[203.0.113.81/32]:443".to_owned()]
    );
    let snapshot = controller.snapshot();
    assert!(snapshot.session.is_empty(), "{snapshot:?}");
    assert!(snapshot.project.is_empty(), "{snapshot:?}");
}

/// Finding 2: a fresh live project grant commits its confirmed session entry
/// before the store write; abandonment denies only the later promotion and
/// reports the receipt as next-launch only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_denies_fresh_live_project_promotion_after_store_write() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store) = start_live_with_store(&session);
    let controller = Arc::clone(live.allowances());
    let calls = Arc::new(AtomicUsize::new(0));
    controller.attach_updater(counting_updater(Arc::clone(&calls)));
    let destination = "tcp://[203.0.113.82/32]:443";

    let mut gate = controller.arm_store_post_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(&controller);
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the fresh live project grant is paused after its store write");
    let before = controller.snapshot();
    assert_eq!(before.session.len(), 1, "{before:?}");
    assert_eq!(before.session[0].revision, Some(2), "{before:?}");
    assert!(before.project.is_empty(), "{before:?}");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused grant"
    );
    drop(finish);
    gate.release();
    let result = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert!(
        matches!(
            result,
            crate::allowances::GrantResult::NextLaunch {
                recorded_ms: 2_000,
                reason: crate::allowances::NextLaunchReason::SessionEnding,
                ..
            }
        ),
        "the denied promotion reports the original receipt as next-launch only: {result:?}"
    );
    assert_eq!(
        controller.snapshot(),
        before,
        "the denied promotion preserved the pre-completion live tables"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(store.record_writes_for_tests(), 1);
    assert_eq!(
        project_record_destinations(&session),
        vec![destination.to_owned()]
    );
}

/// Finding 2: a fresh live project grant whose store write fails does not mark
/// the confirmed session entry as not recorded when abandonment wins before
/// that metadata change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_preserves_fresh_live_entry_on_store_failure_after_abandonment() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store) = start_live_with_store(&session);
    let controller = Arc::clone(live.allowances());
    let calls = Arc::new(AtomicUsize::new(0));
    controller.attach_updater(counting_updater(Arc::clone(&calls)));
    let destination = "tcp://[203.0.113.83/32]:443";
    std::fs::write(project_store_dir(&session), b"not a directory").unwrap();

    let mut gate = controller.arm_store_post_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(&controller);
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the failed fresh live store write is paused before metadata changes");
    let before = controller.snapshot();
    assert_eq!(before.session.len(), 1, "{before:?}");
    assert_eq!(before.session[0].revision, Some(2), "{before:?}");
    assert!(before.session[0].not_recorded_error.is_none(), "{before:?}");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused grant"
    );
    drop(finish);
    gate.release();
    let result = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert!(
        matches!(
            &result,
            crate::allowances::GrantResult::AppliedNotRecorded {
                revision: 2,
                recorded_ms: 2_000,
                message,
                ..
            } if !message.is_empty()
        ),
        "the abandoned store failure still reports the confirmed revision and store error: {result:?}"
    );
    assert_eq!(
        controller.snapshot(),
        before,
        "the abandoned failed grant preserved the pre-completion entry"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(store.record_writes_for_tests(), 1);
}

/// Finding 2: a failed duplicate project retry reports the store failure
/// without changing the already-confirmed session entry when abandonment won.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_finish_preserves_duplicate_retry_entry_on_store_failure_after_abandonment() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let (live, store) = start_live_with_store(&session);
    let controller = Arc::clone(live.allowances());
    let calls = Arc::new(AtomicUsize::new(0));
    controller.attach_updater(counting_updater(Arc::clone(&calls)));
    let destination = "tcp://[203.0.113.84/32]:443";
    let applied = controller
        .grant(
            Some(destination),
            crate::allowances::AllowanceScope::Session,
            1_000,
        )
        .await;
    assert!(
        matches!(
            applied,
            crate::allowances::GrantResult::Applied { revision: 2, .. }
        ),
        "{applied:?}"
    );
    std::fs::write(project_store_dir(&session), b"not a directory").unwrap();

    let mut gate = controller.arm_store_post_write_gate_for_tests();
    let granting = tokio::spawn({
        let controller = Arc::clone(&controller);
        async move {
            controller
                .grant(
                    Some(destination),
                    crate::allowances::AllowanceScope::Project,
                    2_000,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("the failed duplicate retry is paused before metadata changes");
    let before = controller.snapshot();
    assert_eq!(before.session.len(), 1, "{before:?}");
    assert_eq!(before.session[0].revision, Some(2), "{before:?}");
    assert!(before.session[0].not_recorded_error.is_none(), "{before:?}");

    let mut finish = Box::pin(live.finish());
    assert!(
        futures::poll!(finish.as_mut()).is_pending(),
        "finish waits on op_lock held by the paused grant"
    );
    drop(finish);
    gate.release();
    let result = tokio::time::timeout(Duration::from_secs(5), granting)
        .await
        .expect("the grant completes")
        .unwrap();
    assert!(
        matches!(
            result,
            crate::allowances::GrantResult::Refused {
                reason: crate::allowances::GrantRefusalReason::Store { .. }
            }
        ),
        "the failed duplicate retry reported the store failure: {result:?}"
    );
    assert_eq!(
        controller.snapshot(),
        before,
        "the abandoned failed retry preserved the pre-completion entry"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(store.record_writes_for_tests(), 1);
}

#[tokio::test]
async fn a_normal_no_ignore_launch_emits_no_incomplete_notice() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let refusals = live.refusals().expect("the normal launch has a live feed");
    let mut dirty = false;
    let mut refusal = record(1, 443);
    refusal.t = chrono::DateTime::from_timestamp_millis(feed::now_ms() + 1_000).unwrap();
    assert!(
        refusals
            .ingest(&refusal, &mut dirty, feed::now_ms())
            .is_some()
    );
    let _ = refusals.snapshot();
    let _ = refusals.snapshot_typed();
    let (_read, _reader) = refusals.subscribe_announcements(
        crate::refusal::announcement::Surface::Desktop,
        crate::refusal::announcement::Start::First,
    );
    assert!(
        refusals.notice_sink().queued().is_none(),
        "a normal no-ignore launch/listing emits no incomplete notice"
    );
    live.finish().await;
    assert!(
        refusals.notice_sink().queued().is_none(),
        "normal teardown emits no incomplete notice"
    );
}

/// T6: a normal no-ignore launch that never activates emits no typed
/// incomplete notice; its hint fires once and remains an ordinary refusal hint.
#[tokio::test]
async fn hint_normal_no_ignore_launch_never_notice() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live(&session).await;
    let refusals = live.refusals().expect("normal live feed");
    let (hint, lines) = crate::refusal::feed::Hint::capture_with_gate(refusals.hint_gate());
    let hint = Arc::new(hint);
    let mut dirty = false;
    let mut refusal = record(1, 443);
    refusal.t = chrono::DateTime::from_timestamp_millis(feed::now_ms() + 2_000).unwrap();
    let outcome = refusals
        .ingest(&refusal, &mut dirty, feed::now_ms())
        .expect("the refusal is announced");
    let crate::refusal::feed::IngestOutcome::Announced(ticket) = outcome else {
        panic!("expected an announced hint ticket");
    };
    hint.fire_ticket(ticket);
    assert_eq!(
        lines.lock().unwrap().len(),
        1,
        "the ordinary hint fires once"
    );
    assert!(matches!(
        refusals.hint_state(|g| g.phase.clone()),
        crate::refusal::announcement::HintPhase::Committed(1)
    ));
    assert!(!refusals.projection_active_for_test());
    let _ = refusals.snapshot();
    let _ = refusals.snapshot_typed();
    let (_read, _reader) = refusals.subscribe_announcements(
        crate::refusal::announcement::Surface::Desktop,
        crate::refusal::announcement::Start::First,
    );
    assert!(
        refusals.notice_sink().queued().is_none(),
        "no activation/overflow notice on a normal no-ignore launch"
    );
    live.finish().await;
    assert!(
        refusals.notice_sink().queued().is_none(),
        "normal teardown emits no incomplete notice"
    );
}

// ---------------------------------------------------------------------------
// T8: actual capture-to-Finish gap (persistence held, normal Driver loop)
// ---------------------------------------------------------------------------

mod final_gap_helper {
    use futures::future::BoxFuture;
    use std::io;
    use std::time::Duration;
    use tokio::sync::mpsc;

    #[allow(dead_code)]
    pub(crate) struct GapHelper {
        pub(crate) commands: mpsc::UnboundedReceiver<crate::notify::helper::HelperCommand>,
        pub(crate) events: Option<mpsc::UnboundedSender<crate::notify::helper::HelperEvent>>,
        pub(crate) closed: mpsc::UnboundedReceiver<()>,
        pub(crate) killed: mpsc::UnboundedReceiver<()>,
    }

    impl GapHelper {
        pub(crate) async fn next_command(&mut self) -> crate::notify::helper::HelperCommand {
            tokio::time::timeout(Duration::from_secs(60), self.commands.recv())
                .await
                .expect("the driver writes a command")
                .expect("the helper keeps stdin")
        }

        pub(crate) fn send(&mut self, event: crate::notify::helper::HelperEvent) {
            self.events
                .as_ref()
                .expect("helper alive")
                .send(event)
                .expect("driver reads");
        }
    }

    struct Backend {
        commands: mpsc::UnboundedSender<crate::notify::helper::HelperCommand>,
        events: mpsc::UnboundedReceiver<crate::notify::helper::HelperEvent>,
        closed: mpsc::UnboundedSender<()>,
        killed: mpsc::UnboundedSender<()>,
    }

    impl crate::notify::helper::HelperBackend for Backend {
        fn write<'a>(
            &'a mut self,
            command: &'a crate::notify::helper::HelperCommand,
        ) -> BoxFuture<'a, io::Result<()>> {
            Box::pin(async move {
                self.commands
                    .send(command.clone())
                    .map_err(|_| io::Error::other("test dropped helper"))
            })
        }

        fn read(
            &mut self,
        ) -> BoxFuture<'_, io::Result<Option<crate::notify::helper::HelperEvent>>> {
            Box::pin(async move { Ok(self.events.recv().await) })
        }

        fn close_stdin(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                let _ = self.closed.send(());
            })
        }

        fn terminate(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                let _ = self.killed.send(());
            })
        }
    }

    pub(crate) struct GapSpawner {
        pub(crate) spawned: mpsc::UnboundedSender<GapHelper>,
    }

    impl crate::notify::helper::HelperSpawner for GapSpawner {
        fn spawn(
            &self,
        ) -> BoxFuture<'static, io::Result<Box<dyn crate::notify::helper::HelperBackend>>> {
            let (commands, command_rx) = mpsc::unbounded_channel();
            let (event_tx, events) = mpsc::unbounded_channel();
            let (closed, closed_rx) = mpsc::unbounded_channel();
            let (killed, killed_rx) = mpsc::unbounded_channel();
            let helper = GapHelper {
                commands: command_rx,
                events: Some(event_tx),
                closed: closed_rx,
                killed: killed_rx,
            };
            let spawned = self.spawned.clone();
            Box::pin(async move {
                let _ = spawned.send(helper);
                Ok(Box::new(Backend {
                    commands,
                    events,
                    closed,
                    killed,
                })
                    as Box<dyn crate::notify::helper::HelperBackend>)
            })
        }
    }
}

fn final_gap_named_record(
    name: &str,
    source: microsandbox::logs::NameSource,
    site: microsandbox::logs::RefusalSite,
    ip: &str,
    revision: u64,
) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(
            crate::refusal::feed::now_ms() + 1_000 + revision as i64 * 1000,
        )
        .unwrap(),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site,
            layer: microsandbox::logs::RefusalLayer::Tenant,
            protocol: Protocol::Tcp,
            dst_ip: Some(ip.parse().unwrap()),
            dst_port: Some(443),
            name: Some(name.to_owned()),
            name_source: source,
            revision,
            credential: None,
            location: None,
            reason: None,
        }),
    }
}

async fn start_live_ignoring(session: &ProjectSession, pairs: &[(&str, &str)]) -> LiveSession {
    let project = crate::project::ProjectDir::from_path_for_tests(&session.project_dir)
        .expect("a captured project");
    let store =
        crate::allowances::StoreHandle::at_for_tests(&session.project_dir.join("allowances-store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    LiveSession::start(
        session,
        LiveSetup {
            project: &project,
            store,
            plan,
            ignores: crate::ignores::DeclaredIgnores::for_tests(pairs),
            adopted: &[],
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    )
}

/// T8: inside the real `LiveSession::finish` capture-to-Finish gap (persistence
/// parked by the writer hold, close/finish_notifier not yet reached) the normal
/// Driver loop consumes X's ack, leaving surviving B owed and posted once, not
/// duplicated at final.
#[tokio::test(start_paused = true)]
async fn final_capture_to_finish_gap_ack_of_x_keeps_b_owed_not_duplicated() {
    use crate::notify::helper::{DriverInputs, HelperCommand, HelperEvent, PROTOCOL_VERSION};
    use crate::notify::{NotifierHandle, PromptMode};
    use std::sync::Arc as StdArc;
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live = start_live_ignoring(&session, &[("a.example", "agy"), ("b.example", "agy")]).await;
    let refusals = live.refusals().expect("live feed");
    let (spawned_tx, mut spawned_rx) = tokio::sync::mpsc::unbounded_channel();
    let click = crate::notify::helper::ClickUserInfo {
        session: SID.to_owned(),
        project: "/Users/me/proj".to_owned(),
        state_dir: "/Users/me/.local/state/agent-vm".to_owned(),
        terminal: "terminal".to_owned(),
    };
    let notifier = NotifierHandle::start_with_spawner(
        DriverInputs {
            refusals: StdArc::clone(&refusals),
            allowances: StdArc::clone(&live.allowances),
            notifications_off: StdArc::clone(&live.notifications_off),
            meta: crate::notify::SessionMeta {
                project_hash: session.project_hash.clone(),
                project_name: "demo".to_owned(),
                session_id: SessionId::parse(SID).unwrap(),
            },
            mode: PromptMode::Immediate,
            click,
            before_commit: None,
            control: None,
        },
        Box::new(final_gap_helper::GapSpawner {
            spawned: spawned_tx,
        }),
    );
    *super::lock(&live.notifier) = Some(notifier);
    let mut dirty = false;
    let mut ingest = |record: &NetworkLogRecord| {
        assert!(
            refusals
                .ingest(record, &mut dirty, crate::refusal::feed::now_ms())
                .is_some()
        );
    };
    // X = A's mixed row (ignored SNI + HTTP); B arrives after X is sent.
    ingest(&final_gap_named_record(
        "a.example",
        microsandbox::logs::NameSource::Sni,
        microsandbox::logs::RefusalSite::TlsSni,
        "203.0.113.10",
        1,
    ));
    ingest(&final_gap_named_record(
        "a.example",
        microsandbox::logs::NameSource::HttpHost,
        microsandbox::logs::RefusalSite::HttpAuthority,
        "203.0.113.20",
        2,
    ));
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let mut helper = spawned_rx.recv().await.expect("first helper spawns");
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    let (first_seq, banner_id) = match &first {
        HelperCommand::Post { seq, id, .. } => (*seq, id.clone()),
        _ => unreachable!(),
    };
    // B arrives while X is in flight (one op at a time leaves B owed).
    ingest(&final_gap_named_record(
        "b.example",
        microsandbox::logs::NameSource::Sni,
        microsandbox::logs::RefusalSite::TlsSni,
        "203.0.113.30",
        1,
    ));
    ingest(&final_gap_named_record(
        "b.example",
        microsandbox::logs::NameSource::HttpHost,
        microsandbox::logs::RefusalSite::HttpAuthority,
        "203.0.113.40",
        2,
    ));
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    // Park the persister writer: `finish` freezes at ended, offers the final job
    // and waits; close_socket/finish_notifier have NOT run, Driver loop still pumps.
    let writer = live.persister.as_ref().expect("persister").handle();
    assert!(writer.hold_writer(crate::refusal::feed::FINAL_WAIT));
    let finish = live.finish();
    let gap = async {
        for _ in 0..1024 {
            if writer.final_offered() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            writer.final_offered(),
            "ended capture offered the final job"
        );
        // Ack X in the gap; normal Driver loop consumes it and posts B once.
        helper.send(HelperEvent::Posted {
            v: PROTOCOL_VERSION,
            seq: first_seq,
            id: banner_id.clone(),
            ok: true,
            denied: false,
            error: String::new(),
        });
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        // The normal loop consumed X's ack in the gap; B is still owed (one op
        // at a time / flood interval) and has not been posted yet.
        assert!(
            helper.commands.try_recv().is_err(),
            "B stays owed in the gap until final composes it once"
        );
        writer.release_writer();
        let second = helper.next_command().await;
        let HelperCommand::Post { seq, title, .. } = &second else {
            panic!("B posted at final, got {second:?}");
        };
        assert!(
            title.contains("b.example"),
            "surviving B posted once: {title}"
        );
        assert!(
            !title.contains("a.example"),
            "acked X not re-posted: {title}"
        );
        let second_seq = *seq;
        helper.send(HelperEvent::Posted {
            v: PROTOCOL_VERSION,
            seq: second_seq,
            id: banner_id.clone(),
            ok: true,
            denied: false,
            error: String::new(),
        });
        let quit = helper.next_command().await;
        assert!(
            matches!(quit, HelperCommand::Quit { .. }),
            "no duplicate final Post after gap ack: {quit:?}"
        );
        assert!(helper.commands.try_recv().is_err(), "no command after Quit");
    };
    tokio::join!(finish, gap);
}

// ---------------------------------------------------------------------------
// #916: protocol v5 session ignore/unignore and retry identity
// ---------------------------------------------------------------------------

fn s_rid(seed: u8) -> crate::ignores::RecordId {
    crate::ignores::RecordId::parse(&format!("{seed:02x}").repeat(16)).unwrap()
}

fn s_name(name: &str) -> crate::ignores::IgnoredName {
    crate::ignores::IgnoredName::parse(name).unwrap()
}

fn s_row_id(harness: &Harness, name: &str) -> String {
    harness
        .live
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains(name))
        .expect("the refusal row exists")
        .id
        .clone()
}

async fn s_harness_with_refusal(name: &str) -> (Harness, String, crate::refusal::RefusalId) {
    let harness = Harness::new().await;
    let mut dirty = false;
    assert!(
        harness
            .live
            .ingest(
                &crate::refusal::tests::sni(1, name, 443),
                &mut dirty,
                BASE_MS
            )
            .is_some()
    );
    let id = s_row_id(&harness, name);
    let refusal_id = crate::refusal::RefusalId::parse(&id).unwrap();
    (harness, id, refusal_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s1_v5_ignore_and_unignore_round_trip_under_live_lock() {
    use crate::ignores::{SessionIgnoreResult as IR, SessionUnignoreResult as UR};
    use crate::session_control::{
        SessionIgnoreAnswer as IA, SessionUnignoreAnswer as UA, ignore_destination,
        unignore_destination,
    };
    let (harness, _id, refusal_id) = s_harness_with_refusal("s1.example").await;
    let name = s_name("s1.example");
    let r1 = s_rid(1);
    let first = ignore_destination(&harness.socket, &refusal_id, &name, &r1).unwrap();
    match first {
        IA::Reached(IR::Applied {
            destination,
            record_id,
            generation,
        }) => {
            assert_eq!(destination, "s1.example");
            assert_eq!(record_id, r1.as_str());
            assert_eq!(generation, 1);
        }
        other => panic!("expected Applied, got {other:?}"),
    }
    let again = ignore_destination(&harness.socket, &refusal_id, &name, &r1).unwrap();
    assert!(matches!(
        again,
        IA::Reached(IR::AlreadyApplied { generation: 1, .. })
    ));
    let u1 = s_rid(2);
    let removed = unignore_destination(&harness.socket, &name, &u1).unwrap();
    assert!(matches!(
        removed,
        UA::Reached(UR::Removed {
            ref removed_record_id,
            generation: 2,
            ..
        }) if removed_record_id == r1.as_str()
    ));
    let retry = unignore_destination(&harness.socket, &name, &u1).unwrap();
    assert!(matches!(
        retry,
        UA::Reached(UR::AlreadyRemoved { generation: 2, .. })
    ));
    let r2 = s_rid(3);
    let readd = ignore_destination(&harness.socket, &refusal_id, &name, &r2).unwrap();
    assert!(matches!(
        readd,
        IA::Reached(IR::Applied {
            ref record_id,
            generation: 3,
            ..
        }) if record_id == r2.as_str()
    ));
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_v5_multi_cycle_retry_old_ids_never_acknowledge_newer_fence() {
    use crate::ignores::{SessionIgnoreResult as IR, SessionUnignoreResult as UR};
    use crate::session_control::{
        SessionIgnoreAnswer as IA, SessionUnignoreAnswer as UA, ignore_destination,
        unignore_destination,
    };
    let (harness, _id, refusal_id) = s_harness_with_refusal("s2.example").await;
    let name = s_name("s2.example");
    let (r1, u1, r2, u2, r3) = (s_rid(1), s_rid(2), s_rid(3), s_rid(4), s_rid(5));
    for (record, removal) in [(&r1, Some(&u1)), (&r2, Some(&u2)), (&r3, None)] {
        let answer = ignore_destination(&harness.socket, &refusal_id, &name, record).unwrap();
        assert!(matches!(answer, IA::Reached(IR::Applied { .. })));
        if let Some(removal) = removal {
            let answer = unignore_destination(&harness.socket, &name, removal).unwrap();
            assert!(matches!(answer, UA::Reached(UR::Removed { .. })));
        }
    }
    let old_remove = unignore_destination(&harness.socket, &name, &u1).unwrap();
    assert!(matches!(old_remove, UA::Reached(UR::Superseded { .. })));
    let old_add = ignore_destination(&harness.socket, &refusal_id, &name, &r1).unwrap();
    assert!(matches!(old_add, IA::Reached(IR::Superseded { .. })));
    let old_remove2 = unignore_destination(&harness.socket, &name, &u2).unwrap();
    assert!(matches!(old_remove2, UA::Reached(UR::Superseded { .. })));
    let current_retry = ignore_destination(&harness.socket, &refusal_id, &name, &r3).unwrap();
    assert!(matches!(
        current_retry,
        IA::Reached(IR::AlreadyApplied { .. })
    ));
    // U == active mark's record id is Superseded and keeps the active mark.
    let remove_active_id = unignore_destination(&harness.socket, &name, &r3).unwrap();
    assert!(matches!(
        remove_active_id,
        UA::Reached(UR::Superseded { .. })
    ));
    let fresh_on_active =
        ignore_destination(&harness.socket, &refusal_id, &name, &s_rid(9)).unwrap();
    assert!(matches!(
        fresh_on_active,
        IA::Reached(IR::AlreadyPresent { ref record_id, .. }) if record_id == r3.as_str()
    ));
    assert!(
        harness
            .live
            .with_session(|session| session.session_ignores().active_record(&name).cloned())
            == Some(r3.clone())
    );
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_v5_strict_requests_and_v4_rejection() {
    let (harness, _id, refusal_id) = s_harness_with_refusal("s3.example").await;
    let mut client = Client::connect(&harness.socket).await;
    // v4 cannot reach v5 session ignore.
    client
        .send(&format!(
            "{{\"v\":4,\"op\":\"ignore\",\"id\":\"{}\",\"destination\":\"s3.example\",\"record_id\":\"{}\"}}",
            refusal_id.as_str(),
            s_rid(1).as_str()
        ))
        .await;
    assert!(matches!(
        client.reply().await,
        Reply::Error { code, .. } if code == "bad-request"
    ));
    drop(client);
    // v5 rejects unknown fields, bad destination spelling, bad record id, bad id.
    for line in [
        format!(
            "{{\"v\":5,\"op\":\"ignore\",\"id\":\"{}\",\"destination\":\"s3.example\",\"record_id\":\"{}\",\"extra\":1}}",
            refusal_id.as_str(),
            s_rid(1).as_str()
        ),
        format!(
            "{{\"v\":5,\"op\":\"ignore\",\"id\":\"{}\",\"destination\":\"S3.example\",\"record_id\":\"{}\"}}",
            refusal_id.as_str(),
            s_rid(1).as_str()
        ),
        format!(
            "{{\"v\":5,\"op\":\"ignore\",\"id\":\"{}\",\"destination\":\"s3.example\",\"record_id\":\"abcd\"}}",
            refusal_id.as_str()
        ),
        "{\"v\":5,\"op\":\"ignore\",\"id\":\"nothex\",\"destination\":\"s3.example\",\"record_id\":\"01010101010101010101010101010101\"}".to_owned(),
    ] {
        let mut client = Client::connect(&harness.socket).await;
        client.send(&line).await;
        match client.reply().await {
            Reply::Error { v, code, .. } => {
                assert_eq!(code, "bad-request");
                assert_eq!(v, 5);
            }
            other => panic!("expected bad-request v5, got {other:?}"),
        }
    }
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_v4_ignores_page_stays_tool_only_and_v5_lists_session_source() {
    use crate::ignores::{AdoptedIgnore, IgnoredName, WireSource};
    let declared = crate::ignores::DeclaredIgnores::for_tests(&[("s4.example", "build")]);
    let harness = Harness::with_ignores(declared).await;
    let mut dirty = false;
    assert!(
        harness
            .live
            .ingest(
                &crate::refusal::tests::sni(1, "s4.example", 443),
                &mut dirty,
                BASE_MS
            )
            .is_some()
    );
    let id = s_row_id(&harness, "s4.example");
    let refusal_id = crate::refusal::RefusalId::parse(&id).unwrap();
    let name = s_name("s4.example");
    // Declared name: ignore reports Declared and leaves the session table empty;
    // apply a session mark on a second, undeclared row for the v5 session source.
    let declared_answer =
        crate::session_control::ignore_destination(&harness.socket, &refusal_id, &name, &s_rid(1))
            .unwrap();
    assert!(matches!(
        declared_answer,
        crate::session_control::SessionIgnoreAnswer::Reached(
            crate::ignores::SessionIgnoreResult::Declared { .. }
        )
    ));
    assert!(
        harness
            .live
            .ingest(
                &crate::refusal::tests::sni(2, "sess.example", 443),
                &mut dirty,
                BASE_MS + 1000
            )
            .is_some()
    );
    let session_id = s_row_id(&harness, "sess.example");
    let session_refusal = crate::refusal::RefusalId::parse(&session_id).unwrap();
    let applied = crate::session_control::ignore_destination(
        &harness.socket,
        &session_refusal,
        &s_name("sess.example"),
        &s_rid(2),
    )
    .unwrap();
    assert!(matches!(
        applied,
        crate::session_control::SessionIgnoreAnswer::Reached(
            crate::ignores::SessionIgnoreResult::Applied { .. }
        )
    ));
    let session = SessionId::parse(SID).unwrap();
    // Raw v4 page: tool-only, byte-identical contract shape.
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":4,\"op\":\"ignores\"}").await;
    let Reply::Ignores { v, page } = client.reply().await else {
        panic!("expected v4 ignores page");
    };
    assert_eq!(v, 4);
    assert_eq!(page.generation, 0);
    assert!(page.capabilities.is_empty());
    let (rows, more): (Vec<AdoptedIgnore>, bool) =
        page.checked(&session, None, 4).expect("v4 page accepted");
    assert!(!more);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].sources(),
        &[WireSource::Tool {
            label: "build".to_owned(),
            clipped: false
        }]
    );
    // v5 page carries the session source (and the tool-only declared row).
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":5,\"op\":\"ignores\"}").await;
    let Reply::Ignores { v, page } = client.reply().await else {
        panic!("expected v5 ignores page");
    };
    assert_eq!(v, 5);
    let (rows, _) = page.checked(&session, None, 5).expect("v5 page accepted");
    let names: Vec<&str> = rows.iter().map(|row| row.name().as_str()).collect();
    assert_eq!(names, vec!["s4.example", "sess.example"]);
    assert_eq!(
        rows[1].sources(),
        &[WireSource::Session {
            record_id: s_rid(2).as_str().to_owned()
        }]
    );
    let _ = IgnoredName::parse("s4.example").unwrap();
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_close_mutations_gate_returns_ending_declared_still_declared() {
    use crate::ignores::{DeclaredSource, SessionIgnoreResult as IR, SessionUnignoreResult as UR};
    let mut declared = crate::ignores::DeclaredIgnores::default();
    declared.insert_first_with_source(
        &s_name("decl.example"),
        "build",
        DeclaredSource::user(PathBuf::from("/tmp/agent-vm-user.toml")),
    );
    let harness = Harness::with_ignores(declared).await;
    let name = s_name("fresh.example");
    let before = harness.live.snapshot();
    let pub_before = harness.live.with_session(|session| session.pub_seq().0);
    harness.live.close_mutations();
    let result = harness.live.apply_session_ignore(&name, &s_rid(1), None);
    assert_eq!(
        result,
        IR::Ending {
            destination: "fresh.example".to_owned()
        }
    );
    let removed = harness.live.remove_session_ignore(&name, &s_rid(2));
    assert_eq!(
        removed,
        UR::Ending {
            destination: "fresh.example".to_owned()
        }
    );
    assert_eq!(harness.live.snapshot(), before);
    assert_eq!(
        harness.live.with_session(|session| session.pub_seq().0),
        pub_before
    );
    // Declared precedence survives teardown.
    let declared_result =
        harness
            .live
            .apply_session_ignore(&s_name("decl.example"), &s_rid(3), None);
    assert!(matches!(
        declared_result,
        IR::Declared { ref tool, ref source, .. }
            if tool == "build" && source == "user:/tmp/agent-vm-user.toml"
    ));
    let declared_remove = harness
        .live
        .remove_session_ignore(&s_name("decl.example"), &s_rid(4));
    assert!(matches!(
        declared_remove,
        UR::Declared { ref tool, ref source, .. }
            if tool == "build" && source == "user:/tmp/agent-vm-user.toml"
    ));
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s9_declared_reply_carries_literal_source_path_from_launcher() {
    use crate::ignores::{DeclaredSource, SessionIgnoreResult as IR, SessionUnignoreResult as UR};
    let mut declared = crate::ignores::DeclaredIgnores::default();
    declared.insert_first_with_source(
        &s_name("home.example"),
        "build",
        DeclaredSource::user(PathBuf::from("/home/me/.config/agent-vm/config.toml")),
    );
    declared.insert_first_with_source(
        &s_name("proj.example"),
        "test",
        DeclaredSource::project(PathBuf::from("/work/proj/agent-vm.toml")),
    );
    let harness = Harness::with_ignores(declared).await;
    let mut dirty = false;
    assert!(
        harness
            .live
            .ingest(
                &crate::refusal::tests::sni(1, "home.example", 443),
                &mut dirty,
                BASE_MS
            )
            .is_some()
    );
    let id = s_row_id(&harness, "home.example");
    let refusal_id = crate::refusal::RefusalId::parse(&id).unwrap();
    let answer = crate::session_control::ignore_destination(
        &harness.socket,
        &refusal_id,
        &s_name("home.example"),
        &s_rid(1),
    )
    .unwrap();
    match answer {
        crate::session_control::SessionIgnoreAnswer::Reached(IR::Declared {
            tool, source, ..
        }) => {
            assert_eq!(tool, "build");
            assert_eq!(source, "user:/home/me/.config/agent-vm/config.toml");
        }
        other => panic!("expected Declared, got {other:?}"),
    }
    let removed = crate::session_control::unignore_destination(
        &harness.socket,
        &s_name("proj.example"),
        &s_rid(2),
    )
    .unwrap();
    match removed {
        crate::session_control::SessionUnignoreAnswer::Reached(UR::Declared {
            tool,
            source,
            ..
        }) => {
            assert_eq!(tool, "test");
            assert_eq!(source, "project:/work/proj/agent-vm.toml");
        }
        other => panic!("expected Declared, got {other:?}"),
    }
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_client_ignores_falls_back_to_v4_on_older_launcher() {
    // A scripted v4-only peer: v5 answers unsupported-version [1,2,3,4], v4
    // answers the tool-only page.
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("v4.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let session = SessionId::parse(SID).unwrap();
    let page = crate::ignores::IgnorePage {
        session: session.clone(),
        generation: 0,
        capabilities: Vec::new(),
        rows: vec![crate::ignores::WireIgnore {
            name: "v4.example".to_owned(),
            sources: vec![crate::ignores::WireSource::Tool {
                label: "build".to_owned(),
                clipped: false,
            }],
        }],
        more: false,
    };
    let page_line = serde_json::to_string(&Reply::Ignores { v: 4, page }).unwrap();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok(stream) = listener.accept().await.map(|(stream, _)| stream) else {
                break;
            };
            let mut reader = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
                .await
                .unwrap();
            let reply = if line.contains("\"v\":5") {
                serde_json::to_string(&Reply::Error {
                    v: 2,
                    code: "unsupported-version".to_owned(),
                    supported: Some(vec![1, 2, 3, 4]),
                })
                .unwrap()
            } else {
                page_line.clone()
            };
            let mut stream = reader.into_inner();
            tokio::io::AsyncWriteExt::write_all(&mut stream, reply.as_bytes())
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"\n")
                .await
                .unwrap();
        }
    });
    let answer = ignores(&socket, &session).await.expect("v4 fallback");
    let IgnoresAnswer::Adopted(rows) = answer else {
        panic!("expected adopted rows");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name().as_str(), "v4.example");
    task.await.unwrap();
}

/// #916 transport matrix: only a well-formed pre-apply error at the supported
/// reply version is definitive; every post-write failure or wrong-version error
/// is `Unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedMutationAnswer {
    Reached,
    Older,
    Newer,
    Unsupported,
    Unreachable,
    Unknown,
}

async fn scripted_mutation_answer(reply: Option<String>, unignore: bool) -> ExpectedMutationAnswer {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("m.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let _ = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line).await;
        let mut stream = reader.into_inner();
        if let Some(reply) = reply {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, reply.as_bytes()).await;
        }
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
    });
    let name = s_name("x.example");
    let record = s_rid(1);
    let row = crate::refusal::RefusalId::parse("12345678").unwrap();
    let answer = if unignore {
        match unignore_destination(&socket, &name, &record).unwrap() {
            crate::session_control::SessionUnignoreAnswer::Reached(_) => {
                ExpectedMutationAnswer::Reached
            }
            crate::session_control::SessionUnignoreAnswer::Older => ExpectedMutationAnswer::Older,
            crate::session_control::SessionUnignoreAnswer::Newer => ExpectedMutationAnswer::Newer,
            crate::session_control::SessionUnignoreAnswer::Unsupported => {
                ExpectedMutationAnswer::Unsupported
            }
            crate::session_control::SessionUnignoreAnswer::Unreachable => {
                ExpectedMutationAnswer::Unreachable
            }
            crate::session_control::SessionUnignoreAnswer::Unknown => {
                ExpectedMutationAnswer::Unknown
            }
        }
    } else {
        match ignore_destination(&socket, &row, &name, &record).unwrap() {
            crate::session_control::SessionIgnoreAnswer::Reached(_) => {
                ExpectedMutationAnswer::Reached
            }
            crate::session_control::SessionIgnoreAnswer::Older => ExpectedMutationAnswer::Older,
            crate::session_control::SessionIgnoreAnswer::Newer => ExpectedMutationAnswer::Newer,
            crate::session_control::SessionIgnoreAnswer::Unsupported => {
                ExpectedMutationAnswer::Unsupported
            }
            crate::session_control::SessionIgnoreAnswer::Unreachable => {
                ExpectedMutationAnswer::Unreachable
            }
            crate::session_control::SessionIgnoreAnswer::Unknown => ExpectedMutationAnswer::Unknown,
        }
    };
    task.abort();
    answer
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s10_mutation_transport_matrix_classifies_wrong_version_as_unknown() {
    let line = |reply: Reply| format!("{}\n", serde_json::to_string(&reply).unwrap());
    let error = |v: u32, code: &str, supported: Option<Vec<u32>>| {
        line(Reply::Error {
            v,
            code: code.to_owned(),
            supported,
        })
    };
    let mut cases: Vec<(Option<String>, ExpectedMutationAnswer)> = vec![
        (None, ExpectedMutationAnswer::Unknown),
        (
            Some("not json\n".to_owned()),
            ExpectedMutationAnswer::Unknown,
        ),
        (
            Some(error(4, "bad-request", None)),
            ExpectedMutationAnswer::Unknown,
        ),
        (
            Some(error(4, "unsupported-version", Some(vec![1, 2, 3, 4]))),
            ExpectedMutationAnswer::Older,
        ),
        (
            Some(error(2, "unsupported-version", Some(vec![1, 2, 3, 4]))),
            ExpectedMutationAnswer::Older,
        ),
        (
            Some(error(2, "unsupported-version", Some(vec![1, 2, 3, 4, 6]))),
            ExpectedMutationAnswer::Newer,
        ),
        (
            Some(error(2, "unsupported-version", Some(vec![1, 2, 3, 4, 5]))),
            ExpectedMutationAnswer::Unsupported,
        ),
        (
            Some(error(2, "bad-request", None)),
            ExpectedMutationAnswer::Unknown,
        ),
        (
            Some(error(5, "bad-request", None)),
            ExpectedMutationAnswer::Unsupported,
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4]))),
            ExpectedMutationAnswer::Older,
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4, 6]))),
            ExpectedMutationAnswer::Newer,
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4, 5]))),
            ExpectedMutationAnswer::Unsupported,
        ),
        (
            Some(error(5, "unsupported-version", None)),
            ExpectedMutationAnswer::Unsupported,
        ),
        (
            Some(error(5, "other-code", None)),
            ExpectedMutationAnswer::Unknown,
        ),
        (
            Some(line(Reply::Ignore {
                v: 4,
                result: crate::ignores::SessionIgnoreResult::Full {
                    destination: "x.example".to_owned(),
                    max: 64,
                },
            })),
            ExpectedMutationAnswer::Unknown,
        ),
        (
            Some(line(Reply::Unignore {
                v: 4,
                result: crate::ignores::SessionUnignoreResult::NotIgnored {
                    destination: "x.example".to_owned(),
                    generation: 0,
                },
            })),
            ExpectedMutationAnswer::Unknown,
        ),
        (
            Some(line(Reply::Ended { v: 5 })),
            ExpectedMutationAnswer::Unknown,
        ),
    ];
    for (reply, expected) in cases.clone() {
        assert_eq!(
            scripted_mutation_answer(reply.clone(), false).await,
            expected,
            "ignore reply {reply:?}"
        );
    }
    let unignore_cases = vec![
        (None, ExpectedMutationAnswer::Unknown),
        (
            Some(line(Reply::Unignore {
                v: 5,
                result: crate::ignores::SessionUnignoreResult::NotIgnored {
                    destination: "x.example".to_owned(),
                    generation: 0,
                },
            })),
            ExpectedMutationAnswer::Reached,
        ),
        (
            Some(error(4, "unsupported-version", Some(vec![1, 2, 3, 4]))),
            ExpectedMutationAnswer::Older,
        ),
        (
            Some(error(2, "unsupported-version", Some(vec![1, 2, 3, 4, 6]))),
            ExpectedMutationAnswer::Newer,
        ),
        (
            Some(error(2, "unsupported-version", Some(vec![1, 2, 3, 4, 5]))),
            ExpectedMutationAnswer::Unsupported,
        ),
        (
            Some(error(2, "bad-request", None)),
            ExpectedMutationAnswer::Unknown,
        ),
        (
            Some(error(5, "bad-request", None)),
            ExpectedMutationAnswer::Unsupported,
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4]))),
            ExpectedMutationAnswer::Older,
        ),
        (
            Some(line(Reply::Ignore {
                v: 5,
                result: crate::ignores::SessionIgnoreResult::Full {
                    destination: "x.example".to_owned(),
                    max: 64,
                },
            })),
            ExpectedMutationAnswer::Unknown,
        ),
    ];
    for (reply, expected) in unignore_cases {
        assert_eq!(
            scripted_mutation_answer(reply.clone(), true).await,
            expected,
            "unignore reply {reply:?}"
        );
    }
    let missing = tempfile::tempdir().unwrap().path().join("missing.sock");
    let name = s_name("x.example");
    let record = s_rid(1);
    let row = crate::refusal::RefusalId::parse("12345678").unwrap();
    assert!(matches!(
        ignore_destination(&missing, &row, &name, &record).unwrap(),
        crate::session_control::SessionIgnoreAnswer::Unreachable
    ));
    assert!(matches!(
        unignore_destination(&missing, &name, &record).unwrap(),
        crate::session_control::SessionUnignoreAnswer::Unreachable
    ));
    cases.clear();
}

// ---------------------------------------------------------------------------
// #875: protocol v5 and classified revoke clients
// ---------------------------------------------------------------------------

fn v5_store(harness: &Harness) -> String {
    harness
        .allowances
        .store_identity()
        .expect("the harness has a ready store")
        .as_str()
        .to_owned()
}

async fn v5_send(harness: &Harness, line: serde_json::Value) -> Reply {
    let mut client = Client::connect(&harness.socket).await;
    client.send(&line.to_string()).await;
    client.reply().await
}

#[tokio::test]
async fn revoke_record_round_trips_and_maps_wire() {
    let harness = Harness::new().await;
    let store = v5_store(&harness);
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    let _ = &destination;
    harness
        .allowances
        .arm_stopped_forget_for_tests("injected stop");
    let stopped = v5_send(
        &harness,
        serde_json::json!({
            "v": 5, "op": "revoke-record", "session": SID, "store": store,
            "destination": destination.to_string(), "scope": "project",
        }),
    )
    .await;
    match stopped {
        Reply::RevokeRecord {
            v: 5,
            outcome: crate::allowances::RevokeRecordOutcome::Stopped { message },
        } => {
            assert!(message.contains("injected stop"), "{message}");
        }
        other => panic!("expected a raw-wire Stopped outcome, got {other:?}"),
    }

    let submitter: crate::allowances::AllowanceNoticeSubmitter = Arc::new(|_| {});
    harness
        .allowances
        .end_mutations_and_settle(&submitter)
        .await;
    let harness = Harness::new().await;
    let store = v5_store(&harness);
    let submitter: crate::allowances::AllowanceNoticeSubmitter = Arc::new(|_| {});
    harness
        .allowances
        .end_mutations_and_settle(&submitter)
        .await;
    let ended = v5_send(
        &harness,
        serde_json::json!({
            "v": 5, "op": "revoke-record", "session": SID, "store": store,
            "destination": destination.to_string(), "scope": "project",
        }),
    )
    .await;
    match ended {
        Reply::RevokeRecord {
            v: 5,
            outcome: crate::allowances::RevokeRecordOutcome::Completed { removed, result },
        } => {
            assert_eq!(removed, crate::allowances::RemovedRecord::Absent);
            match result {
                crate::allowances::RevokeResult::Unconfirmed {
                    reason: crate::allowances::UnconfirmedReason::RuntimeFailed { message },
                    ..
                } => assert!(
                    message.contains("this session has ended"),
                    "row:revoke-record-handler-omits-wire-mapping the ending reason is wire-mapped: {message}"
                ),
                other => panic!(
                    "row:revoke-record-handler-omits-wire-mapping expected RuntimeFailed, got {other:?}"
                ),
            }
        }
        other => {
            panic!("row:revoke-record-handler-omits-wire-mapping expected Completed, got {other:?}")
        }
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn revoke_record_server_binds_session_and_store() {
    let harness = Harness::new().await;
    let calls = Arc::new(AtomicUsize::new(0));
    harness
        .allowances
        .attach_updater(counting_updater(Arc::clone(&calls)));
    let store = v5_store(&harness);
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.63/32]:443").unwrap();
    let destination_text = destination.to_string();
    let project = crate::project::ProjectDir::from_path_for_tests(harness._root.path()).unwrap();
    let store_dir = harness._root.path().join("allowances-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let record = crate::allowances::ProjectRecord::new(
        crate::allowances::StoreHandle::at_for_tests(&store_dir),
        &project,
    );
    let unrelated = crate::egress_policy::Allowance::parse("tcp://[203.0.113.62/32]:443").unwrap();
    record
        .record(&unrelated, 1_000)
        .await
        .expect("unrelated record");
    // Seed the requested destination in both live scopes and on disk so an
    // erroneous mutation before refusal would be observable everywhere.
    for scope in ["session", "project"] {
        let grant = v5_send(
            &harness,
            serde_json::json!({"v":5,"op":"grant","destination":destination_text,"scope":scope}),
        )
        .await;
        assert!(matches!(grant, Reply::Grant { .. }), "{grant:?}");
    }
    let before = harness.allowances.snapshot();
    assert!(
        !before.session.is_empty() && !before.project.is_empty(),
        "{before:?}"
    );
    let store_file = store_dir.join("allowances.json");
    let before_bytes = std::fs::read(&store_file).unwrap();
    let view = crate::allowances::ProjectView::at_dir_for_tests(
        &store_dir,
        &crate::image_pin::ProjectId::of(&project),
    );
    let before_destinations: Vec<String> = view
        .allowances()
        .entries()
        .iter()
        .map(|entry| entry.destination().to_string())
        .collect();
    assert_eq!(before_destinations.len(), 2, "{before_destinations:?}");

    let cases = [
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":"deadbeef","store":store,
                "destination":destination_text,"scope":"project"}),
            "wrong-session",
            "row:revoke-record-session-check-inverted wrong-session",
        ),
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":"v1:deadbeef",
                "destination":destination_text,"scope":"project"}),
            "store-mismatch",
            "row:revoke-record-store-check-inverted store-mismatch",
        ),
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":SID,
                "destination":destination_text,"scope":"project"}),
            "bad-request",
            "missing store",
        ),
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":null,
                "destination":destination_text,"scope":"project"}),
            "store-mismatch",
            "explicit null store against a ready launcher",
        ),
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":store,
                "scope":"project"}),
            "bad-request",
            "missing destination",
        ),
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":store,
                "destination":destination_text,"scope":serde_json::Value::Null}),
            "bad-request",
            "explicit null scope",
        ),
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":store,
                "destination":destination_text,"scope":"bogus"}),
            "bad-request",
            "invalid scope",
        ),
        (
            serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":store,
                "destination":"tcp://[203.0.113.10/32]:99999","scope":"project"}),
            "bad-request",
            "invalid destination",
        ),
    ];
    for (line, expected_code, context) in cases {
        match v5_send(&harness, line).await {
            Reply::Error { v, code, supported } => {
                assert_eq!(v, 5, "{context}");
                assert_eq!(code, expected_code, "{context}");
                assert_eq!(supported, None, "{context}");
            }
            other => panic!("{context}: expected a v5 error frame, got {other:?}"),
        }
        assert_eq!(
            harness.allowances.snapshot(),
            before,
            "refusal changed nothing live: {context}"
        );
        assert_eq!(
            std::fs::read(&store_file).unwrap(),
            before_bytes,
            "refusal kept persisted bytes: {context}"
        );
        let after_view = crate::allowances::ProjectView::at_dir_for_tests(
            &store_dir,
            &crate::image_pin::ProjectId::of(&project),
        );
        let after_destinations: Vec<String> = after_view
            .allowances()
            .entries()
            .iter()
            .map(|entry| entry.destination().to_string())
            .collect();
        assert_eq!(
            after_destinations, before_destinations,
            "refusal changed nothing on disk, including the unrelated record: {context}"
        );
    }

    // Omitted scope defaults All; explicit project selects Project.
    let all = v5_send(
        &harness,
        serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":store,
            "destination":"tcp://[203.0.113.55/32]:443"}),
    )
    .await;
    match all {
        Reply::RevokeRecord {
            outcome:
                crate::allowances::RevokeRecordOutcome::Completed {
                    removed: crate::allowances::RemovedRecord::Absent,
                    result:
                        crate::allowances::RevokeResult::NotInSession {
                            scope: crate::allowances::AllowanceScope::All,
                            ..
                        },
                },
            ..
        } => {}
        other => panic!("omitted scope must default All: {other:?}"),
    }
    let project_scope = v5_send(
        &harness,
        serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":store,
            "destination":"tcp://[203.0.113.56/32]:443","scope":"project"}),
    )
    .await;
    match project_scope {
        Reply::RevokeRecord {
            outcome:
                crate::allowances::RevokeRecordOutcome::Completed {
                    removed: crate::allowances::RemovedRecord::Absent,
                    result:
                        crate::allowances::RevokeResult::NotInSession {
                            scope: crate::allowances::AllowanceScope::Project,
                            ..
                        },
                },
            ..
        } => {}
        other => panic!("explicit project scope: {other:?}"),
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn protocol_v5_serves_inherited_ops_and_revoke_record() {
    let harness = Harness::new().await;
    let calls = Arc::new(AtomicUsize::new(0));
    harness
        .allowances
        .attach_updater(counting_updater(Arc::clone(&calls)));
    let store = v5_store(&harness);
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    let destination_text = destination.to_string();
    let project = crate::project::ProjectDir::from_path_for_tests(harness._root.path()).unwrap();
    let store_dir = harness._root.path().join("allowances-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let record = crate::allowances::ProjectRecord::new(
        crate::allowances::StoreHandle::at_for_tests(&store_dir),
        &project,
    );
    let unrelated = crate::egress_policy::Allowance::parse("tcp://[203.0.113.62/32]:443").unwrap();
    record
        .record(&unrelated, 1_000)
        .await
        .expect("unrelated record");
    let old_destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.64/32]:443").unwrap();
    let old_destination_text = old_destination.to_string();
    record
        .record(&old_destination, 1_000)
        .await
        .expect("old-version target record");
    for scope in ["session", "project"] {
        let reply = v5_send(
            &harness,
            serde_json::json!({"v":5,"op":"grant","destination":old_destination_text,"scope":scope}),
        )
        .await;
        assert!(matches!(reply, Reply::Grant { .. }), "{reply:?}");
    }
    let before = harness.live.snapshot();
    let before_allowances = harness.allowances.snapshot();
    assert!(
        !before_allowances.session.is_empty() && !before_allowances.project.is_empty(),
        "{before_allowances:?}"
    );
    let store_file = store_dir.join("allowances.json");
    let before_bytes = std::fs::read(&store_file).unwrap();
    let before_view = crate::allowances::ProjectView::at_dir_for_tests(
        &store_dir,
        &crate::image_pin::ProjectId::of(&project),
    );
    let before_disk: Vec<String> = before_view
        .allowances()
        .entries()
        .iter()
        .map(|entry| entry.destination().to_string())
        .collect();
    assert_eq!(before_disk.len(), 2, "{before_disk:?}");
    for version in 1..=4 {
        let reply = v5_send(
            &harness,
            serde_json::json!({
                "v": version, "op": "revoke-record", "session": SID,
                "store": store, "destination": old_destination_text, "scope": "all",
            }),
        )
        .await;
        match reply {
            Reply::Error { v, code, .. } => {
                assert_eq!(v, 2, "old-version envelope");
                assert_eq!(
                    code, "bad-request",
                    "row:revoke-record-reachable-at-old-version v{version} must reject the private shape: {code}"
                );
            }
            other => panic!("row:revoke-record-reachable-at-old-version v{version}: {other:?}"),
        }
        assert_eq!(
            harness.live.snapshot(),
            before,
            "v{version} changed nothing in the refusal feed"
        );
        assert_eq!(
            harness.allowances.snapshot(),
            before_allowances,
            "v{version} changed neither live allowance table"
        );
        assert_eq!(
            std::fs::read(&store_file).unwrap(),
            before_bytes,
            "v{version} changed nothing on disk"
        );
    }
    assert_eq!(
        harness.live.snapshot(),
        before,
        "old versions changed nothing live"
    );
    assert_eq!(
        harness.allowances.snapshot(),
        before_allowances,
        "old versions changed neither live allowance table"
    );
    let after_view = crate::allowances::ProjectView::at_dir_for_tests(
        &store_dir,
        &crate::image_pin::ProjectId::of(&project),
    );
    let after_disk: Vec<String> = after_view
        .allowances()
        .entries()
        .iter()
        .map(|entry| entry.destination().to_string())
        .collect();
    assert_eq!(
        after_disk, before_disk,
        "old versions changed nothing on disk"
    );

    let list = v5_send(&harness, serde_json::json!({"v":5,"op":"list"})).await;
    match list {
        Reply::Session { v: 5, session } => assert_eq!(session.info.id.as_str(), SID),
        other => panic!("row:v5-drops-inherited-op v5 list: {other:?}"),
    }
    let mut client = Client::connect(&harness.socket).await;
    client.send("{\"v\":5,\"op\":\"subscribe\"}").await;
    match client.reply().await {
        Reply::Snapshot { v: 5, .. } => {}
        other => panic!("v5 subscribe: {other:?}"),
    }
    let allowances = v5_send(&harness, serde_json::json!({"v":5,"op":"allowances"})).await;
    match allowances {
        Reply::Allowances { v: 5, .. } => {}
        other => panic!("v5 allowances: {other:?}"),
    }
    let grant = v5_send(
        &harness,
        serde_json::json!({"v":5,"op":"grant","destination":destination_text,"scope":"session"}),
    )
    .await;
    match grant {
        Reply::Grant {
            v: 5,
            result: crate::allowances::GrantResult::Applied { revision: 3, .. },
        } => {}
        other => panic!("v5 grant: {other:?}"),
    }
    let revoke = v5_send(
        &harness,
        serde_json::json!({"v":5,"op":"revoke","destination":destination_text,"scope":"session"}),
    )
    .await;
    match revoke {
        Reply::Revoke {
            v: 5,
            result: crate::allowances::RevokeResult::Revoked { .. },
        } => {}
        other => panic!("v5 revoke: {other:?}"),
    }
    let egress = v5_send(&harness, serde_json::json!({"v":5,"op":"egress"})).await;
    match egress {
        Reply::Egress { v: 5, .. } => {}
        other => panic!("v5 egress: {other:?}"),
    }
    let ignores = v5_send(
        &harness,
        serde_json::json!({"v":5,"op":"ignores","after":"a.example"}),
    )
    .await;
    match ignores {
        Reply::Ignores { v: 5, .. } => {}
        other => panic!("v5 ignores with after: {other:?}"),
    }

    // v5 revoke-record round trip deletes a seeded project record.
    record
        .record(&destination, 1_000)
        .await
        .expect("record seeded");
    let grant = v5_send(
        &harness,
        serde_json::json!({"v":5,"op":"grant","destination":destination_text,"scope":"session"}),
    )
    .await;
    assert!(matches!(grant, Reply::Grant { .. }), "{grant:?}");
    let revoked = v5_send(
        &harness,
        serde_json::json!({"v":5,"op":"revoke-record","session":SID,"store":store,
            "destination":destination_text,"scope":"all"}),
    )
    .await;
    match revoked {
        Reply::RevokeRecord {
            v: 5,
            outcome:
                crate::allowances::RevokeRecordOutcome::Completed {
                    removed: crate::allowances::RemovedRecord::Removed,
                    result:
                        crate::allowances::RevokeResult::Revoked {
                            scope: crate::allowances::AllowanceScope::All,
                            ..
                        },
                },
        } => {}
        other => panic!("v5 revoke-record: {other:?}"),
    }
    let view = crate::allowances::ProjectView::at_dir_for_tests(
        &store_dir,
        &crate::image_pin::ProjectId::of(&project),
    );
    assert!(
        view.allowances()
            .entries()
            .iter()
            .all(|entry| entry.destination() != &destination),
        "the v5 record delete landed while unrelated records survived"
    );
    harness.shutdown().await;
}

async fn classify_v5_reply(
    reply: &str,
    scope: crate::allowances::RevokeRecordScope,
) -> RevokeRecordAnswer {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("0000abcd.sock");
    let served = answer_once(&socket, format!("{reply}\n").into_bytes()).await;
    let expected = SessionId::parse("0000abcd").unwrap();
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    let answer = tokio::task::spawn_blocking(move || {
        revoke_record(&socket, &expected, None, &destination, scope)
    })
    .await
    .expect("the classified revoke task completes");
    served.await.unwrap();
    answer
}

#[tokio::test]
async fn completed_receipt_mismatch_is_indeterminate() {
    let reply = "{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{\"Completed\":{\"removed\":\"Removed\",\"result\":{\"Revoked\":{\"destination\":\"tcp://[203.0.113.99/32]:443\",\"scope\":\"Project\",\"revision\":2,\"still_effective\":false}}}}}";
    let answer = classify_v5_reply(reply, crate::allowances::RevokeRecordScope::Project).await;
    assert!(
        matches!(answer, RevokeRecordAnswer::Indeterminate(_)),
        "row:revoke-record-receipt-mismatch-accepted a mismatched receipt must be indeterminate: {answer:?}"
    );
    let wrong_scope = "{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{\"Completed\":{\"removed\":\"Removed\",\"result\":{\"Revoked\":{\"destination\":\"tcp://[203.0.113.10/32]:443\",\"scope\":\"All\",\"revision\":2,\"still_effective\":false}}}}}";
    let answer =
        classify_v5_reply(wrong_scope, crate::allowances::RevokeRecordScope::Project).await;
    assert!(
        matches!(answer, RevokeRecordAnswer::Indeterminate(_)),
        "{answer:?}"
    );
}

#[tokio::test]
async fn wrong_envelope_classified_indeterminate() {
    let reply =
        "{\"reply\":\"error\",\"v\":1,\"code\":\"unsupported-version\",\"supported\":[1,2]}";
    let answer = classify_v5_reply(reply, crate::allowances::RevokeRecordScope::Project).await;
    assert!(
        matches!(answer, RevokeRecordAnswer::Indeterminate(_)),
        "row:revoke-record-wrong-envelope-legacy a v1 unsupported-version with a non-[1] list is indeterminate: {answer:?}"
    );
}

#[tokio::test]
async fn missing_supported_list_indeterminate() {
    let reply = "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\"}";
    let answer = classify_v5_reply(reply, crate::allowances::RevokeRecordScope::Project).await;
    assert!(
        matches!(answer, RevokeRecordAnswer::Indeterminate(_)),
        "row:revoke-record-missing-list-legacy a missing supported list is indeterminate: {answer:?}"
    );
}

#[tokio::test]
async fn revoke_record_client_classifies_supported_lists() {
    use crate::allowances::RevokeRecordScope;
    use crate::session_control::access::RevokeRefusal;
    for (reply, expected) in [
        (
            "{\"reply\":\"error\",\"v\":1,\"code\":\"unsupported-version\",\"supported\":[1]}",
            RevokeRecordAnswer::Legacy { v2_capable: false },
        ),
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2]}",
            RevokeRecordAnswer::Legacy { v2_capable: true },
        ),
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2,3]}",
            RevokeRecordAnswer::Legacy { v2_capable: true },
        ),
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2,3,4]}",
            RevokeRecordAnswer::Legacy { v2_capable: true },
        ),
        (
            "{\"reply\":\"error\",\"v\":5,\"code\":\"wrong-session\"}",
            RevokeRecordAnswer::Refused(RevokeRefusal::WrongSession),
        ),
        (
            "{\"reply\":\"error\",\"v\":5,\"code\":\"store-mismatch\"}",
            RevokeRecordAnswer::Refused(RevokeRefusal::StoreMismatch),
        ),
        (
            "{\"reply\":\"error\",\"v\":5,\"code\":\"bad-request\"}",
            RevokeRecordAnswer::Refused(RevokeRefusal::BadRequest),
        ),
    ] {
        let answer = classify_v5_reply(reply, RevokeRecordScope::Project).await;
        assert_eq!(answer, expected, "{reply}");
    }
    let newer =
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2,3,4,6]}";
    let answer = classify_v5_reply(newer, RevokeRecordScope::Project).await;
    assert_eq!(
        answer,
        RevokeRecordAnswer::Refused(RevokeRefusal::NewerLauncher),
        "row:revoke-record-newer-classified-unsupported the v2 newer list is NewerLauncher"
    );
    for reply in [
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1]}",
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[0]}",
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[3,4]}",
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[]}",
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2,3,4,5]}",
        "{\"reply\":\"error\",\"v\":5,\"code\":\"wrong-session\",\"supported\":[5]}",
        "{\"reply\":\"error\",\"v\":5,\"code\":\"unsupported-version\",\"supported\":[1,2,3,4,5]}",
        "{\"reply\":\"revoke-record\",\"v\":4,\"outcome\":{\"RecordRefused\":{\"message\":\"x\"}}}",
    ] {
        let answer = classify_v5_reply(reply, RevokeRecordScope::Project).await;
        assert!(
            matches!(answer, RevokeRecordAnswer::Indeterminate(_)),
            "expected indeterminate for {reply}, got {answer:?}"
        );
    }
}
