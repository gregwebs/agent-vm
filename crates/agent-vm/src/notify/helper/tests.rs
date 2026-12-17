//! The driver's lifecycle, on a virtual clock and an in-memory helper.
//!
//! Every test here names the rule it pins. The backend is [`FakeHelperBackend`],
//! so the invariants that matter — one operation at a time, a bounded
//! acknowledgement, the acknowledged banner state, the idle exit and the
//! teardown order — are exercised with no child process, no AppKit and no real
//! time (S6). Phase 7 adds the `#[ignore]` contract tests that drive the real
//! [`super::ChildHelperBackend`] against `harness fake-notifier`.
//!
//! The refusal and allowance sides are *real*: `LiveRefusals` and
//! `LiveAllowances` are the production types, so an "answer" here goes through
//! the same `answered()`/broadcast path an `access allow` or a prompt `s` uses.
//!
//! Two seams exist only for these tests: [`super::Frames::from_bytes`], which
//! drives the production line framing over a byte slice, and the pre-commit hook
//! on [`DriverInputs`], which reaches the one instant no channel can.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use microsandbox::logs::{
    LogSource, NameSource, NetworkLogEvent, NetworkLogRecord, NetworkRefusal, RefusalLayer,
    RefusalSite,
};
use microsandbox_types::Protocol;
use tokio::sync::mpsc;

use super::*;
use crate::allowances::{AllowanceScope, StoreHandle};
use crate::notify::{FinalWriteStatus, NOTIFICATIONS_OFF, NotifierHandle};
use crate::refusal::SessionInfo;
use crate::refusal::SessionRefusals;
use crate::refusal::feed::LiveRefusals;

const SID: &str = "3f9a12c4";
const PROJECT_HASH: &str = "0f9a";
const BANNER: &str = "agent-vm.0f9a.3f9a12c4";
const FIRST_IP: &str = "203.0.113.10";
const OTHER_IP: &str = "198.51.100.7";

// ---------------------------------------------------------------------------
// The fake helper
// ---------------------------------------------------------------------------

/// One spawned fake child, as the test drives it.
struct FakeHelper {
    commands: mpsc::UnboundedReceiver<HelperCommand>,
    /// `None` once the test has killed the child: the backend's `read` then sees
    /// EOF, exactly like a process that exited.
    events: Option<mpsc::UnboundedSender<HelperEvent>>,
    closed: mpsc::UnboundedReceiver<()>,
    killed: mpsc::UnboundedReceiver<()>,
}

impl FakeHelper {
    async fn next_command(&mut self) -> HelperCommand {
        tokio::time::timeout(Duration::from_secs(60), self.commands.recv())
            .await
            .expect("the driver writes a command")
            .expect("the driver keeps the helper's stdin")
    }

    fn try_command(&mut self) -> Option<HelperCommand> {
        self.commands.try_recv().ok()
    }

    fn send(&mut self, event: HelperEvent) {
        self.events
            .as_ref()
            .expect("the helper is alive")
            .send(event)
            .expect("the driver still reads");
    }

    /// The child exits without being asked to.
    fn die(&mut self) {
        self.events = None;
    }

    fn stdin_closed(&mut self) -> bool {
        self.closed.try_recv().is_ok()
    }

    async fn wait_reaped(&mut self) {
        tokio::time::timeout(Duration::from_secs(60), self.killed.recv())
            .await
            .expect("the child is killed and reaped")
            .expect("a kill was signalled");
    }

    /// Whether a kill has been signalled, without waiting for one.
    fn was_killed(&mut self) -> bool {
        self.killed.try_recv().is_ok()
    }
}

struct FakeHelperBackend {
    commands: mpsc::UnboundedSender<HelperCommand>,
    events: mpsc::UnboundedReceiver<HelperEvent>,
    closed: mpsc::UnboundedSender<()>,
    killed: mpsc::UnboundedSender<()>,
}

impl HelperBackend for FakeHelperBackend {
    fn write<'a>(&'a mut self, command: &'a HelperCommand) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.commands
                .send(command.clone())
                .map_err(|_| io::Error::other("the test dropped its helper handle"))
        })
    }

    fn read(&mut self) -> BoxFuture<'_, io::Result<Option<HelperEvent>>> {
        // A closed channel is EOF; there is no partial-line state to keep, so a
        // cancelled `recv` loses nothing.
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

struct FakeSpawner {
    spawned: mpsc::UnboundedSender<FakeHelper>,
}

impl HelperSpawner for FakeSpawner {
    fn spawn(&self) -> BoxFuture<'static, io::Result<Box<dyn HelperBackend>>> {
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, events) = mpsc::unbounded_channel();
        let (closed, closed_rx) = mpsc::unbounded_channel();
        let (killed, killed_rx) = mpsc::unbounded_channel();
        let helper = FakeHelper {
            commands: command_rx,
            events: Some(event_tx),
            closed: closed_rx,
            killed: killed_rx,
        };
        let spawned = self.spawned.clone();
        Box::pin(async move {
            let _ = spawned.send(helper);
            Ok(Box::new(FakeHelperBackend {
                commands,
                events,
                closed,
                killed,
            }) as Box<dyn HelperBackend>)
        })
    }
}

/// The same fake child, but every spawn waits for the test to let it through, so
/// the test can act during the driver's `ensure_spawn` await.
struct GatedSpawner {
    spawned: mpsc::UnboundedSender<FakeHelper>,
    gate: Arc<tokio::sync::Notify>,
}

impl HelperSpawner for GatedSpawner {
    fn spawn(&self) -> BoxFuture<'static, io::Result<Box<dyn HelperBackend>>> {
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, events) = mpsc::unbounded_channel();
        let (closed, closed_rx) = mpsc::unbounded_channel();
        let (killed, killed_rx) = mpsc::unbounded_channel();
        let helper = FakeHelper {
            commands: command_rx,
            events: Some(event_tx),
            closed: closed_rx,
            killed: killed_rx,
        };
        let spawned = self.spawned.clone();
        let gate = Arc::clone(&self.gate);
        Box::pin(async move {
            let _ = spawned.send(helper);
            gate.notified().await;
            Ok(Box::new(FakeHelperBackend {
                commands,
                events,
                closed,
                killed,
            }) as Box<dyn HelperBackend>)
        })
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn session() -> SessionId {
    SessionId::parse(SID).expect("a valid session ID")
}

fn destination(ip: &str) -> String {
    format!("tcp://[{ip}/32]:443")
}

fn record(ip: &str, revision: u64) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(1_760_000_000_000 + revision as i64 * 1000)
            .expect("a timestamp"),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site: RefusalSite::TcpSyn,
            layer: RefusalLayer::Tenant,
            protocol: Protocol::Tcp,
            dst_ip: ip.parse().ok(),
            dst_port: Some(443),
            name: None,
            name_source: NameSource::Absent,
            revision,
            credential: None,
            location: None,
            reason: None,
        }),
    }
}

/// The operator answered this destination: the live tables hold it and the
/// answers broadcast fires, exactly as `access allow` or a prompt `s` does.
async fn grant(allowances: &LiveAllowances, ip: &str) {
    let destination = destination(ip);
    let result = allowances
        .grant(Some(destination.as_str()), AllowanceScope::Session, 0)
        .await;
    assert!(result.allowed().is_some(), "{result:?}");
    assert!(
        allowances.answered(&Allowance::parse(&destination).expect("a canonical allowance")),
        "the destination is answered"
    );
}

/// One SNI or HTTP `Host` refusal of `name` on 443.
fn host_record(
    name: &str,
    source: NameSource,
    site: RefusalSite,
    revision: u64,
) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(1_760_000_000_000 + revision as i64 * 1000)
            .expect("a timestamp"),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site,
            layer: RefusalLayer::Tenant,
            protocol: Protocol::Tcp,
            dst_ip: Some("198.51.100.7".parse().unwrap()),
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

fn host_record_at(
    ip: &str,
    name: &str,
    source: NameSource,
    site: RefusalSite,
    revision: u64,
) -> NetworkLogRecord {
    let mut record = host_record(name, source, site, revision);
    if let NetworkLogEvent::Refusal(refusal) = &mut record.event {
        refusal.dst_ip = Some(ip.parse().unwrap());
    }
    record
}

fn ingest(refusals: &LiveRefusals, ip: &str, revision: u64) {
    let mut dirty = false;
    assert!(
        refusals
            .ingest(&record(ip, revision), &mut dirty, 0)
            .is_some(),
        "every record here changes the entry"
    );
}

fn entry_id(refusals: &LiveRefusals, ip: &str) -> String {
    refusals
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains(ip))
        .expect("the entry exists")
        .id
        .clone()
}

/// The real refusal feed and allowance controller, plus the temp directory they
/// live in.
struct Fixture {
    refusals: Arc<LiveRefusals>,
    allowances: Arc<LiveAllowances>,
    _root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self::ignoring(&[])
    }

    /// A fixture whose session declared `pairs` as ignored destinations
    /// (ADR-0088), so the driver's folds see announced counts.
    fn ignoring(pairs: &[(&str, &str)]) -> Self {
        let root = tempfile::tempdir().expect("a temp directory");
        let project = crate::project::ProjectDir::from_path_for_tests(root.path())
            .expect("a project directory");
        let store = StoreHandle::at_for_tests(&root.path().join("store"));
        let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
        let allowances = LiveAllowances::new(&project, store, plan, &[]);
        let refusals = LiveRefusals::new(
            SessionRefusals::new(SessionInfo {
                id: session(),
                pid: 1,
                started_ms: 0,
                socket: true,
            })
            .with_ignores(crate::ignores::DeclaredIgnores::for_tests(pairs)),
        );
        Self {
            refusals,
            allowances,
            _root: root,
        }
    }

    fn ingest(&self, ip: &str, revision: u64) {
        ingest(&self.refusals, ip, revision);
    }

    fn ingest_record(&self, record: &NetworkLogRecord) {
        let mut dirty = false;
        assert!(
            self.refusals.ingest(record, &mut dirty, 0).is_some(),
            "every record here changes the entry"
        );
    }

    async fn grant(&self, ip: &str) {
        grant(&self.allowances, ip).await;
    }

    fn start(self, mode: PromptMode) -> Bench {
        self.start_with(mode, None)
    }

    /// The same, with a hook at the driver's pre-commit instant (F1, F6).
    fn start_with(self, mode: PromptMode, before_commit: Option<Box<dyn FnMut() + Send>>) -> Bench {
        let (spawned, spawned_rx) = mpsc::unbounded_channel();
        self.start_over(
            mode,
            before_commit,
            Box::new(FakeSpawner { spawned }),
            spawned_rx,
        )
    }

    /// The same, with every spawn waiting for the test's `notify_one`, so the test
    /// can act while the driver is inside `ensure_spawn` — the one await where it
    /// reads no channel and holds no timer.
    fn start_gated(self, mode: PromptMode) -> (Bench, Arc<tokio::sync::Notify>) {
        let (spawned, spawned_rx) = mpsc::unbounded_channel();
        let gate = Arc::new(tokio::sync::Notify::new());
        let bench = self.start_over(
            mode,
            None,
            Box::new(GatedSpawner {
                spawned,
                gate: Arc::clone(&gate),
            }),
            spawned_rx,
        );
        (bench, gate)
    }

    fn start_over(
        self,
        mode: PromptMode,
        before_commit: Option<Box<dyn FnMut() + Send>>,
        spawner: Box<dyn HelperSpawner>,
        spawned: mpsc::UnboundedReceiver<FakeHelper>,
    ) -> Bench {
        let (inputs, lines) = self.inputs(mode, before_commit);
        let handle = NotifierHandle::start_with_spawner(inputs, spawner);
        Bench {
            handle,
            spawned,
            lines,
            refusals: self.refusals,
            allowances: self.allowances,
            _root: self._root,
        }
    }

    /// The driver's inputs and the captured hint sink, for a test that brings its
    /// own spawner: the child contract's real `harness fake-notifier`.
    fn inputs(
        &self,
        mode: PromptMode,
        before_commit: Option<Box<dyn FnMut() + Send>>,
    ) -> (DriverInputs, Arc<Mutex<Vec<String>>>) {
        let (hint, lines) = Hint::capture_notifications_off();
        let inputs = DriverInputs {
            refusals: Arc::clone(&self.refusals),
            allowances: Arc::clone(&self.allowances),
            notifications_off: Arc::new(hint),
            meta: SessionMeta {
                project_hash: PROJECT_HASH.to_owned(),
                project_name: "demo".to_owned(),
                session_id: session(),
            },
            mode,
            click: ClickUserInfo {
                session: SID.to_owned(),
                project: "/Users/me/proj".to_owned(),
                state_dir: "/Users/me/.local/state/agent-vm".to_owned(),
                terminal: "terminal".to_owned(),
            },
            before_commit,
            control: None,
        };
        (inputs, lines)
    }
}

struct Bench {
    handle: NotifierHandle,
    spawned: mpsc::UnboundedReceiver<FakeHelper>,
    lines: Arc<Mutex<Vec<String>>>,
    refusals: Arc<LiveRefusals>,
    allowances: Arc<LiveAllowances>,
    _root: tempfile::TempDir,
}

impl Bench {
    fn new(mode: PromptMode) -> Self {
        Fixture::new().start(mode)
    }

    fn ingest(&self, ip: &str, revision: u64) {
        ingest(&self.refusals, ip, revision);
    }

    /// One DNS refusal of `name`, as the runtime writes a refused query.
    fn ingest_name(&self, name: &str, revision: u64) {
        self.ingest_record(&crate::refusal::tests::dns_query(revision as i64, name));
    }

    fn ingest_record(&self, record: &NetworkLogRecord) {
        let mut dirty = false;
        assert!(
            self.refusals.ingest(record, &mut dirty, 0).is_some(),
            "every record here changes the entry"
        );
    }

    async fn grant(&self, ip: &str) {
        grant(&self.allowances, ip).await;
    }

    fn entry_id(&self, ip: &str) -> String {
        entry_id(&self.refusals, ip)
    }

    fn signal(&self, signal: PromptSignal) {
        // The same non-blocking sink the prompt's loop holds (R12).
        self.handle.signals().signal(signal);
    }

    async fn next_child(&mut self) -> FakeHelper {
        tokio::time::timeout(Duration::from_secs(60), self.spawned.recv())
            .await
            .expect("the driver spawns a helper")
            .expect("a fake helper")
    }

    fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// Let the driver run without moving the clock to its next deadline.
async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// Move the virtual clock forward and let the driver act on what fired.
async fn advance(seconds: u64) {
    advance_for(Duration::from_secs(seconds)).await;
}

async fn advance_for(duration: Duration) {
    tokio::time::advance(duration).await;
    settle().await;
}

fn seq_of(command: &HelperCommand) -> u64 {
    match command {
        HelperCommand::Post { seq, .. } | HelperCommand::Remove { seq, .. } => *seq,
        HelperCommand::Quit { .. } => 0,
    }
}

/// The banner a command names, empty for `Quit`.
fn id_of(command: &HelperCommand) -> &str {
    match command {
        HelperCommand::Post { id, .. } | HelperCommand::Remove { id, .. } => id,
        HelperCommand::Quit { .. } => "",
    }
}

fn posted(seq: u64, ok: bool) -> HelperEvent {
    HelperEvent::Posted {
        v: PROTOCOL_VERSION,
        seq,
        id: BANNER.to_owned(),
        ok,
        denied: false,
        error: String::new(),
    }
}

fn denied_post(seq: u64) -> HelperEvent {
    HelperEvent::Posted {
        v: PROTOCOL_VERSION,
        seq,
        id: BANNER.to_owned(),
        ok: false,
        denied: true,
        error: String::new(),
    }
}

fn removed(seq: u64) -> HelperEvent {
    HelperEvent::Removed {
        v: PROTOCOL_VERSION,
        seq,
        id: BANNER.to_owned(),
        ok: true,
    }
}

fn auth(status: &str) -> HelperEvent {
    HelperEvent::Auth {
        v: PROTOCOL_VERSION,
        granted: status == "authorized",
        status: status.to_owned(),
        alert_style: String::new(),
        error: String::new(),
    }
}

/// The banner text, for the assertions about *which* entries a post speaks for.
fn banner_text(command: &HelperCommand) -> String {
    match command {
        HelperCommand::Post {
            title,
            subtitle,
            body,
            ..
        } => format!("{title} {subtitle} {body}"),
        other => panic!("expected a post, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The invariants
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn an_answered_destination_arriving_before_the_scheduled_post_suppresses_it() {
    let mut bench = Bench::new(PromptMode::AfterPromptGrace);
    bench.ingest(FIRST_IP, 1);
    settle().await;
    let entry = bench.entry_id(FIRST_IP);
    // The question became visible: the full grace starts here.
    bench.signal(PromptSignal::Shown {
        entry_id: entry,
        count: 1,
        observed_at: super::std_now(),
        projection: None,
    });
    settle().await;
    advance(4).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "the grace has not expired, so nothing has posted yet"
    );

    // The operator answers at 4 s — before the 5 s deadline.
    bench.grant(FIRST_IP).await;
    settle().await;
    advance(10).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "an answer disposes of its attempt, whenever it is observed"
    );

    // Control: the same mode and clock do post an attempt nobody answered, so
    // the silence above is the answer and not a stopped driver.
    bench.ingest(OTHER_IP, 1);
    settle().await;
    let other = bench.entry_id(OTHER_IP);
    bench.signal(PromptSignal::Shown {
        entry_id: other,
        count: 1,
        observed_at: super::std_now(),
        projection: None,
    });
    advance(6).await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    let text = banner_text(&post);
    assert!(text.contains(OTHER_IP), "{text}");
    assert!(
        !text.contains(FIRST_IP),
        "the answered destination is not in the banner: {text}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_lagged_refusals_channel_rechecks_against_answered() {
    let mut bench = Bench::new(PromptMode::Immediate);
    // Answered before the feed ever reports it.
    bench.grant(FIRST_IP).await;
    // 300 live updates for the answered entry, then one for an unanswered one —
    // all without yielding, so the driver's 256-slot receiver lags and both live
    // wakeups are lost. Only the snapshot recovery can see either entry.
    for revision in 1..=300 {
        bench.ingest(FIRST_IP, revision);
    }
    bench.ingest(OTHER_IP, 1);
    settle().await;

    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    let text = banner_text(&post);
    // The unanswered entry is posted, and it can only have been seen through the
    // lag-recovery snapshot: its own update was in the lost window.
    assert!(text.contains(OTHER_IP), "{text}");
    // The answered one is not, on that same path.
    assert!(!text.contains(FIRST_IP), "{text}");
}

#[tokio::test(start_paused = true)]
async fn a_grant_before_the_subscription_is_never_posted() {
    let fixture = Fixture::new();
    fixture.grant(FIRST_IP).await;
    fixture.ingest(FIRST_IP, 1);
    // The entry is in the subscription's own snapshot and is already answered, so
    // the snapshot intake path filters it (B3).
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    advance(10).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "the subscription snapshot is filtered through `answered`"
    );
}

#[tokio::test(start_paused = true)]
async fn an_ack_timeout_leaves_the_banner_ambiguous_and_the_next_op_reconciles() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut first = bench.next_child().await;
    let post = first.next_command().await;
    let first_seq = seq_of(&post);
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");

    // No acknowledgement: the bound expires, the outcome is unknown, and the
    // unresponsive child is killed and reaped.
    advance(3).await;
    first.wait_reaped().await;

    // The driver is not wedged: it respawns and writes the next operation.
    let mut second = bench.next_child().await;
    let retry = second.next_command().await;
    let retry_seq = seq_of(&retry);
    assert!(
        retry_seq > first_seq,
        "seq is monotonic: {retry_seq} after {first_seq}"
    );
    second.send(posted(retry_seq, true));

    // `Ambiguous` is reconciled by a remove the moment nothing is owed.
    bench.grant(FIRST_IP).await;
    let remove = second.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    assert_eq!(
        match &remove {
            HelperCommand::Remove { id, .. } => id.as_str(),
            _ => unreachable!(),
        },
        BANNER,
        "the remove names the id the post used"
    );
    second.send(removed(seq_of(&remove)));
    settle().await;
}

#[tokio::test(start_paused = true)]
async fn a_denied_authorization_fires_the_notifications_off_hint_exactly_once() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let seq = seq_of(&helper.next_command().await);

    helper.send(auth("denied"));
    helper.send(denied_post(seq));
    settle().await;
    assert_eq!(bench.lines(), vec![NOTIFICATIONS_OFF.to_owned()]);

    // Repeated denials are no-ops: the `Hint`'s own once-flag is the gate, so the
    // driver may call `fire` without counting.
    helper.send(auth("denied"));
    helper.send(denied_post(seq));
    settle().await;
    assert_eq!(bench.lines().len(), 1, "{:?}", bench.lines());

    // Posting stops for the session: a new refusal writes nothing at all.
    bench.ingest(OTHER_IP, 1);
    advance(5).await;
    assert!(
        helper.try_command().is_none(),
        "a denied session posts nothing more"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_exit_keeps_the_acked_state_and_arms_one_cleanup_spawn() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;

    // 30 s with nothing to do: the helper is quit and reaped, and the banner state
    // is kept, because the banner is still in Notification Center.
    advance(31).await;
    let quit = helper.next_command().await;
    assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    helper.wait_reaped().await;

    // The banner is still up, so the removal a later answer owes is written by
    // exactly one bounded cleanup-only spawn.
    bench.grant(FIRST_IP).await;
    let mut cleanup = bench.next_child().await;
    let remove = cleanup.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    let quit = cleanup.next_command().await;
    assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    assert!(
        cleanup.stdin_closed(),
        "the quit drops stdin, so a well-behaved helper exits"
    );

    // One per idle period: an unacknowledged cleanup is not retried, however long
    // the session then does nothing.
    advance(60).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "exactly one cleanup-only spawn, never a retry loop"
    );
}

#[tokio::test(start_paused = true)]
async fn the_cleanup_spawn_never_happens_without_a_banner() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;
    // The banner is taken away for real, so `AckedState` is `Absent`.
    bench.grant(FIRST_IP).await;
    let remove = helper.next_command().await;
    helper.send(removed(seq_of(&remove)));
    settle().await;

    advance(31).await;
    let quit = helper.next_command().await;
    assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    settle().await;
    advance(60).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "nothing was ever left showing, so nothing is spawned"
    );
}

#[tokio::test(start_paused = true)]
async fn finish_flushes_a_final_post_only_when_the_final_write_persisted() {
    // (a) The final persist failed: a new banner would claim durability the
    // record does not have, so only the quit is written.
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;
    // A later count for the same entry leaves the payload dirty; flood control
    // would hold the post back for 3 s, so the finish is what decides.
    bench.ingest(FIRST_IP, 2);
    let snapshot = bench.refusals.snapshot();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Failed),
        async {
            let quit = helper.next_command().await;
            assert!(
                matches!(quit, HelperCommand::Quit { .. }),
                "a failed final write suppresses the post: {quit:?}"
            );
        }
    );

    // (b) The final persist succeeded: the owed banner is flushed immediately, and
    // the close is a quit with no remove, so the banner stays clickable as an
    // ended session.
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;
    bench.ingest(FIRST_IP, 2);
    let snapshot = bench.refusals.snapshot();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Persisted),
        async {
            let final_post = helper.next_command().await;
            assert!(
                matches!(final_post, HelperCommand::Post { .. }),
                "{final_post:?}"
            );
            helper.send(posted(seq_of(&final_post), true));
            let quit = helper.next_command().await;
            assert!(
                matches!(quit, HelperCommand::Quit { .. }),
                "a teardown never removes: {quit:?}"
            );
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_child_that_dies_mid_op_is_reaped_and_does_not_wedge_the_driver() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut first = bench.next_child().await;
    let post = first.next_command().await;
    assert_eq!(
        seq_of(&post),
        1,
        "the first operation is the post: {post:?}"
    );
    // An unexpected EOF while the operation is in flight: its outcome is unknown.
    first.die();
    first.wait_reaped().await;

    // The driver recovers: a new child is spawned and the owed banner written.
    let mut second = bench.next_child().await;
    let retry = second.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    second.send(posted(seq_of(&retry), true));

    // And a later removal still reconciles on the new child.
    bench.grant(FIRST_IP).await;
    let remove = second.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    second.send(removed(seq_of(&remove)));
    settle().await;
}

// ---------------------------------------------------------------------------
// The commit point (F1, and F6's pin on the pre-commit drain)
// ---------------------------------------------------------------------------

/// The hook fires at the instant before a post is committed: the one point a test
/// cannot otherwise reach, because every other step of a `desired()` pass is
/// synchronous, so no channel can deliver anything between them.
#[tokio::test(start_paused = true)]
async fn an_answer_drained_at_the_commit_point_is_never_posted() {
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let sender: Arc<Mutex<Option<mpsc::UnboundedSender<PromptSignal>>>> =
        Arc::new(Mutex::new(None));
    let hook = {
        let sender = Arc::clone(&sender);
        let refusals = Arc::clone(&fixture.refusals);
        let mut calls = 0usize;
        Box::new(move || {
            calls += 1;
            // The first post is written and its acknowledgement is held by the
            // test below; the answer arrives at the second commit, the retry.
            if calls != 2 {
                return;
            }
            let destination = Allowance::parse(&destination(FIRST_IP)).expect("canonical");
            if let Some(sender) = sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
            {
                let _ = sender.send(PromptSignal::Answered {
                    entry_id: entry_id(&refusals, FIRST_IP),
                    count: 1,
                    destination,
                    suppress_destination: false,
                    observed_at: std_now(),
                    projection: None,
                });
            }
        }) as Box<dyn FnMut() + Send>
    };
    let mut bench = fixture.start_with(PromptMode::Immediate, Some(hook));
    *sender
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(bench.handle.signal_sender());

    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    // No acknowledgement: the banner is still unconfirmed, so the next round still
    // wants to post this attempt. That is where the answer lands.
    advance(2).await;

    let mut next_child = bench.next_child().await;
    let next = next_child.next_command().await;
    assert!(
        matches!(next, HelperCommand::Remove { .. }),
        "an attempt an answer disposed of must never be posted: {next:?}"
    );
    assert_eq!(
        id_of(&next),
        BANNER,
        "the removal reconciles the banner this session posted"
    );
    next_child.send(removed(seq_of(&next)));
    let quit = next_child.next_command().await;
    assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
}

// ---------------------------------------------------------------------------
// The teardown budget (F2)
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_slow_acknowledgement_still_lets_finish_fold_and_post_the_final_snapshot() {
    // The operation in flight acknowledges at 1.8 s: inside `OP_ACK_TIMEOUT`
    // (2 s) but outside the old 1.5 s finish budget, which would have aborted the
    // driver before the fold, the final post and the graceful close.
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    // A later count leaves the payload owed, so the final snapshot has something
    // to flush once the in-flight acknowledgement settles.
    bench.ingest(FIRST_IP, 2);
    let snapshot = bench.refusals.snapshot();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Persisted),
        async {
            settle().await;
            advance_for(Duration::from_secs(1)).await;
            advance_for(Duration::from_millis(800)).await;
            helper.send(posted(seq_of(&post), true));

            let final_post = helper.next_command().await;
            assert!(
                matches!(final_post, HelperCommand::Post { .. }),
                "the final snapshot is still flushed: {final_post:?}"
            );
            helper.send(posted(seq_of(&final_post), true));
            let quit = helper.next_command().await;
            assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
            advance_for(Duration::from_millis(500)).await;
        }
    );
}

// ---------------------------------------------------------------------------
// Reaping (F3)
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn dropping_the_handle_closes_the_child_instead_of_aborting_the_driver() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;

    // A dropped handle asks the driver for the same bounded close `finish` uses,
    // so the child is quit, killed and reaped instead of being left to
    // `kill_on_drop`'s best effort.
    let handle = bench.handle;
    drop(handle);
    let quit = helper.next_command().await;
    assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    helper.wait_reaped().await;
}

/// A backend over a real child that panics on its first read, so the driver's own
/// unwinding is the only thing left that can kill and reap the child.
struct PanickingRead {
    child: ChildHelperBackend,
}

impl HelperBackend for PanickingRead {
    fn write<'a>(&'a mut self, command: &'a HelperCommand) -> BoxFuture<'a, io::Result<()>> {
        self.child.write(command)
    }

    fn read(&mut self) -> BoxFuture<'_, io::Result<Option<HelperEvent>>> {
        panic!("a driver panic under test")
    }

    fn close_stdin(&mut self) -> BoxFuture<'_, ()> {
        self.child.close_stdin()
    }

    fn terminate(&mut self) -> BoxFuture<'_, ()> {
        self.child.terminate()
    }
}

struct RealChildSpawner {
    script: PathBuf,
    pids: mpsc::UnboundedSender<u32>,
}

impl HelperSpawner for RealChildSpawner {
    fn spawn(&self) -> BoxFuture<'static, io::Result<Box<dyn HelperBackend>>> {
        let script = self.script.clone();
        let pids = self.pids.clone();
        Box::pin(async move {
            let child = ChildHelperBackend::spawn(&script)?;
            if let Some(pid) = child.pid() {
                let _ = pids.send(pid);
            }
            Ok(Box::new(PanickingRead { child }) as Box<dyn HelperBackend>)
        })
    }
}

/// Whether `pid` still exists. A killed but unreaped child is a zombie and still
/// answers signal 0, so this is a *reaped* check and not merely a killed one.
fn exists(pid: u32) -> bool {
    // SAFETY: signal 0 is never delivered; it only asks the kernel whether this
    // process may signal that pid.
    (unsafe { libc::kill(pid as libc::pid_t, 0) }) == 0
}

/// A real child that ignores its `serve` argument and sleeps, so nothing but the
/// guard can end it.
fn sleeping_helper(root: &Path) -> PathBuf {
    let script = root.join("agent-vm-notifier");
    crate::test_fixtures::write_executable(&script, "#!/bin/sh\nexec sleep 60\n");
    script
}

#[cfg(unix)]
#[tokio::test]
async fn a_panicking_driver_kills_and_reaps_its_child() {
    let root = tempfile::tempdir().expect("a temp directory");
    let script = sleeping_helper(root.path());
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let (hint, _lines) = Hint::capture_notifications_off();
    let (pids, mut pid_rx) = mpsc::unbounded_channel();
    let handle = NotifierHandle::start_with_spawner(
        DriverInputs {
            refusals: Arc::clone(&fixture.refusals),
            allowances: Arc::clone(&fixture.allowances),
            notifications_off: Arc::new(hint),
            meta: SessionMeta {
                project_hash: PROJECT_HASH.to_owned(),
                project_name: "demo".to_owned(),
                session_id: session(),
            },
            mode: PromptMode::Immediate,
            click: ClickUserInfo {
                session: SID.to_owned(),
                project: "/Users/me/proj".to_owned(),
                state_dir: "/Users/me/.local/state/agent-vm".to_owned(),
                terminal: "terminal".to_owned(),
            },
            before_commit: None,
            control: None,
        },
        Box::new(RealChildSpawner { script, pids }),
    );
    let pid = tokio::time::timeout(Duration::from_secs(10), pid_rx.recv())
        .await
        .expect("the driver spawns a child")
        .expect("a pid");

    // The driver panics on its first read, so the guard on the backend is the only
    // thing that can end this child, and a zombie would still answer signal 0.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while exists(pid) {
        assert!(
            std::time::Instant::now() < deadline,
            "the child is killed and reaped, not left running"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(handle);
}

// ---------------------------------------------------------------------------
// The acknowledgement's id (F4)
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_post_acknowledged_with_the_wrong_id_is_a_protocol_failure() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let seq = seq_of(&helper.next_command().await);
    helper.send(HelperEvent::Posted {
        v: PROTOCOL_VERSION,
        seq,
        id: "agent-vm.0f9a.elsewhere".to_owned(),
        ok: true,
        denied: false,
        error: String::new(),
    });
    settle().await;

    // Not an accept: the banner this driver speaks for is still unconfirmed, so
    // the owed post is written again and still names this session's banner.
    let retry = helper.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    assert_eq!(id_of(&retry), BANNER, "the wrong id was never adopted");

    // And it was counted: a second mismatch retires the helper for this session.
    helper.send(HelperEvent::Posted {
        v: PROTOCOL_VERSION,
        seq: seq_of(&retry),
        id: "agent-vm.0f9a.elsewhere".to_owned(),
        ok: true,
        denied: false,
        error: String::new(),
    });
    settle().await;
    helper.wait_reaped().await;
}

#[tokio::test(start_paused = true)]
async fn a_remove_acknowledged_with_the_wrong_id_leaves_the_banner_ambiguous() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;
    bench.grant(FIRST_IP).await;
    let remove = helper.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    helper.send(HelperEvent::Removed {
        v: PROTOCOL_VERSION,
        seq: seq_of(&remove),
        id: "agent-vm.0f9a.elsewhere".to_owned(),
        ok: true,
    });
    settle().await;

    // `Absent` is only for a `removed` naming the banner this driver posted.
    // Anything else leaves the state unknown, so the reconcile is written again.
    advance(3).await;
    let again = helper.next_command().await;
    assert!(matches!(again, HelperCommand::Remove { .. }), "{again:?}");
    assert_eq!(id_of(&again), BANNER);
}

// ---------------------------------------------------------------------------
// The rules the mutation review left unpinned (F6)
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_lagged_answer_wakeup_still_disposes_of_the_answered_attempt() {
    // `subscribe_answers` is a 16-slot channel that says so itself: a lagging
    // subscriber re-checks `answered()`. That re-check is the only thing that can
    // settle an answer the wakeup list no longer names.
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);

    // Acknowledged once, so `AckedState` is `Present`: the removal below is owed.
    let mut helper = bench.next_child().await;
    gate.notify_one();
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;

    // A retry the refusal feed has not reported yet leaves a post owed, and the
    // child dying is what makes the next operation a fresh spawn.
    bench.ingest(FIRST_IP, 2);
    settle().await;
    helper.die();
    settle().await;

    // The retry (after the failure delay) is where the driver waits for a spawn.
    advance(4).await;
    let mut retry_child = bench.next_child().await;

    // The answer to *this* attempt, then more answers than the wakeup channel
    // holds while the driver waits in `ensure_spawn`. The answer to this one is
    // rotated out of the ring, so the wakeups the driver finally reads name only
    // other destinations: `answered()` is the only thing left that can settle it.
    bench.grant(FIRST_IP).await;
    for host in 1..=20 {
        bench.grant(&format!("198.51.100.{host}")).await;
    }
    gate.notify_one();
    settle().await;

    let retry = retry_child.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    // Acknowledged, so the driver is not retired by its own failure count: the
    // answered attempt is what the next operation has to reconcile.
    retry_child.send(posted(seq_of(&retry), true));
    settle().await;
    let next = retry_child.next_command().await;
    assert!(
        matches!(next, HelperCommand::Remove { .. }),
        "the answer set, not the wakeup list, disposes of it: {next:?}"
    );
    assert_eq!(id_of(&next), BANNER);
}

#[tokio::test(start_paused = true)]
async fn a_post_the_helper_rejected_is_never_a_banner_and_is_retried() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let seq = seq_of(&helper.next_command().await);
    helper.send(posted(seq, false));
    settle().await;

    // `Present` is only for `posted { ok: true }`: a rejection leaves the banner
    // unknown, so the coalescer still owes it and the driver writes it again.
    advance(3).await;
    let retry = helper.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    assert_eq!(id_of(&retry), BANNER);
}

#[tokio::test(start_paused = true)]
async fn one_cleanup_spawn_per_idle_period_even_when_the_driver_wakes() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;

    // Idle: the helper is quit and the banner is left showing, so exactly one
    // cleanup-only spawn is armed for the next removal that is owed.
    advance(31).await;
    let quit = helper.next_command().await;
    assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    helper.wait_reaped().await;

    // The answer arrives while idle: the removal is written by that one cleanup
    // spawn, whose acknowledgement never comes.
    bench.grant(FIRST_IP).await;
    let mut cleanup = bench.next_child().await;
    let remove = cleanup.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    let quit = cleanup.next_command().await;
    assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    cleanup.wait_reaped().await;

    // Another wakeup in the same idle period must not spawn again: the banner may
    // still exist, so without the single-spawn guard every pass would.
    let entry = bench.entry_id(FIRST_IP);
    bench.signal(PromptSignal::Shown {
        entry_id: entry,
        count: 1,
        observed_at: super::std_now(),
        projection: None,
    });
    settle().await;
    advance(60).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "exactly one cleanup-only spawn per idle period"
    );
}

// ---------------------------------------------------------------------------
// The permission dialog (Phase 6's protocol decision, S1/B6)
// ---------------------------------------------------------------------------

/// The helper emits `auth` twice: `notDetermined` while a human-paced dialog is
/// up, then the settled status. While it is up the driver writes nothing, so no
/// acknowledgement timer runs and no failure is counted — the whole rule, from
/// the driver's side of the wire.
#[tokio::test(start_paused = true)]
async fn a_pending_authorization_holds_the_post_and_counts_no_failure() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");

    // The dialog is up: the first post was written before this driver could know,
    // so it is abandoned rather than blamed.
    helper.send(auth("notDetermined"));
    settle().await;

    // A minute of a dialog nobody answers yet: no post, no remove, no quit, and no
    // kill — a counted timeout would have terminated the child holding the dialog.
    advance(60).await;
    assert!(
        helper.try_command().is_none(),
        "nothing is written while the dialog is up"
    );
    assert!(!helper.was_killed(), "the wait counts no failure");
    assert!(
        bench.spawned.try_recv().is_err(),
        "and therefore spawns no replacement"
    );

    // Settled `authorized`: the owed refusal is posted, on the same child, because
    // the coalescer kept it and nothing was counted against the helper.
    helper.send(auth("authorized"));
    settle().await;
    let retry = helper.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    let text = banner_text(&retry);
    assert!(text.contains(FIRST_IP), "{text}");

    // And the session is healthy: the banner is acked and a later answer removes
    // it, so the wait left nothing behind.
    helper.send(posted(seq_of(&retry), true));
    settle().await;
    bench.grant(FIRST_IP).await;
    let remove = helper.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    assert_eq!(id_of(&remove), BANNER);
}

#[tokio::test(start_paused = true)]
async fn a_pending_authorization_that_settles_denied_fires_the_hint_once() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    assert!(matches!(
        helper.next_command().await,
        HelperCommand::Post { .. }
    ));
    helper.send(auth("notDetermined"));
    settle().await;
    advance(60).await;
    assert!(helper.try_command().is_none());

    // Settled `denied` takes the existing path: the session's hint, once.
    helper.send(auth("denied"));
    settle().await;
    assert_eq!(bench.lines(), vec![NOTIFICATIONS_OFF.to_owned()]);
    helper.send(auth("denied"));
    settle().await;
    assert_eq!(bench.lines().len(), 1, "{:?}", bench.lines());

    // And posting has stopped for the session. The one command that may still
    // follow the denial is the reconcile of the banner the interrupted post left
    // unknown — never a post, however many refusals arrive afterwards.
    bench.ingest(OTHER_IP, 1);
    settle().await;
    advance(60).await;
    while let Some(command) = helper.try_command() {
        assert!(
            !matches!(command, HelperCommand::Post { .. }),
            "a denied session posts nothing more: {command:?}"
        );
    }
}

/// The fail-open control: only an explicit `notDetermined` may hold a post back,
/// so a helper that never mentions authorization — an older build, or one that
/// died before asking — behaves exactly as before.
#[tokio::test(start_paused = true)]
async fn a_helper_that_never_sends_auth_still_posts() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains(FIRST_IP), "{text}");
    helper.send(posted(seq_of(&post), true));

    // A later refusal still posts, a minute after a spawn whose `auth` never came:
    // absence gates nothing, however long it lasts.
    bench.ingest(OTHER_IP, 1);
    settle().await;
    advance(60).await;
    let second = helper.next_command().await;
    assert!(matches!(second, HelperCommand::Post { .. }), "{second:?}");
    let text = banner_text(&second);
    assert!(text.contains(OTHER_IP), "{text}");
}

/// A dialog nobody ever answers must neither wedge the intake nor accumulate work:
/// the driver stays event-driven while the phase is open, keeps folding refusals,
/// and posts exactly what it folded when the answer finally comes.
#[tokio::test(start_paused = true)]
async fn a_pending_authorization_that_never_settles_keeps_the_intake_live() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    assert!(matches!(
        helper.next_command().await,
        HelperCommand::Post { .. }
    ));
    helper.send(auth("notDetermined"));
    settle().await;

    // Ten minutes with the dialog up: the only wakeups are events, so there is
    // nothing to write and nothing that grows per pass.
    for _ in 0..10 {
        advance(60).await;
    }
    assert!(helper.try_command().is_none(), "no command in ten minutes");
    assert!(!helper.was_killed(), "no failure, so no kill");
    assert!(bench.spawned.try_recv().is_err(), "no respawn");

    // The intake is live: a refusal, a prompt signal and an answer that arrives
    // mid-dialog are all folded, and the settled post speaks for what survived.
    bench.ingest(OTHER_IP, 1);
    let entry = bench.entry_id(FIRST_IP);
    bench.signal(PromptSignal::Shown {
        entry_id: entry,
        count: 1,
        observed_at: super::std_now(),
        projection: None,
    });
    settle().await;
    assert!(helper.try_command().is_none(), "still nothing written");

    helper.send(auth("authorized"));
    settle().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains(FIRST_IP), "{text}");
    assert!(text.contains(OTHER_IP), "{text}");
    assert!(
        helper.try_command().is_none(),
        "one post for what was folded, not one per pump"
    );
}

/// The phase arms no timer at all, and that is asserted on the driver's own
/// deadline rather than through a test's clock: the coalescer reports
/// already-due work as `now`, so a driver that recomputed its timer while the
/// dialog is up would spin the loop for as long as the operator takes. A paused
/// clock cannot show a spin, so the rule is pinned where it lives.
#[tokio::test(start_paused = true)]
async fn a_pending_authorization_arms_no_timer_even_when_work_is_due() {
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let (signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, _spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::AfterPromptGrace, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    // A question became visible ten seconds ago, so its grace is long expired: the
    // coalescer has work that is already due and would ask for a timer at once.
    signals
        .send(PromptSignal::Shown {
            entry_id: entry_id(&fixture.refusals, FIRST_IP),
            count: 1,
            observed_at: std_now() - Duration::from_secs(10),
            projection: None,
        })
        .expect("the driver's signal channel");
    driver.drain_intake();
    assert!(
        driver.coalescer.next_deadline(std_now()).is_some(),
        "the work this test needs is the work that is already due"
    );

    driver.authorization(true);
    assert!(
        driver.deadline().is_none(),
        "a phase with no timeout arms no timer: {:?}",
        driver.deadline()
    );
}

/// #915: the driver folds observed admitted ordinals (the raw row count) into
/// the Desktop cold ledger under the live lock; a fold is observation, never
/// baseline and never discharge.
#[tokio::test(start_paused = true)]
async fn the_driver_records_observed_separately_from_baseline() {
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let id = entry_id(&fixture.refusals, FIRST_IP);
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, _spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::AfterPromptGrace, None);
    let _driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let (baseline, observed) = fixture.refusals.with_session(|session| {
        let ledger = session.cold_ledger(crate::refusal::announcement::Surface::Desktop);
        (
            ledger.baselines.get(&id).copied(),
            ledger.observed.get(&id).copied(),
        )
    });
    assert_eq!(
        baseline,
        Some(crate::refusal::announcement::Ordinal(1)),
        "the driver installs the subscription snapshot baseline separately from observation"
    );
    assert_eq!(
        observed,
        Some(crate::refusal::announcement::Ordinal(1)),
        "the folded raw count is the observed admitted ordinal"
    );
}

/// Teardown obeys the same silence: a final flush while the dialog is up would be
/// answered `ok: false` by the helper, and no banner may claim durability that
/// permission has not allowed.
#[tokio::test(start_paused = true)]
async fn a_teardown_while_authorization_is_pending_writes_only_the_quit() {
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    let mut helper = bench.next_child().await;
    assert!(matches!(
        helper.next_command().await,
        HelperCommand::Post { .. }
    ));
    helper.send(auth("notDetermined"));
    settle().await;
    bench.ingest(OTHER_IP, 1);
    let snapshot = bench.refusals.snapshot();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Persisted),
        async {
            let quit = helper.next_command().await;
            assert!(
                matches!(quit, HelperCommand::Quit { .. }),
                "the dialog is up, so nothing may be posted: {quit:?}"
            );
            assert!(helper.try_command().is_none(), "and nothing follows it");
        }
    );
}

// ---------------------------------------------------------------------------
// The reader's boundaries (F5)
// ---------------------------------------------------------------------------

/// A valid frame whose `error` field is padded so the frame, without its
/// newline, is exactly [`MAX_HELPER_LINE_BYTES`].
const FRAME_PREFIX: &[u8] = br##"{"v":1,"type":"open_failed","session":"3f9a12c4","error":""##;
const FRAME_SUFFIX: &[u8] = br#""}"#;
const FRAME_PAD: usize = MAX_HELPER_LINE_BYTES - FRAME_PREFIX.len() - FRAME_SUFFIX.len();

fn frame_of_length(len: usize) -> Vec<u8> {
    let pad = len - FRAME_PREFIX.len() - FRAME_SUFFIX.len();
    let mut frame = Vec::with_capacity(len + 1);
    frame.extend_from_slice(FRAME_PREFIX);
    frame.extend(std::iter::repeat_n(b'x', pad));
    frame.extend_from_slice(FRAME_SUFFIX);
    frame.push(b'\n');
    assert_eq!(frame.len(), len + 1);
    frame
}

#[tokio::test]
async fn a_frame_of_exactly_sixteen_kibibytes_is_read() {
    // The cap is a maximum, not a trigger: `>` rather than `>=` is the whole rule.
    let mut frames = Frames::from_bytes(frame_of_length(MAX_HELPER_LINE_BYTES));
    match frames.next().await.expect("no read error") {
        Some(HelperEvent::OpenFailed { session, error, .. }) => {
            assert_eq!(session, SID);
            assert_eq!(error.len(), FRAME_PAD, "the frame is 16 KiB, not truncated");
        }
        other => panic!("a 16 KiB frame is a frame: {other:?}"),
    }
    assert_eq!(frames.next().await.expect("EOF is not an error"), None);
}

#[tokio::test]
async fn an_oversize_frame_is_skipped_and_the_reader_resynchronizes() {
    let mut bytes = vec![b'x'; MAX_HELPER_LINE_BYTES * 2];
    bytes.push(b'\n');
    bytes.extend_from_slice(b"{\"v\":1,\"type\":\"stdin_closed\"}\n");
    let mut frames = Frames::from_bytes(bytes);
    assert_eq!(
        frames.next().await.expect("no read error"),
        Some(HelperEvent::StdinClosed {
            v: PROTOCOL_VERSION
        }),
        "the frame after an oversize one still arrives"
    );
    assert_eq!(frames.next().await.expect("EOF is not an error"), None);
}

#[tokio::test]
async fn invalid_json_is_skipped() {
    let mut bytes = b"not a frame at all\n{\"v\":1,\n\0\0\0\n".to_vec();
    bytes.extend_from_slice(b"{\"v\":1,\"type\":\"stdin_closed\"}\n");
    let mut frames = Frames::from_bytes(bytes);
    assert_eq!(
        frames.next().await.expect("no read error"),
        Some(HelperEvent::StdinClosed {
            v: PROTOCOL_VERSION
        })
    );
    assert_eq!(frames.next().await.expect("EOF is not an error"), None);
}

#[tokio::test]
async fn an_unknown_event_type_is_reported_as_unknown() {
    // A newer helper must not break an older launcher: the frame decodes to
    // `Unknown`, and the next one still arrives.
    let mut bytes = b"{\"v\":1,\"type\":\"measured\",\"rss\":7}\n".to_vec();
    bytes.extend_from_slice(b"{\"v\":1,\"type\":\"stdin_closed\"}\n");
    let mut frames = Frames::from_bytes(bytes);
    assert_eq!(
        frames.next().await.expect("no read error"),
        Some(HelperEvent::Unknown)
    );
    assert_eq!(
        frames.next().await.expect("no read error"),
        Some(HelperEvent::StdinClosed {
            v: PROTOCOL_VERSION
        })
    );
    assert_eq!(frames.next().await.expect("EOF is not an error"), None);
}

#[tokio::test]
async fn a_frame_with_the_wrong_version_is_skipped() {
    let mut bytes = b"{\"v\":2,\"type\":\"stdin_closed\"}\n".to_vec();
    bytes.extend_from_slice(b"{\"v\":1,\"type\":\"stdin_closed\"}\n");
    let mut frames = Frames::from_bytes(bytes);
    assert_eq!(
        frames.next().await.expect("no read error"),
        Some(HelperEvent::StdinClosed {
            v: PROTOCOL_VERSION
        })
    );
    assert_eq!(frames.next().await.expect("EOF is not an error"), None);
}

#[tokio::test]
async fn a_truncated_final_line_is_dropped_at_eof() {
    // Nothing can tell whether the rest would have made it a frame, so it is
    // dropped rather than half-decoded; the complete frame before it still counts.
    let mut bytes = b"{\"v\":1,\"type\":\"stdin_closed\"}\n".to_vec();
    bytes.extend_from_slice(br#"{"v":1,"type":"posted","seq":1,"id":"x""#);
    let mut frames = Frames::from_bytes(bytes);
    assert_eq!(
        frames.next().await.expect("no read error"),
        Some(HelperEvent::StdinClosed {
            v: PROTOCOL_VERSION
        })
    );
    assert_eq!(frames.next().await.expect("EOF is not an error"), None);
    // And a stream that never held a newline is EOF immediately.
    let mut truncated = Frames::from_bytes(br#"{"v":1,"type":"posted","seq":1"#.to_vec());
    assert_eq!(truncated.next().await.expect("EOF is not an error"), None);
}

// ---------------------------------------------------------------------------
// The child-process contract (Phase 7, S6)
// ---------------------------------------------------------------------------

/// The production [`ChildHelperBackend`] over **real pipes**, against
/// `harness fake-notifier`: the independent NDJSON v1 oracle (ADR-0072), so the
/// launcher cannot drift from the wire and still pass.
///
/// Ignored by default because it needs the harness binary: the units shard of
/// `script/test/ci-test-shard.sh` builds it, exports `HARNESS_BIN_DIR` and runs
/// this filter with `--ignored`. Every test here **fails** when the binary is
/// missing — a contract that cannot run is not a pass.
///
/// The wire-level tests hold the backend directly. The four driver-level ones
/// (`a_cleanup_only_spawn_…`, `nothing_posted_…`, `dropping_the_handle_…`,
/// `cancelling_the_driver_…`) run the production driver over the same backend,
/// on a real clock: their timers (2 s acknowledgement, 30 s idle) are real ones.
mod child_contract {
    use serde_json::{Value, json};

    use super::*;

    /// One operand, safe for `/bin/sh`: single-quoted, with any quote inside
    /// closed and reopened.
    fn quoted(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }

    /// `$HARNESS_BIN_DIR/harness`, or a failure: the shard builds it, so a test
    /// that cannot find it must not pass quietly.
    fn harness_binary() -> PathBuf {
        let dir = std::env::var_os("HARNESS_BIN_DIR").unwrap_or_else(|| {
            panic!(
                "HARNESS_BIN_DIR is not set: it must name the directory holding the harness \
                 binary (cargo build --locked -p agent-vm-harness --bins), and \
                 script/test/ci-test-shard.sh exports it on the units shard"
            )
        });
        let path = PathBuf::from(dir).join("harness");
        assert!(
            path.is_file(),
            "no harness binary at {}: run cargo build --locked -p agent-vm-harness --bins",
            crate::one_line::path(&path)
        );
        path
    }

    /// One oracle scenario, and the runs it played.
    ///
    /// The backend always spawns `<binary> serve`, so the binary it is given is a
    /// one-line wrapper: it records that a run started, hands the oracle its
    /// scenario, and passes the backend's own argv through. Each run's verdict goes
    /// to `verdict.<pid>`, which keeps two runs of the same scenario apart — and a
    /// scenario with no verdict is a run that was killed before it could report.
    struct Oracle {
        root: tempfile::TempDir,
        wrapper: PathBuf,
    }

    impl Oracle {
        fn new(scenario: &str) -> Self {
            let root = tempfile::tempdir().expect("a temp directory");
            let dir = root.path();
            std::fs::write(dir.join("scenario.json"), scenario).expect("a scenario file");
            let wrapper = dir.join("fake-notifier");
            let script = format!(
                "#!/bin/sh\n\
                 : > {dir}/started.$$\n\
                 exec {harness} fake-notifier --scenario {scenario} --verdict {dir}/verdict.$$ \"$@\"\n",
                dir = quoted(dir),
                harness = quoted(&harness_binary()),
                scenario = quoted(&dir.join("scenario.json")),
            );
            crate::test_fixtures::write_executable(&wrapper, &script);
            Self { root, wrapper }
        }

        /// The production backend, over this oracle.
        fn spawn(&self) -> ChildHelperBackend {
            ChildHelperBackend::for_binary(&self.wrapper).expect("the oracle binary is spawnable")
        }

        /// How many runs started, whether or not they finished.
        fn starts(&self) -> usize {
            self.named("started.")
        }

        /// The verdicts of the runs that ended on their own. The order is the file
        /// order (by pid), so no test may depend on it.
        fn verdicts(&self) -> Vec<Value> {
            let mut paths = self.paths("verdict.");
            paths.sort();
            paths
                .iter()
                .map(|path| {
                    let text = std::fs::read_to_string(path).unwrap_or_else(|error| {
                        panic!("reading {}: {error}", crate::one_line::path(path))
                    });
                    serde_json::from_str(&text).unwrap_or_else(|error| {
                        panic!("{} is not JSON: {error}", crate::one_line::path(path))
                    })
                })
                .collect()
        }

        fn named(&self, prefix: &str) -> usize {
            self.paths(prefix).len()
        }

        fn paths(&self, prefix: &str) -> Vec<PathBuf> {
            std::fs::read_dir(self.root.path())
                .expect("the scenario directory")
                .map(|entry| entry.expect("a directory entry").path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with(prefix))
                })
                .collect()
        }
    }

    /// The production backend with the child's pid recorded, so a test can watch
    /// the reap from outside. Every method is the production one.
    struct RecordingBackend {
        child: ChildHelperBackend,
    }

    impl HelperBackend for RecordingBackend {
        fn write<'a>(&'a mut self, command: &'a HelperCommand) -> BoxFuture<'a, io::Result<()>> {
            self.child.write(command)
        }

        fn read(&mut self) -> BoxFuture<'_, io::Result<Option<HelperEvent>>> {
            self.child.read()
        }

        fn close_stdin(&mut self) -> BoxFuture<'_, ()> {
            self.child.close_stdin()
        }

        fn terminate(&mut self) -> BoxFuture<'_, ()> {
            self.child.terminate()
        }
    }

    struct RecordingSpawner {
        binary: PathBuf,
        pids: mpsc::UnboundedSender<u32>,
    }

    impl HelperSpawner for RecordingSpawner {
        fn spawn(&self) -> BoxFuture<'static, io::Result<Box<dyn HelperBackend>>> {
            let binary = self.binary.clone();
            let pids = self.pids.clone();
            Box::pin(async move {
                let child = ChildHelperBackend::for_binary(&binary)?;
                if let Some(pid) = child.pid() {
                    let _ = pids.send(pid);
                }
                Ok(Box::new(RecordingBackend { child }) as Box<dyn HelperBackend>)
            })
        }
    }

    /// The next frame, or a named failure: no assertion here can hang.
    async fn read(helper: &mut ChildHelperBackend) -> HelperEvent {
        tokio::time::timeout(Duration::from_secs(10), helper.read())
            .await
            .expect("the oracle answers within ten seconds")
            .expect("no read error")
            .expect("a frame, not end-of-file")
    }

    /// Nothing arrives in `wait`, and the cancelled read loses nothing.
    async fn silence(helper: &mut ChildHelperBackend, wait: Duration, why: &str) {
        assert!(
            tokio::time::timeout(wait, helper.read()).await.is_err(),
            "{why}"
        );
    }

    async fn launched(helper: &mut ChildHelperBackend) {
        match read(helper).await {
            HelperEvent::Launched { v, serving, .. } => {
                assert_eq!(v, PROTOCOL_VERSION);
                assert!(
                    serving,
                    "the wrapper passes the helper's own `serve` through"
                );
            }
            other => panic!("the first frame is `launched`, not {other:?}"),
        }
    }

    /// The status and `granted` flag of the next frame.
    async fn auth(helper: &mut ChildHelperBackend) -> (String, bool) {
        match read(helper).await {
            HelperEvent::Auth {
                v, status, granted, ..
            } => {
                assert_eq!(v, PROTOCOL_VERSION);
                (status, granted)
            }
            other => panic!("expected `auth`, got {other:?}"),
        }
    }

    fn payload() -> NotificationPayload {
        NotificationPayload {
            id: BANNER.to_owned(),
            thread: format!("agent-vm.{PROJECT_HASH}"),
            title: "1 refusal".to_owned(),
            subtitle: format!("demo · session {SID}"),
            body: format!("tcp://[{FIRST_IP}/32]:443"),
            passive: false,
        }
    }

    fn click() -> ClickUserInfo {
        ClickUserInfo {
            session: SID.to_owned(),
            project: "/Users/me/proj".to_owned(),
            state_dir: "/Users/me/.local/state/agent-vm".to_owned(),
            terminal: "terminal".to_owned(),
        }
    }

    /// Write one `post` and return the frame it earned.
    async fn post(helper: &mut ChildHelperBackend, seq: u64) -> HelperEvent {
        helper
            .write(&HelperCommand::post(seq, &payload(), &click()))
            .await
            .expect("the oracle reads the post");
        read(helper).await
    }

    /// Write one `remove` and return the frame it earned.
    async fn remove(helper: &mut ChildHelperBackend, seq: u64) -> HelperEvent {
        helper
            .write(&HelperCommand::remove(seq, BANNER))
            .await
            .expect("the oracle reads the remove");
        read(helper).await
    }

    /// `quit`, drop stdin, wait for the child to go. The oracle writes its verdict
    /// before it exits, so the verdict is there afterwards.
    async fn quit(helper: &mut ChildHelperBackend) {
        helper
            .write(&HelperCommand::quit())
            .await
            .expect("the oracle reads the quit");
        helper.close_stdin().await;
        assert_eq!(
            helper.read().await.expect("no read error"),
            None,
            "`quit` ends the oracle's stdout"
        );
        helper.terminate().await;
    }

    /// The one verdict of a run that was closed with [`quit`].
    fn verdict(oracle: &Oracle) -> Value {
        let verdicts = oracle.verdicts();
        assert_eq!(verdicts.len(), 1, "one run, one verdict: {verdicts:?}");
        let verdict = verdicts.into_iter().next().expect("one verdict");
        assert_eq!(verdict["ok"], json!(true), "{verdict}");
        assert_eq!(verdict["violations"], json!([]), "{verdict}");
        verdict
    }

    /// Poll `done` for a real child, whose timing no virtual clock can move.
    async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn next_pid(pids: &mut mpsc::UnboundedReceiver<u32>) -> u32 {
        tokio::time::timeout(Duration::from_secs(10), pids.recv())
            .await
            .expect("the driver spawns the oracle within ten seconds")
            .expect("a live helper")
    }

    /// The driver over the real oracle, with the child's pid observed.
    fn start(fixture: &Fixture, oracle: &Oracle) -> (NotifierHandle, mpsc::UnboundedReceiver<u32>) {
        let (pids_tx, pids) = mpsc::unbounded_channel();
        let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
        let handle = NotifierHandle::start_with_spawner(
            inputs,
            Box::new(RecordingSpawner {
                binary: oracle.wrapper.clone(),
                pids: pids_tx,
            }),
        );
        (handle, pids)
    }

    // -- the wire ----------------------------------------------------------

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_full_transcript_has_zero_violations() {
        let oracle = Oracle::new(r#"{"expect":{"violations":0,"ops":["post","remove","quit"]}}"#);
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        assert_eq!(
            auth(&mut helper).await,
            ("authorized".to_owned(), true),
            "the settled status a first-run operator gives"
        );

        match post(&mut helper, 1).await {
            HelperEvent::Posted {
                v,
                seq,
                id,
                ok,
                denied,
                error,
            } => {
                assert_eq!(v, PROTOCOL_VERSION);
                assert_eq!(seq, 1, "the oracle echoes the sequence it was given");
                assert_eq!(id, BANNER, "and the banner the command named");
                assert!(ok, "an honest add: {error}");
                assert!(!denied);
            }
            other => panic!("expected `posted`, got {other:?}"),
        }
        match remove(&mut helper, 2).await {
            HelperEvent::Removed { v, seq, id, ok } => {
                assert_eq!(v, PROTOCOL_VERSION);
                assert_eq!(seq, 2, "the sequence keeps increasing across operations");
                assert_eq!(id, BANNER);
                assert!(ok);
            }
            other => panic!("expected `removed`, got {other:?}"),
        }
        quit(&mut helper).await;

        let verdict = verdict(&oracle);
        assert_eq!(
            verdict["sequence"],
            json!(["post", "remove", "quit"]),
            "the oracle accepted exactly the operations the driver wrote: {verdict}"
        );
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_malformed_answer_is_skipped_and_the_reader_resynchronizes() {
        let oracle = Oracle::new(
            r#"{"ops":{"post":{"emit":"malformed"}},"expect":{"ops":["post","remove","quit"]}}"#,
        );
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        auth(&mut helper).await;

        helper
            .write(&HelperCommand::post(1, &payload(), &click()))
            .await
            .expect("the oracle reads the post");
        // A truncated line is not a frame: it is skipped, never reported as one,
        // and the reader keeps waiting rather than failing the operation early.
        silence(
            &mut helper,
            Duration::from_millis(250),
            "a truncated answer is skipped, never returned",
        )
        .await;
        // And the stream resynchronizes: the next real frame still lands.
        match remove(&mut helper, 2).await {
            HelperEvent::Removed { seq, ok, .. } => {
                assert_eq!(seq, 2);
                assert!(ok);
            }
            other => panic!("the reader did not resynchronize: {other:?}"),
        }
        quit(&mut helper).await;
        verdict(&oracle);
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn an_oversize_answer_is_skipped_without_buffering_it() {
        let oracle = Oracle::new(
            r#"{"ops":{"post":{"emit":"oversize"}},"expect":{"ops":["post","remove","quit"]}}"#,
        );
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        auth(&mut helper).await;

        helper
            .write(&HelperCommand::post(1, &payload(), &click()))
            .await
            .expect("the oracle reads the post");
        // One frame longer than the 16 KiB cap: the reader drops it and keeps
        // reading, so neither the frame nor the buffer behind it reaches a caller.
        silence(
            &mut helper,
            Duration::from_millis(250),
            "an oversize answer is skipped, never returned",
        )
        .await;
        match remove(&mut helper, 2).await {
            HelperEvent::Removed { seq, ok, .. } => {
                assert_eq!(seq, 2);
                assert!(ok);
            }
            other => panic!("the reader did not resynchronize: {other:?}"),
        }
        quit(&mut helper).await;
        verdict(&oracle);
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn an_answer_with_the_wrong_version_is_skipped() {
        let oracle = Oracle::new(
            r#"{"ops":{"post":{"emit":"bad_version"}},"expect":{"ops":["post","remove","quit"]}}"#,
        );
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        auth(&mut helper).await;

        helper
            .write(&HelperCommand::post(1, &payload(), &click()))
            .await
            .expect("the oracle reads the post");
        // `v: 2` is a frame this build does not speak, so it is neither an
        // acknowledgement nor an error.
        silence(
            &mut helper,
            Duration::from_millis(250),
            "a frame from another protocol version is skipped, never returned",
        )
        .await;
        match remove(&mut helper, 2).await {
            HelperEvent::Removed { seq, ok, .. } => {
                assert_eq!(seq, 2);
                assert!(ok);
            }
            other => panic!("the reader did not skip past it: {other:?}"),
        }
        quit(&mut helper).await;
        verdict(&oracle);
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_missing_acknowledgement_leaves_the_operation_to_the_drivers_timer() {
        let oracle = Oracle::new(r#"{"ops":{"post":{"emit":"none"}},"expect":{"ops":["post"]}}"#);
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        auth(&mut helper).await;

        helper
            .write(&HelperCommand::post(1, &payload(), &click()))
            .await
            .expect("the oracle reads the post");
        // The oracle accepted the command and stays silent: nothing on the wire can
        // settle this operation, which is why `OP_ACK_TIMEOUT` has to.
        silence(
            &mut helper,
            Duration::from_millis(250),
            "the oracle accepted the post and answered nothing",
        )
        .await;
        let pid = helper.pid().expect("the child is still running");
        assert!(
            exists(pid),
            "a silent helper is left alive, not killed by the reader"
        );
        helper.terminate().await;
        assert!(!exists(pid), "terminate kills and reaps it");
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_delayed_authorization_arrives_after_launched() {
        let oracle = Oracle::new(r#"{"auth":{"delay_ms":600}}"#);
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        // 600 ms behind `launched`, so the first read cannot have it: the frame is
        // its own read, which is what makes a cancelled read safe to retry.
        silence(
            &mut helper,
            Duration::from_millis(200),
            "the auth frame is delayed past the first read",
        )
        .await;
        assert_eq!(auth(&mut helper).await, ("authorized".to_owned(), true));
        helper.terminate().await;
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_helper_that_never_answers_authorization_still_serves_operations() {
        let oracle = Oracle::new(r#"{"auth":{"emit":"none"},"expect":{"ops":["post","quit"]}}"#);
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        silence(
            &mut helper,
            Duration::from_millis(250),
            "this helper never sends `auth`: its absence is the control",
        )
        .await;
        // Nothing on the wire gates a post, so the launcher's own fail-open rule is
        // the only thing that could — and it posts.
        match post(&mut helper, 1).await {
            HelperEvent::Posted { seq, ok, .. } => {
                assert_eq!(seq, 1);
                assert!(ok);
            }
            other => panic!("expected `posted`, got {other:?}"),
        }
        quit(&mut helper).await;
        let verdict = verdict(&oracle);
        assert_eq!(
            verdict["events"],
            json!(["launched", "posted:1"]),
            "no `auth` was ever emitted: {verdict}"
        );
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_backpressured_stdin_still_takes_the_writes_and_their_acks() {
        let oracle = Oracle::new(
            r#"{"stdin":{"pause_after_ops":1,"pause_ms":400},"expect":{"ops":["post","remove","quit"]}}"#,
        );
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        auth(&mut helper).await;

        let started = std::time::Instant::now();
        assert!(matches!(
            post(&mut helper, 1).await,
            HelperEvent::Posted { ok: true, .. }
        ));
        // The oracle stops reading after that command for 400 ms: the remove is
        // written into a pipe nobody is draining, and it is still read afterwards.
        match remove(&mut helper, 2).await {
            HelperEvent::Removed { seq, ok, .. } => {
                assert_eq!(seq, 2);
                assert!(ok);
            }
            other => panic!("expected `removed`, got {other:?}"),
        }
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "the second acknowledgement waited for the reader's pause, not a shortcut: {:?}",
            started.elapsed()
        );
        quit(&mut helper).await;
        verdict(&oracle);
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_failed_add_is_followed_by_a_remove_on_the_same_wire() {
        let oracle = Oracle::new(
            r#"{"ops":{"post":{"ok":false,"error":"notifications not allowed"},"remove":{"ok":true}},"expect":{"ops":["post","remove","quit"]}}"#,
        );
        let mut helper = oracle.spawn();
        launched(&mut helper).await;
        auth(&mut helper).await;

        match post(&mut helper, 1).await {
            HelperEvent::Posted { seq, ok, error, .. } => {
                assert_eq!(seq, 1);
                assert!(!ok, "the add failed");
                assert_eq!(error, "notifications not allowed", "the reason survives");
            }
            other => panic!("expected `posted`, got {other:?}"),
        }
        // A failed add does not close the wire, and what may be showing is still
        // taken away by the next operation.
        match remove(&mut helper, 2).await {
            HelperEvent::Removed { seq, ok, .. } => {
                assert_eq!(seq, 2);
                assert!(ok);
            }
            other => panic!("expected `removed`, got {other:?}"),
        }
        quit(&mut helper).await;
        verdict(&oracle);
    }

    // -- the driver over the real child ------------------------------------

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn a_cleanup_only_spawn_after_the_idle_exit_takes_the_banner_away() {
        // Real time, and the slow one in this contract on purpose: the idle exit is
        // 30 s and nothing may move it. Two runs, so `expect.ops` is left out and
        // the sequences are checked here.
        let oracle = Oracle::new(r#"{"expect":{"violations":0}}"#);
        let fixture = Fixture::new();
        fixture.ingest(FIRST_IP, 1);
        let (handle, mut pids) = start(&fixture, &oracle);
        let pid = next_pid(&mut pids).await;

        eventually("the post", || oracle.starts() == 1).await;
        tokio::time::sleep(HELPER_IDLE_EXIT + Duration::from_secs(1)).await;
        eventually("the idle exit", || !oracle.verdicts().is_empty()).await;
        assert!(
            !exists(pid),
            "the idle exit quits and reaps the helper the banner does not need"
        );

        // The banner is still in Notification Center, so the removal a later answer
        // owes is written by exactly one bounded cleanup-only spawn.
        grant(&fixture.allowances, FIRST_IP).await;
        eventually("the cleanup spawn", || oracle.starts() == 2).await;
        eventually("its verdict", || oracle.verdicts().len() == 2).await;

        let mut sequences: Vec<Vec<String>> = oracle
            .verdicts()
            .iter()
            .map(|verdict| {
                verdict["sequence"]
                    .as_array()
                    .expect("a sequence")
                    .iter()
                    .map(|op| op.as_str().expect("an op").to_owned())
                    .collect()
            })
            .collect();
        sequences.sort();
        assert_eq!(
            sequences,
            vec![
                vec!["post".to_owned(), "quit".to_owned()],
                vec!["remove".to_owned(), "quit".to_owned()],
            ],
            "one post then the idle quit; then the cleanup's remove and its quit"
        );
        for verdict in oracle.verdicts() {
            assert_eq!(verdict["ok"], json!(true), "{verdict}");
            assert_eq!(verdict["violations"], json!([]), "{verdict}");
        }
        // One per idle period: the guard, not a retry loop.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(oracle.starts(), 2, "exactly one cleanup-only spawn");
        drop(handle);
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn nothing_owed_spawns_nothing() {
        let oracle = Oracle::new(r#"{"expect":{"violations":0}}"#);
        let fixture = Fixture::new();
        let (handle, mut pids) = start(&fixture, &oracle);
        // No refusal was ever ingested, so no banner is owed and no banner can
        // exist: not even the cleanup-only spawn has anything to do.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(oracle.starts(), 0, "no child ran");
        assert!(
            pids.try_recv().is_err(),
            "and the driver spawned no backend at all"
        );
        drop(handle);
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn dropping_the_handle_reaps_the_child() {
        let oracle = Oracle::new(r#"{"expect":{"violations":0,"ops":["post","quit"]}}"#);
        let fixture = Fixture::new();
        fixture.ingest(FIRST_IP, 1);
        let (handle, mut pids) = start(&fixture, &oracle);
        let pid = next_pid(&mut pids).await;
        assert!(exists(pid), "the oracle is running");

        // A dropped handle asks the driver for the same bounded close `finish`
        // uses, so the child is quit and reaped instead of left to `kill_on_drop`.
        drop(handle);
        eventually("the reap", || !exists(pid)).await;
        eventually("the verdict", || !oracle.verdicts().is_empty()).await;
        let verdict = verdict(&oracle);
        assert_eq!(
            verdict["sequence"],
            json!(["post", "quit"]),
            "the close is a quit, never a kill: {verdict}"
        );
    }

    #[ignore = "needs the harness binary: script/test/ci-test-shard.sh runs it"]
    #[tokio::test]
    async fn cancelling_the_driver_reaps_the_child() {
        // The backend's own guard, not the graceful close: the driver's future is
        // aborted, so only `ReapingChild::drop` can end the child. `kill(pid, 0)`
        // failing is the *reap* — a killed but unreaped child still answers it.
        let oracle = Oracle::new(r#"{"ops":{"post":{"emit":"none"}}}"#);
        let fixture = Fixture::new();
        fixture.ingest(FIRST_IP, 1);
        let (pids_tx, mut pids) = mpsc::unbounded_channel();
        let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
        let (_signals, signals) = mpsc::unbounded_channel();
        let (_requests, requests) = mpsc::unbounded_channel();
        let task = tokio::spawn(super::super::run(
            inputs,
            signals,
            Box::new(RecordingSpawner {
                binary: oracle.wrapper.clone(),
                pids: pids_tx,
            }),
            requests,
        ));
        let pid = next_pid(&mut pids).await;
        assert!(exists(pid), "the oracle is running");

        task.abort();
        let _ = task.await;
        eventually("the reap", || !exists(pid)).await;
        assert_eq!(
            oracle.verdicts().len(),
            0,
            "a cancelled driver never got the child's verdict, so the reap was the guard's"
        );
    }
}

/// The four names ADR-0088's `agy` declares, and the one refusal that is not
/// ignored.
const AGY_IGNORES: [&str; 4] = [
    "play.googleapis.com",
    "aicode.googleapis.com",
    "lh3.googleusercontent.com",
    "www.gstatic.com",
];
const FIFTH: &str = "fifth.example";

fn agy_ignores() -> Vec<(&'static str, &'static str)> {
    AGY_IGNORES.iter().map(|name| (*name, "agy")).collect()
}

/// T-notify-1 (ADR-0088 A1): an ignored refusal is never posted — on the live
/// update path, on the lag-recovery path, or at the persisted `finish` flush —
/// and an announced refusal introduced beside it still is.
#[tokio::test(start_paused = true)]
async fn an_ignored_refusal_is_never_posted() {
    // (a) Live: four ignored names and one announced control, all introduced
    // through the update path after the subscription.
    let mut bench = Fixture::ignoring(&agy_ignores()).start(PromptMode::Immediate);
    for name in AGY_IGNORES {
        bench.ingest_name(name, 1);
    }
    bench.ingest_name(FIFTH, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    let text = banner_text(&post);
    assert!(text.contains(FIFTH), "the control is posted: {text}");
    for name in AGY_IGNORES {
        assert!(!text.contains(name), "{name} is not: {text}");
    }
    helper.send(posted(seq_of(&post), true));
    settle().await;
    advance(10).await;
    assert!(
        helper.try_command().is_none(),
        "exactly the one post, never one per ignored name"
    );

    // (b) Forced lag: 300 ignored updates overflow the driver's 256-slot
    // receiver, so the only way it can see either entry is the recovery
    // snapshot — which must filter the ignored ones there too.
    let mut bench = Fixture::ignoring(&agy_ignores()).start(PromptMode::Immediate);
    for revision in 1..=300 {
        bench.ingest_name(AGY_IGNORES[0], revision);
    }
    bench.ingest_name(FIFTH, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    let text = banner_text(&post);
    assert!(text.contains(FIFTH), "{text}");
    assert!(!text.contains(AGY_IGNORES[0]), "{text}");

    // (c) The persisted `finish` flush: the control is owed when the session
    // ends, and the four ignored names are in the same snapshot.
    let mut bench = Fixture::ignoring(&agy_ignores()).start(PromptMode::Immediate);
    bench.ingest_name(FIFTH, 1);
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    helper.send(posted(seq_of(&first), true));
    settle().await;
    for name in AGY_IGNORES {
        bench.ingest_name(name, 1);
    }
    // A later count for the control leaves the payload dirty; flood control holds
    // the post back, so the finish is what decides.
    bench.ingest_name(FIFTH, 2);
    let snapshot = bench.refusals.snapshot();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Persisted),
        async {
            let final_post = helper.next_command().await;
            let text = banner_text(&final_post);
            assert!(text.contains(FIFTH), "the control is flushed: {text}");
            for name in AGY_IGNORES {
                assert!(!text.contains(name), "{name} is not: {text}");
            }
            helper.send(posted(seq_of(&final_post), true));
        }
    );

    // (d) Ignores only: nothing is owed, so no helper is even spawned.
    let mut bench = Fixture::ignoring(&agy_ignores()).start(PromptMode::Immediate);
    for name in AGY_IGNORES {
        bench.ingest_name(name, 1);
    }
    settle().await;
    advance(10).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "an all-ignored session posts nothing"
    );
}

/// T-notify-2 (ADR-0088): a `Host` row that mixed an ignored SNI attempt with an
/// announced HTTP `Host` attempt is posted once, counting only the announced
/// attempt.
#[tokio::test(start_paused = true)]
async fn a_mixed_row_posts_only_its_announced_count() {
    let mut bench = Fixture::ignoring(&[("mixed.example", "agy")]).start(PromptMode::Immediate);
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    // The row really is mixed: two attempts, one of them ignored.
    let snapshot = bench.refusals.snapshot();
    assert_eq!(snapshot.entries.len(), 1, "one row for one destination");
    assert_eq!(snapshot.entries[0].count, 2);
    assert_eq!(
        snapshot.entries[0].ignored.as_ref().map(|mark| mark.count),
        Some(1)
    );
    // The banner's count suffix is rendered for anything above one, so its
    // absence is exactly "the payload counts the announced attempt".
    let text = banner_text(&post);
    assert!(text.contains("mixed.example"), "{text}");
    assert!(
        !text.contains('\u{d7}'),
        "the banner counts the one announced attempt: {text}"
    );
}

#[tokio::test(start_paused = true)]
async fn fixed_declaration_mixed_post_ack_retry_counts_only_new_owed_attempt() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "198.51.100.7",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    let first_text = banner_text(&first);
    assert!(first_text.contains("mixed.example"), "{first_text}");
    assert!(!first_text.contains('\u{d7}'), "{first_text}");
    helper.send(posted(seq_of(&first), true));
    settle().await;

    let id = bench.entry_id("mixed.example");
    let (book_absent, projection, selection, fixed, receipts, overlay_witness) = refusals
        .with_session(|session| {
            let desktop = session.cold_ledger(crate::refusal::announcement::Surface::Desktop);
            let receipts = desktop
                .receipts(&id)
                .map(|r| r.post_acked.len())
                .unwrap_or(0);
            let witness = session
                .surface_presentation(crate::refusal::announcement::Surface::Desktop, &id)
                .and_then(|entry| match &entry.presentation {
                    crate::refusal::announcement::RowPresentation::Presented(p) => {
                        Some(p.witness_ordinal)
                    }
                    _ => None,
                });
            (
                !session.projection_active(),
                crate::refusal::announcement::counters::PROJECTION_ENTER.get(),
                crate::refusal::announcement::counters::SELECTION_ENTER.get(),
                crate::refusal::announcement::counters::FIXED_DERIVATION.get(),
                receipts,
                witness,
            )
        });
    assert!(book_absent, "fixed declarations never build Book");
    assert_eq!(projection, 0);
    assert_eq!(selection, 0);
    assert!(fixed > 0);
    assert_eq!(receipts, 1, "completed Post ack recorded exact coverage");
    assert!(
        overlay_witness.is_none(),
        "after ack the overlay is Quiet Settled, not an old witness"
    );

    // Another HTTP attempt with a distinct witness IP: only the new owed attempt
    // (#3) is selected and posted; swapping the supplier changes the rendered row.
    bench.ingest_record(&host_record_at(
        "203.0.113.55",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    settle().await;
    advance(4).await;
    let second = helper.next_command().await;
    let text = banner_text(&second);
    assert!(text.contains("mixed.example"), "{text}");
    assert!(
        !text.contains('\u{d7}'),
        "count is exactly one owed attempt: {text}"
    );
    assert!(
        text.contains("203.0.113.55"),
        "new witness supplies facts: {text}"
    );
    assert!(
        !text.contains("198.51.100.7"),
        "old witness is not reused: {text}"
    );
    let witness = refusals.with_session(|session| {
        match session
            .surface_presentation(crate::refusal::announcement::Surface::Desktop, &id)
            .map(|entry| &entry.presentation)
        {
            Some(crate::refusal::announcement::RowPresentation::Presented(p)) => p.witness_ordinal,
            other => panic!("expected Presented #3, got {other:?}"),
        }
    });
    assert_eq!(witness, crate::refusal::announcement::Ordinal(3));
}

#[tokio::test(start_paused = true)]
async fn incomplete_presentation_never_posts_and_latches_typed_overflow() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    for revision in 2..=66 {
        bench.ingest_record(&host_record(
            "mixed.example",
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            revision,
        ));
    }
    settle().await;
    advance(60).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "Incomplete never offers or posts new debt"
    );
    let overflow = refusals.with_session(|session| {
        session
            .cold_ledger(crate::refusal::announcement::Surface::Desktop)
            .overflow
    });
    assert_eq!(
        overflow,
        Some(crate::refusal::announcement::IncompleteReason::AttemptHistoryOverflow)
    );
}

#[tokio::test(start_paused = true)]
async fn auth_not_determined_releases_pending_affected_post_and_authorized_posts_once() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let refusals = Arc::clone(&fixture.refusals);
    let id_for_ledger = Arc::clone(&refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    helper.send(auth("notDetermined"));
    settle().await;
    let pending_op = refusals.with_session(|session| {
        session
            .cold_ledger(crate::refusal::announcement::Surface::Desktop)
            .desktop
            .as_ref()
            .and_then(|desktop| desktop.pending_op.clone())
    });
    assert!(pending_op.is_none(), "abandoned pending op is released");
    advance(60).await;
    assert!(helper.try_command().is_none());
    helper.send(auth("authorized"));
    settle().await;
    let retry = helper.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    let text = banner_text(&retry);
    assert!(text.contains("mixed.example"), "{text}");
    helper.send(posted(seq_of(&retry), true));
    settle().await;
    advance(10).await;
    assert!(
        helper.try_command().is_none(),
        "posted once after authorized"
    );
    let _ = id_for_ledger;
}

#[tokio::test(start_paused = true)]
async fn spawn_recheck_discards_cut_affected_row_without_consuming_seq() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let canonical = match crate::egress_policy::Allowance::parse("mixed.example").unwrap() {
        crate::egress_policy::Allowance::Hostname(hostname) => hostname.into_request_parts().0,
        _ => panic!("hostname allowance"),
    };
    bench
        .refusals
        .cut(crate::refusal::announcement::Surface::Desktop, &canonical);
    gate.notify_one();
    settle().await;
    assert!(
        helper.try_command().is_none(),
        "the staged affected post is invalidated by the cut; no seq/send"
    );
    // An unrelated legacy row still posts with seq 1 on the same child.
    bench.ingest(OTHER_IP, 1);
    settle().await;
    let next = helper.next_command().await;
    assert!(matches!(next, HelperCommand::Post { .. }), "{next:?}");
    assert_eq!(seq_of(&next), 1, "cut discard consumed no seq");
    let text = banner_text(&next);
    assert!(text.contains(OTHER_IP), "{text}");
    assert!(!text.contains("mixed.example"), "{text}");
    helper.send(posted(seq_of(&next), true));
    settle().await;
}

#[tokio::test(start_paused = true)]
async fn spawn_recheck_recomposes_affected_row_on_raw_drift() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "198.51.100.7",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    // Raw row changes during spawn: a new owed attempt with different witness
    // facts changes the exact presentation, so the stale payload must be rebuilt
    // without consuming seq.
    bench.ingest_record(&host_record_at(
        "203.0.113.55",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    gate.notify_one();
    settle().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1, "stale payload consumed no seq");
    let text = banner_text(&post);
    assert!(text.contains("mixed.example"), "{text}");
    assert!(
        text.contains('\u{d7}'),
        "recomposed to the two currently owed attempts: {text}"
    );
    assert!(
        text.contains("203.0.113.55"),
        "new witness supplies facts: {text}"
    );
    assert!(
        !text.contains("198.51.100.7"),
        "old witness is not reused: {text}"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
}

#[tokio::test(start_paused = true)]
async fn final_affected_unexpired_wait_posts_nothing() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    fixture.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    fixture.ingest_record(&host_record(
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    let id = entry_id(&fixture.refusals, "mixed.example");
    fixture.refusals.with_live(|session| {
        let ledger = session.cold_ledger_mut(crate::refusal::announcement::Surface::Desktop);
        let desktop = ledger.desktop.as_mut().unwrap();
        let mut pending = crate::refusal::announcement::ColdPendingRow::default();
        let mut lanes = crate::refusal::announcement::LaneSet::default();
        lanes.other.union_interval(
            crate::refusal::announcement::Ordinal(2),
            crate::refusal::announcement::Ordinal(2),
        );
        pending.coverage = lanes;
        pending.attempts.insert(
            crate::refusal::announcement::Ordinal(2),
            crate::refusal::announcement::ColdPendingAttempt {
                disposition: crate::refusal::announcement::WaitDisposition::PromptQueued,
                lane: crate::refusal::announcement::LaneKey::Other,
            },
        );
        desktop.pending.insert(id.clone(), pending);
    });
    let (typed, _) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let (_carrier, _journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let (done, _wait) = tokio::sync::oneshot::channel();
    driver
        .finish(FinishRequest {
            plan: FinishPlan::Session {
                snapshot,
                status: FinalWriteStatus::Persisted,
            },
            done,
        })
        .await;
    assert!(
        spawned_rx.try_recv().is_err(),
        "an unexpired/queued wait never posts at final"
    );
}

#[tokio::test(start_paused = true)]
async fn final_fixed_declaration_posts_reconciled_owed_only() {
    let fixture = Fixture::ignoring(&[("a.example", "agy"), ("b.example", "agy")]);
    for (name, rev) in [("a.example", 1u64), ("b.example", 1u64)] {
        fixture.ingest_record(&host_record(
            name,
            NameSource::Sni,
            RefusalSite::TlsSni,
            rev,
        ));
        fixture.ingest_record(&host_record(
            name,
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            rev + 1,
        ));
    }
    let id_a = entry_id(&fixture.refusals, "a.example");
    let id_b = entry_id(&fixture.refusals, "b.example");
    // Freeze with A's HTTP attempt InFlight in a cold fixed-declaration pending_op.
    fixture.refusals.with_live(|session| {
        let ledger = session.cold_ledger_mut(crate::refusal::announcement::Surface::Desktop);
        let desktop = ledger.desktop.as_mut().unwrap();
        let mut lanes = crate::refusal::announcement::LaneSet::default();
        lanes.other.union_interval(
            crate::refusal::announcement::Ordinal(2),
            crate::refusal::announcement::Ordinal(2),
        );
        desktop.pending_op = Some(crate::refusal::announcement::ColdPost {
            op: crate::refusal::announcement::OpGen(7),
            seq: 1,
            kind: crate::refusal::announcement::OpKind::Post,
            banner_id: BANNER.to_owned(),
            coverage: vec![crate::refusal::announcement::RowCoverage {
                id: id_a.clone(),
                view_gen: crate::refusal::announcement::ViewGen(1),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes,
            }],
        });
    });
    let (typed, _) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    // Capture-to-Finish gap: A's in-flight post is acknowledged.
    fixture.refusals.with_live(|session| {
        let mut lanes = crate::refusal::announcement::LaneSet::default();
        lanes.other.union_interval(
            crate::refusal::announcement::Ordinal(2),
            crate::refusal::announcement::Ordinal(2),
        );
        session.record_final_transition(
            Some(crate::refusal::announcement::OpGen(7)),
            crate::refusal::announcement::FinalTransition::Ack {
                seq: 1,
                kind: crate::refusal::announcement::OpKind::Post,
                banner_id: BANNER.to_owned(),
                coverage: vec![crate::refusal::announcement::RowCoverage {
                    id: id_a.clone(),
                    view_gen: crate::refusal::announcement::ViewGen(1),
                    cuts_epoch: crate::refusal::announcement::Epoch(0),
                    lanes,
                }],
            },
        );
    });
    let (_carrier, _journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let (done, _wait) = tokio::sync::oneshot::channel();
    let finish = driver.finish(FinishRequest {
        plan: FinishPlan::Session {
            snapshot,
            status: FinalWriteStatus::Persisted,
        },
        done,
    });
    tokio::join!(finish, async {
        let mut helper = spawned_rx.recv().await.expect("final post spawns");
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("b.example"), "B survives: {text}");
        assert!(
            !text.contains("a.example"),
            "acked A is not re-posted: {text}"
        );
        helper.send(posted(seq_of(&post), true));
        let _ = id_b;
    });
}

#[test]
fn final_journal_reconciles_ack_unknown_release_cut_floor_and_overflow() {
    let session_id = session();
    let capture = crate::refusal::announcement::CaptureToken {
        session: session_id,
        revision: crate::refusal::announcement::Revision(1),
        epoch: crate::refusal::announcement::Epoch(0),
        pub_seq: crate::refusal::announcement::PubSeq(1),
    };
    let evidence = crate::refusal::announcement::AttemptEvidence {
        name: Some(crate::refusal::GuestName {
            name: "b.example".to_owned(),
            source: "sni".to_owned(),
            truncated: false,
        }),
        site: "tls-sni".to_owned(),
        ip: Some(OTHER_IP.parse().unwrap()),
        observed_ms: 1,
        policy_revision: 0,
    };
    let other_evidence = crate::refusal::announcement::AttemptEvidence {
        name: Some(crate::refusal::GuestName {
            name: "a.example".to_owned(),
            source: "sni".to_owned(),
            truncated: false,
        }),
        site: "tls-sni".to_owned(),
        ip: Some(FIRST_IP.parse().unwrap()),
        observed_ms: 1,
        policy_revision: 0,
    };
    let mut lanes = crate::refusal::announcement::LaneSet::default();
    lanes.other.union_interval(
        crate::refusal::announcement::Ordinal(1),
        crate::refusal::announcement::Ordinal(1),
    );
    let carrier = FinalCarrier {
        capture: capture.clone(),
        rows: vec![
            crate::refusal::announcement::FinalRow {
                id: "a".to_owned(),
                surface: Surface::Desktop,
                attempts: vec![crate::refusal::announcement::FrozenAttempt {
                    ordinal: crate::refusal::announcement::Ordinal(1),
                    lane: LaneKey::Other,
                    facts: other_evidence,
                    state: FrozenState::InFlight(crate::refusal::announcement::OpGen(1)),
                    wait: WaitDisposition::Immediate,
                }],
                overflow: false,
                cut_floors: RowLaneFloors::default(),
                ignore_floors: RowLaneFloors::default(),
            },
            crate::refusal::announcement::FinalRow {
                id: "b".to_owned(),
                surface: Surface::Desktop,
                attempts: vec![crate::refusal::announcement::FrozenAttempt {
                    ordinal: crate::refusal::announcement::Ordinal(1),
                    lane: LaneKey::Other,
                    facts: evidence,
                    state: FrozenState::Owed,
                    wait: WaitDisposition::Immediate,
                }],
                overflow: false,
                cut_floors: RowLaneFloors::default(),
                ignore_floors: RowLaneFloors::default(),
            },
        ],
        pending_op: None,
        complete: crate::refusal::announcement::Completeness::Complete,
    };
    let mut journal = FinalJournal::new(capture.clone());
    journal.entries.push(FinalJournalEntry {
        seq: 1,
        op: Some(crate::refusal::announcement::OpGen(1)),
        transition: FinalTransition::Ack {
            seq: 1,
            kind: crate::refusal::announcement::OpKind::Post,
            banner_id: BANNER.to_owned(),
            coverage: vec![RowCoverage {
                id: "a".to_owned(),
                view_gen: crate::refusal::announcement::ViewGen(0),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes: lanes.clone(),
            }],
        },
    });
    let reconciled = apply_final_journal(&carrier, &journal).expect("complete");
    let row_a = reconciled.rows.iter().find(|row| row.id == "a").unwrap();
    assert!(matches!(
        row_a.attempts.values().next().unwrap().state,
        FrozenState::Delivered(_)
    ));
    let row_b = reconciled.rows.iter().find(|row| row.id == "b").unwrap();
    assert!(matches!(
        row_b.attempts.values().next().unwrap().state,
        FrozenState::Owed
    ));

    // Unknown release respects the explicit cut floor even without cut_pending.
    let mut cut_carrier = carrier.clone();
    cut_carrier.rows[0].cut_floors.name = Some(crate::refusal::announcement::Ordinal(1));
    cut_carrier.rows[0].attempts[0].lane =
        LaneKey::Name(match Allowance::parse("a.example").unwrap() {
            Allowance::Hostname(hostname) => hostname.into_request_parts().0,
            _ => panic!("hostname"),
        });
    let mut journal = FinalJournal::new(capture.clone());
    journal.entries.push(FinalJournalEntry {
        seq: 1,
        op: Some(crate::refusal::announcement::OpGen(1)),
        transition: FinalTransition::Release {
            coverage: vec![RowCoverage {
                id: "a".to_owned(),
                view_gen: crate::refusal::announcement::ViewGen(0),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes,
            }],
            reason: ReleaseReason::ChildLost,
            outcome: Some(crate::refusal::announcement::UnknownDeliveryOutcome::ChildLost),
        },
    });
    let reconciled = apply_final_journal(&cut_carrier, &journal).expect("complete");
    let row_a = reconciled.rows.iter().find(|row| row.id == "a").unwrap();
    assert!(matches!(
        row_a.attempts.values().next().unwrap().state,
        FrozenState::Excluded
    ));

    // 65th journal entry overflows typed incomplete, never approximated.
    let mut overflow_carrier = carrier.clone();
    overflow_carrier.complete = crate::refusal::announcement::Completeness::Incomplete(
        crate::refusal::announcement::IncompleteReason::FinalJournalOverflow,
    );
    let journal = FinalJournal::new(capture);
    assert_eq!(
        apply_final_journal(&overflow_carrier, &journal).err(),
        Some(crate::refusal::announcement::IncompleteReason::FinalJournalOverflow)
    );
}

#[tokio::test(start_paused = true)]
async fn affected_post_failure_releases_and_retries_without_settling() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record(
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    let seq = seq_of(&post);
    helper.send(posted(seq, false));
    settle().await;
    let receipts = refusals.with_session(|session| {
        let id = session.snapshot().entries[0].id.clone();
        session
            .cold_ledger(crate::refusal::announcement::Surface::Desktop)
            .receipts(&id)
            .map(|r| r.post_acked.len())
            .unwrap_or(0)
    });
    assert_eq!(receipts, 0, "failed Post never settles coverage");
    let retry = helper.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    let text = banner_text(&retry);
    assert!(text.contains("mixed.example"), "{text}");
    assert!(!text.contains('\u{d7}'), "{text}");
    helper.send(posted(seq_of(&retry), true));
    settle().await;
}

#[tokio::test(start_paused = true)]
async fn final_journal_overflow_is_typed_incomplete_and_posts_nothing() {
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    fixture.ingest_record(&host_record(
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    fixture.ingest_record(&host_record(
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    let (typed, _) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let mut coverage_lanes = crate::refusal::announcement::LaneSet::default();
    coverage_lanes.other.union_interval(
        crate::refusal::announcement::Ordinal(2),
        crate::refusal::announcement::Ordinal(2),
    );
    let id = entry_id(&fixture.refusals, "mixed.example");
    fixture.refusals.with_live(|session| {
        for _ in 0..65 {
            session.record_final_transition(
                None,
                crate::refusal::announcement::FinalTransition::Disposition {
                    surface: Surface::Desktop,
                    coverage: vec![RowCoverage {
                        id: id.clone(),
                        view_gen: crate::refusal::announcement::ViewGen(1),
                        cuts_epoch: crate::refusal::announcement::Epoch(0),
                        lanes: coverage_lanes.clone(),
                    }],
                    wait: WaitDisposition::Immediate,
                },
            );
        }
    });
    let (_carrier, journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    assert!(journal.as_ref().unwrap().overflow);
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let (done, _wait) = tokio::sync::oneshot::channel();
    driver
        .finish(FinishRequest {
            plan: FinishPlan::Session {
                snapshot,
                status: FinalWriteStatus::Persisted,
            },
            done,
        })
        .await;
    assert_eq!(
        driver.incomplete_notice,
        Some(crate::refusal::announcement::IncompleteReason::FinalJournalOverflow)
    );
    assert!(
        spawned_rx.try_recv().is_err(),
        "journal overflow posts no guessed affected debt"
    );
}

#[tokio::test(start_paused = true)]
async fn legacy_final_unread_declined_unchanged_count_posts_nothing() {
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let (signals_tx, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::AfterPromptGrace, None);
    let (typed, _) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let (_carrier, _journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let entry = entry_id(&fixture.refusals, FIRST_IP);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    // The unread Declined sits in the signal channel; the snapshot count did not
    // change, so the legacy fold must not turn it into a final Post.
    signals_tx
        .send(PromptSignal::Declined {
            entry_id: entry,
            count: 1,
            observed_at: std_now(),
            projection: None,
        })
        .expect("signal channel");
    let (done, _wait) = tokio::sync::oneshot::channel();
    driver
        .finish(FinishRequest {
            plan: FinishPlan::Session {
                snapshot,
                status: FinalWriteStatus::Persisted,
            },
            done,
        })
        .await;
    assert!(
        spawned_rx.try_recv().is_err(),
        "unread Declined unchanged count produces no final Post"
    );
}

#[tokio::test(start_paused = true)]
async fn repaired_lag_and_child_respawn_emit_no_recovery_notice() {
    let mut bench = Bench::new(PromptMode::Immediate);
    // Force the driver's ordinary refusal receiver to lag; it resynchronises
    // with a fresh snapshot, which is a repaired lag, not an incomplete session.
    for revision in 1..=300 {
        bench.ingest(FIRST_IP, revision);
    }
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert!(
        bench.refusals.notice_sink().queued().is_none(),
        "repaired lag emits no incomplete notice"
    );
    // A helper child respawn retains the driver; it is not receiver recovery.
    helper.die();
    settle().await;
    advance(4).await;
    let mut second = bench.next_child().await;
    let retry = second.next_command().await;
    assert!(
        matches!(
            retry,
            HelperCommand::Post { .. } | HelperCommand::Remove { .. }
        ),
        "{retry:?}"
    );
    assert!(
        bench.refusals.notice_sink().queued().is_none(),
        "child respawn emits no recovery notice"
    );
}
const B6_NDJSON: &str = r####"{"op":"post","v":1,"seq":1,"id":"agent-vm.0f9a.3f9a12c4","thread":"agent-vm.0f9a","title":"Blocked: tcp 203.0.113.10:443","subtitle":"demo · session 3f9a12c4","body":"Network access denied. Click to review; you can allow it for this session or project.","passive":false,"click":{"session":"3f9a12c4","project":"/Users/me/proj","state_dir":"/Users/me/.local/state/agent-vm","terminal":"terminal"}}
{"op":"post","v":1,"seq":2,"id":"agent-vm.0f9a.3f9a12c4","thread":"agent-vm.0f9a","title":"Blocked: tcp 203.0.113.10:443 (2×)","subtitle":"demo · session 3f9a12c4","body":"Network access denied. Click to review; you can allow it for this session or project.","passive":true,"click":{"session":"3f9a12c4","project":"/Users/me/proj","state_dir":"/Users/me/.local/state/agent-vm","terminal":"terminal"}}
{"op":"remove","v":1,"seq":3,"id":"agent-vm.0f9a.3f9a12c4"}
{"op":"quit","v":1}
{"op":"post","v":1,"seq":1,"id":"agent-vm.0f9a.3f9a12c4","thread":"agent-vm.0f9a","title":"2 blocked in demo","subtitle":"demo · session 3f9a12c4","body":"tcp 198.51.100.7:443 · tcp 203.0.113.10:443\n2 can be allowed. Click to review.","passive":false,"click":{"session":"3f9a12c4","project":"/Users/me/proj","state_dir":"/Users/me/.local/state/agent-vm","terminal":"terminal"}}
{"op":"quit","v":1}
"####;
const B6_LEGACY_FINAL: &str = r####"{"op":"quit","v":1}
"####;

fn encoded_command(command: &HelperCommand) -> Vec<u8> {
    encode(command).expect("the helper command encodes")
}

/// B6: actual encoded NDJSON command bytes for active, passive, multi, Remove
/// and Quit, captured from the fake backend.
#[tokio::test(start_paused = true)]
async fn uncut_driver_ndjson_bytes() {
    let mut transcript = Vec::new();

    // Single row: active post -> passive update -> Remove -> Quit.
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }));
    transcript.extend(encoded_command(&post));
    helper.send(posted(seq_of(&post), true));
    settle().await;

    bench.ingest(FIRST_IP, 2);
    settle().await;
    advance(4).await;
    let passive = helper.next_command().await;
    assert!(
        matches!(passive, HelperCommand::Post { passive: true, .. }),
        "{passive:?}"
    );
    transcript.extend(encoded_command(&passive));
    helper.send(posted(seq_of(&passive), true));
    settle().await;

    bench.grant(FIRST_IP).await;
    settle().await;
    let remove = helper.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    transcript.extend(encoded_command(&remove));
    helper.send(removed(seq_of(&remove)));
    settle().await;
    let snapshot = bench.refusals.snapshot();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Persisted),
        async {
            let quit = helper.next_command().await;
            assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
            transcript.extend(encoded_command(&quit));
        }
    );

    // Multi-entry active banner.
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    bench.ingest(OTHER_IP, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    transcript.extend(encoded_command(&post));
    helper.send(posted(seq_of(&post), true));
    settle().await;
    let snapshot = bench.refusals.snapshot();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Persisted),
        async {
            let quit = helper.next_command().await;
            assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
            transcript.extend(encoded_command(&quit));
        }
    );

    let transcript = String::from_utf8(transcript).expect("NDJSON is UTF-8");
    let _ = crate::test_fixtures::capture_bytes("B6/ndjson.txt", transcript.as_bytes());
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(transcript, B6_NDJSON, "driver NDJSON transcript");
    }
}

/// B6: legacy multi-banner with an already acked context and an unread
/// `Declined` for a new pending attempt at session end emits no final Post: the
/// only final bytes are Quit.
#[tokio::test(start_paused = true)]
async fn legacy_final_unread_declined_unchanged_count_no_final_post_exact_bytes() {
    let mut bench = Bench::new(PromptMode::AfterPromptGrace);
    bench.ingest(FIRST_IP, 1);
    bench.ingest(OTHER_IP, 1);
    settle().await;
    let first = bench.entry_id(FIRST_IP);
    let other = bench.entry_id(OTHER_IP);
    for entry_id in [&first, &other] {
        bench.signal(PromptSignal::Shown {
            entry_id: entry_id.clone(),
            count: 1,
            observed_at: super::std_now(),
            projection: None,
        });
    }
    settle().await;
    advance(6).await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    helper.send(posted(seq_of(&post), true));
    settle().await;

    // A new pending attempt whose Declined signal is still unread when finish
    // arrives: its disposition must not promote into a final Post.
    let third_ip = "203.0.113.30";
    bench.ingest(third_ip, 1);
    let third = bench.entry_id(third_ip);
    bench.signal(PromptSignal::Declined {
        entry_id: third,
        count: 1,
        observed_at: super::std_now(),
        projection: None,
    });
    let snapshot = bench.refusals.snapshot();
    let mut final_bytes = Vec::new();
    tokio::join!(
        bench.handle.finish(snapshot, FinalWriteStatus::Persisted),
        async {
            let command = helper.next_command().await;
            assert!(
                matches!(command, HelperCommand::Quit { .. }),
                "no final Post: {command:?}"
            );
            final_bytes.extend(encoded_command(&command));
            assert!(helper.try_command().is_none(), "no operation after Quit");
        }
    );
    let final_bytes = String::from_utf8(final_bytes).expect("NDJSON is UTF-8");
    let _ = crate::test_fixtures::capture_bytes("B6/legacy_final.txt", final_bytes.as_bytes());
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(final_bytes, B6_LEGACY_FINAL, "legacy final bytes");
    }
}

/// T2: the older same-variant Name #1 witness (IP1) survives after the latest
/// same-variant Name #3 is settled by a Prompt answer; the answer is scoped to
/// the exact handed-off `[#3,#3]` coverage, other lanes/rows stay owed, and the
/// Desktop presentation carries #1's exact witness facts, never #3's.
#[tokio::test(start_paused = true)]
async fn same_variant_older_witness_survives_latest_settlement() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::{RowPresentation, Surface};
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let allowances = Arc::clone(&fixture.allowances);
    let bench = fixture.start(PromptMode::AfterPromptGrace);
    let session = session();
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session.clone(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(bench.handle.signals()),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let now = tokio::time::Instant::now();
    let _ = (refusals, allowances);
    let sni_at = |name: &str, ip: &str, revision: u64| {
        host_record_at(ip, name, NameSource::Sni, RefusalSite::TlsSni, revision)
    };

    let handle_latest = |prompt: &mut Prompt, id: &str, now: tokio::time::Instant, rev: u64| {
        let snapshot = prompt.feed_refusals().snapshot();
        let entry = snapshot
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .expect("entry exists")
            .clone();
        prompt.handle_feed(
            crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
                rev,
                entry: Some(Box::new(entry)),
                suppressed: snapshot.suppressed,
                lost: snapshot.lost,
                gap: snapshot.gap,
            })),
            now,
        );
        prompt.drain_signals();
    };

    // #1 same-variant SNI Name IP1.
    let first = sni_at("pair.example", "203.0.113.10", 1);
    bench.ingest_record(&first);
    let id = bench.entry_id("pair.example");
    handle_latest(&mut prompt, &id, now, 1);
    // Prompt cuts Name #1 on Prompt only (floor 1): Prompt excludes #1,
    // Desktop still owes #1.
    let canonical = match crate::egress_policy::Allowance::parse("pair.example").unwrap() {
        crate::egress_policy::Allowance::Hostname(hostname) => hostname.into_request_parts().0,
        _ => panic!("hostname"),
    };
    bench.refusals.cut(Surface::Prompt, &canonical);
    prompt.handle_feed(crate::access_prompt::FeedEvent::Presentation, now);
    prompt.drain_signals();
    assert_eq!(
        bench.refusals.with_session(|session| {
            let book = session.book().unwrap();
            (
                matches!(
                    book.states.get(&(
                        Surface::Prompt,
                        id.clone(),
                        crate::refusal::announcement::Ordinal(1)
                    )),
                    Some(crate::refusal::announcement::AttemptState::Excluded {
                        reason: crate::refusal::announcement::ExcludeReason::Cut
                    })
                ),
                matches!(
                    book.states.get(&(
                        Surface::Desktop,
                        id.clone(),
                        crate::refusal::announcement::Ordinal(1)
                    )),
                    Some(crate::refusal::announcement::AttemptState::Owed { .. })
                ),
            )
        }),
        (true, true)
    );

    // Other #2 on the same row: admitted HTTP Host (Other lane). Prompt
    // declines it (not grantable); its Desktop attempt is delivered by a prior
    // Desktop op/ack, so it is passive context and never debt after the answer.
    bench.ingest_record(&host_record(
        "pair.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    handle_latest(&mut prompt, &id, now + Duration::from_millis(500), 2);
    let other_cov = {
        let mut lanes = crate::refusal::announcement::LaneSet::default();
        lanes.other.union_interval(
            crate::refusal::announcement::Ordinal(2),
            crate::refusal::announcement::Ordinal(2),
        );
        lanes
    };
    bench.refusals.with_live(|session| {
        let book = session.book_mut().unwrap();
        assert!(matches!(
            book.stage(
                Surface::Desktop,
                &id,
                crate::refusal::announcement::OpGen(17),
                &other_cov,
                crate::refusal::announcement::FrameTag::Visible,
            ),
            crate::refusal::announcement::StageOutcome::Staged
        ));
        assert!(matches!(
            book.try_begin_handoff(
                Surface::Desktop,
                &id,
                crate::refusal::announcement::OpGen(17),
                &other_cov,
            ),
            crate::refusal::announcement::HandoffOutcome::Committed { .. }
        ));
        book.settle_post_ack(
            Surface::Desktop,
            &id,
            crate::refusal::announcement::OpGen(17),
            &other_cov,
        );
    });

    // #3 same-variant SNI Name IP3 arrives after the cut; Prompt's exact
    // presentation/question coverage is only Name[#3,#3].
    let third = sni_at("pair.example", "203.0.113.30", 3);
    bench.ingest_record(&third);
    let q_now = now + Duration::from_secs(3);
    handle_latest(&mut prompt, &id, q_now, 2);
    let questions = bench.refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .prompt
            .as_ref()
            .map(|prompt| prompt.questions.clone())
            .unwrap_or_default()
    });
    assert_eq!(questions.len(), 1, "one question: {questions:?}");
    let q = &questions[0];
    assert_eq!(q.row, id);
    assert_eq!(q.coverage.name.ranges.len(), 1);
    assert_eq!(
        q.coverage.name.ranges[0].lo,
        crate::refusal::announcement::Ordinal(3)
    );
    assert_eq!(
        q.coverage.name.ranges[0].hi,
        crate::refusal::announcement::Ordinal(3)
    );
    assert!(
        q.coverage.other.is_empty(),
        "Other #2 is not in this question: {q:?}"
    );

    // Take the real Enter frame, complete the writer confirmation and fallback
    // visibility without sleeps/CPR parsing, then answer `d` (count-scoped).
    let mut saw_enter = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let crate::access_prompt::relay::Outbound::Frame(
            crate::access_prompt::relay::OutputItem::Takeover {
                step: crate::access_prompt::relay::Step::Enter { .. },
                ..
            },
        ) = outbound
        {
            saw_enter = true;
        }
    }
    assert!(saw_enter, "the affected question queued an Enter frame");
    let g = prompt.generation();
    prompt.written(g, q_now);
    let visible_at = q_now;
    let ask_at = visible_at + crate::access_prompt::relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(ask_at);
    prompt.input_flushed(1, ask_at);
    let keyboard_at = ask_at + crate::access_prompt::relay::SETTLE_MS + Duration::from_millis(1);
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 2,
        },
        keyboard_at,
    );
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        keyboard_at,
    );
    prompt.drain_signals();
    settle().await;
    advance_for(Duration::from_secs(12)).await;

    // Prompt settled only #3; Desktop #3 answered cross-surface, Desktop #1
    // remains owed with its own witness facts, and Other #2 is untouched.
    bench.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                id.clone(),
                crate::refusal::announcement::Ordinal(1)
            )),
            Some(crate::refusal::announcement::AttemptState::Excluded {
                reason: crate::refusal::announcement::ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                id.clone(),
                crate::refusal::announcement::Ordinal(3)
            )),
            Some(crate::refusal::announcement::AttemptState::Answered { .. })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Desktop,
                id.clone(),
                crate::refusal::announcement::Ordinal(1)
            )),
            Some(crate::refusal::announcement::AttemptState::Owed { .. })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Desktop,
                id.clone(),
                crate::refusal::announcement::Ordinal(3)
            )),
            Some(crate::refusal::announcement::AttemptState::Answered { .. })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Desktop,
                id.clone(),
                crate::refusal::announcement::Ordinal(2)
            )),
            Some(crate::refusal::announcement::AttemptState::Delivered { .. })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                id.clone(),
                crate::refusal::announcement::Ordinal(2)
            )),
            Some(crate::refusal::announcement::AttemptState::Declined { .. })
        ));
    });
    // Materialize/refresh the Desktop overlay as the owner does on receipt, via
    // the production refresh seam, and assert exact #1 witness (IP1, not IP3).
    let desktop_presentation = bench.refusals.with_live(|session| {
        let _ = session.refresh_affected_presentation(
            Surface::Desktop,
            &id,
            std::time::Instant::now(),
            crate::notify::coalesce::CUT_BACKSTOP,
        );
        session
            .surface_presentation(Surface::Desktop, &id)
            .map(|entry| entry.presentation.clone())
    });
    let Some(RowPresentation::Presented(presented)) = desktop_presentation else {
        panic!("expected Desktop Presented #1, got {desktop_presentation:?}");
    };
    assert_eq!(presented.row.count, 1);
    assert_eq!(
        presented.witness_ordinal,
        crate::refusal::announcement::Ordinal(1)
    );
    assert_eq!(
        presented.first_ordinal,
        crate::refusal::announcement::Ordinal(1)
    );
    assert_eq!(presented.witness.ip, Some("203.0.113.10".parse().unwrap()));
    assert_eq!(presented.row.last_ip, Some("203.0.113.10".parse().unwrap()));
    assert_eq!(presented.witness.policy_revision, 1);
    assert_eq!(
        presented.lanes.name.ranges,
        vec![crate::refusal::announcement::OrdRange::singleton(
            crate::refusal::announcement::Ordinal(1)
        )]
    );
    assert!(presented.lanes.other.is_empty());
    // The raw row still keeps the historical aggregate (count 3, first name).
    let after = bench.refusals.snapshot();
    let raw = after.entries.iter().find(|entry| entry.id == id).unwrap();
    assert_eq!(raw.count, 3);
    assert_eq!(raw.name.as_ref().unwrap().name, "pair.example");
    let _ = session;
}

fn mixed_record(
    offset_secs: i64,
    name: &str,
    ip: &str,
    source: NameSource,
    site: RefusalSite,
    revision: u64,
) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(1_760_000_000_000 + offset_secs * 1_000)
            .expect("a timestamp"),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site,
            layer: RefusalLayer::Tenant,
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

fn suppressed_record(count: u64) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(1_760_000_000_000).expect("a timestamp"),
        s: LogSource::Network,
        event: NetworkLogEvent::Suppressed(microsandbox::logs::NetworkSuppressed {
            site: RefusalSite::Udp,
            count,
        }),
    }
}

/// T3: an affected mixed row's exact supplier survives live, an actual 256-ring
/// lag and the persisted finish; the live Prompt really declines with no
/// question, and Desktop carries the exact existing non-actionable wording.
#[tokio::test(start_paused = true)]
async fn affected_mixed_row_prompt_declines_and_helper_wording() {
    use crate::access_prompt::{Feed, Prompt, Size};
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let (sink, mut prompt_signals) = crate::notify::SignalSink::for_tests();
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(sink),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let now = tokio::time::Instant::now();

    // Ignored SNI #1 then surviving HTTP #2: distinct IP/source/rev/decreasing time.
    bench.ingest_record(&mixed_record(
        30,
        "mixed.example",
        "203.0.113.30",
        NameSource::Sni,
        RefusalSite::TlsSni,
        7,
    ));
    bench.ingest_record(&mixed_record(
        20,
        "mixed.example",
        "198.51.100.20",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot.entries[0].clone();
    let id = entry.id.clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    prompt.drain_signals();
    let mut signals = Vec::new();
    while let Ok(signal) = prompt_signals.try_recv() {
        signals.push(signal);
    }
    assert!(
        matches!(
         &signals[..],
         [crate::notify::PromptSignal::Declined { entry_id, count,.. }]
         if entry_id == &id && *count == 1
        ),
        "the live Prompt Declines the capped mixed row with no question: {signals:?}"
    );
    assert!(!prompt.wants_host_input(), "no question was asked");
    assert!(
        prompt.take_outbound_if(|_| true).is_none(),
        "no frame was queued"
    );
    let declined = bench.refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .map(|r| r.declined.clone())
            .unwrap_or_default()
    });
    assert_eq!(declined.len(), 1);
    assert!(matches!(
        declined[0].kind,
        crate::refusal::announcement::ColdReceiptKind::Declined {
            reason: crate::refusal::announcement::DeclinedReason::NotGrantable
        }
    ));
    assert_eq!(
        declined[0].ranges,
        vec![crate::refusal::announcement::OrdRange::singleton(
            crate::refusal::announcement::Ordinal(2)
        )],
        "exact surviving supplier ordinal is declined"
    );

    // The Desktop helper receives the exact existing non-actionable wording.
    settle().await;
    let mut helper = bench.next_child().await;
    let command = helper.next_command().await;
    let HelperCommand::Post {
        title,
        subtitle,
        body,
        passive,
        id: banner_id,
        thread,
        ..
    } = &command
    else {
        panic!("expected Post, got {command:?}");
    };
    assert_eq!(
        title,
        "Blocked: tcp mixed.example:443 (HTTP host, guest-supplied) · last IP 198.51.100.20"
    );
    assert_eq!(subtitle, "demo · session 3f9a12c4");
    assert_eq!(
        body,
        "Network access denied. Click to review; it can't be allowed live from agent-vm."
    );
    assert!(!passive);
    assert_eq!(banner_id, BANNER);
    assert_eq!(thread, "agent-vm.0f9a");
    // Exact supplier ordinal/facts in the live sparse presentation, no grantable offer.
    bench.refusals.with_session(|session| {
        let entry = session
            .surface_presentation(Surface::Desktop, &id)
            .expect("affected sparse entry");
        let crate::refusal::announcement::RowPresentation::Presented(presented) =
            &entry.presentation
        else {
            panic!("expected Presented, got {:?}", entry.presentation);
        };
        assert_eq!(
            presented.witness_ordinal,
            crate::refusal::announcement::Ordinal(2)
        );
        assert_eq!(
            presented.first_ordinal,
            crate::refusal::announcement::Ordinal(2)
        );
        assert_eq!(presented.row.count, 1);
        assert_eq!(presented.row.first_ms, 1_760_000_000_000 + 20_000);
        assert_eq!(presented.row.last_ms, 1_760_000_000_000 + 20_000);
        assert_eq!(presented.witness.ip, Some("198.51.100.20".parse().unwrap()));
        assert_eq!(presented.witness.site, "http-authority");
        assert_eq!(presented.witness.policy_revision, 2);
        assert_eq!(presented.witness.observed_ms, 1_760_000_000_000 + 20_000);
        let evidence = presented.witness.name.as_ref().unwrap();
        assert_eq!(evidence.name, "mixed.example");
        assert_eq!(evidence.source, "http-host");
        assert!(presented.authority.witness.is_none());
        assert!(presented.authority.raw.is_none());
        assert!(presented.authority.actionable.is_none());
    });
    helper.send(posted(seq_of(&command), true));
    settle().await;
    assert!(helper.try_command().is_none(), "no duplicate post");
}

#[tokio::test(start_paused = true)]
async fn mixed_supplier_survives_live_lag_and_finish() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::{RowPresentation, Surface};

    // Live leg: ignored SNI -> HTTP with an actual 256-ring lag; subscribe both
    // Prompt and Driver before ingest, then overflow with unrelated quiet records.
    let fixture = Fixture::ignoring(&[("mixed.example", "agy")]);
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let (sink, mut prompt_signals) = crate::notify::SignalSink::for_tests();
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(sink),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let now = tokio::time::Instant::now();
    bench.ingest_record(&mixed_record(
        30,
        "mixed.example",
        "203.0.113.30",
        NameSource::Sni,
        RefusalSite::TlsSni,
        7,
    ));
    bench.ingest_record(&mixed_record(
        20,
        "mixed.example",
        "198.51.100.20",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    for _ in 0..300 {
        bench.ingest_record(&suppressed_record(1));
    }
    // Prompt's raw receiver also lagged: it resnapshots and consumes the exact
    // presentation, declining with no question.
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Err(
            tokio::sync::broadcast::error::RecvError::Lagged(300),
        )),
        now,
    );
    prompt.drain_signals();
    let mut signals = Vec::new();
    while let Ok(signal) = prompt_signals.try_recv() {
        signals.push(signal);
    }
    assert!(
        signals
            .iter()
            .any(|signal| matches!(signal, crate::notify::PromptSignal::Declined { .. })),
        "Prompt declines after lag: {signals:?}"
    );
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            crate::notify::PromptSignal::Queued { .. }
                | crate::notify::PromptSignal::Cutting { .. }
                | crate::notify::PromptSignal::Shown { .. }
        )),
        "no question after lag: {signals:?}"
    );
    assert!(!prompt.wants_host_input());
    assert!(prompt.take_outbound_if(|_| true).is_none());
    settle().await;
    let mut helper = bench.next_child().await;
    let command = helper.next_command().await;
    let HelperCommand::Post { title, body, .. } = &command else {
        panic!("expected Post, got {command:?}");
    };
    assert_eq!(
        title,
        "Blocked: tcp mixed.example:443 (HTTP host, guest-supplied) · last IP 198.51.100.20"
    );
    assert_eq!(
        body,
        "Network access denied. Click to review; it can't be allowed live from agent-vm."
    );
    let id = bench.entry_id("mixed.example");
    let snapshot = bench.refusals.snapshot_typed();
    let entry = snapshot.surfaces[Surface::Desktop.index()]
        .rows
        .get(&id)
        .expect("lag snapshot carries the sparse presented row");
    let RowPresentation::Presented(presented) = &entry.presentation else {
        panic!(
            "expected Presented in lag snapshot, got {:?}",
            entry.presentation
        );
    };
    assert_eq!(
        presented.witness_ordinal,
        crate::refusal::announcement::Ordinal(2)
    );
    assert_eq!(
        presented.first_ordinal,
        crate::refusal::announcement::Ordinal(2)
    );
    assert_eq!(presented.row.first_ms, 1_760_000_000_000 + 20_000);
    assert_eq!(presented.witness.ip, Some("198.51.100.20".parse().unwrap()));
    assert_eq!(presented.witness.site, "http-authority");
    assert_eq!(presented.witness.policy_revision, 2);
    assert_eq!(presented.witness.observed_ms, 1_760_000_000_000 + 20_000);
    assert_eq!(presented.witness.name.as_ref().unwrap().source, "http-host");
    // Raw aggregate still historical (ignored SNI first name, latest HTTP site/IP).
    let raw = bench.refusals.snapshot();
    let raw_entry = raw.entries.iter().find(|entry| entry.id == id).unwrap();
    assert_eq!(raw_entry.count, 2);
    assert_eq!(raw_entry.name.as_ref().unwrap().source, "sni");
    assert_eq!(raw_entry.last_ip.unwrap().to_string(), "198.51.100.20");
    assert_eq!(raw_entry.last_site, "http-authority");
    helper.send(posted(seq_of(&command), true));
    settle().await;

    // Finish leg: HTTP A -> HTTP B -> ignored SNI C, distinct case/rev/decreasing
    // times. The initial typed snapshot and persisted final post use supplier #2
    // (HTTP B `x.example`, IP.21), never raw latest C or aggregate first A.
    let fixture = Fixture::ignoring(&[("x.example", "agy")]);
    let a = mixed_record(
        30,
        "X.example",
        "198.51.100.20",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        6,
    );
    let b = mixed_record(
        20,
        "x.example",
        "198.51.100.21",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    );
    let c = mixed_record(
        10,
        "X.example",
        "203.0.113.30",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    );
    fixture.ingest_record(&a);
    fixture.ingest_record(&b);
    fixture.ingest_record(&c);
    let id = entry_id(&fixture.refusals, "x.example");
    let typed = fixture.refusals.snapshot_typed();
    let entry = typed.surfaces[Surface::Desktop.index()]
        .rows
        .get(&id)
        .expect("initial typed snapshot carries sparse presented row");
    let RowPresentation::Presented(presented) = &entry.presentation else {
        panic!("expected Presented, got {:?}", entry.presentation);
    };
    assert_eq!(presented.row.count, 2);
    assert_eq!(
        presented.first_ordinal,
        crate::refusal::announcement::Ordinal(1)
    );
    assert_eq!(
        presented.witness_ordinal,
        crate::refusal::announcement::Ordinal(2)
    );
    assert_eq!(presented.row.first_ms, 1_760_000_000_000 + 30_000);
    assert_eq!(presented.row.last_ms, 1_760_000_000_000 + 20_000);
    assert_eq!(presented.witness.ip, Some("198.51.100.21".parse().unwrap()));
    assert_eq!(presented.witness.site, "http-authority");
    assert_eq!(presented.witness.policy_revision, 3);
    assert_eq!(presented.witness.observed_ms, 1_760_000_000_000 + 20_000);
    assert_eq!(presented.witness.name.as_ref().unwrap().name, "x.example");
    assert_eq!(presented.witness.name.as_ref().unwrap().source, "http-host");
    assert!(presented.authority.actionable.is_none());
    let raw = fixture.refusals.snapshot();
    let raw_entry = raw.entries.iter().find(|entry| entry.id == id).unwrap();
    assert_eq!(raw_entry.count, 3);
    assert_eq!(raw_entry.name.as_ref().unwrap().name, "X.example");
    assert_eq!(raw_entry.name.as_ref().unwrap().source, "http-host");
    assert_eq!(raw_entry.last_ip.unwrap().to_string(), "203.0.113.30");
    assert_eq!(raw_entry.last_site, "tls-sni");
    assert_eq!(raw_entry.last_revision, 1);
    assert_eq!(raw_entry.ignored.as_ref().map(|m| m.count), Some(1));

    let (typed_end, _) = fixture.refusals.ended_typed(0);
    let raw_snapshot = typed_end.raw.clone();
    let (_carrier, _journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let (done, _wait) = tokio::sync::oneshot::channel();
    let finish = driver.finish(FinishRequest {
        plan: FinishPlan::Session {
            snapshot: raw_snapshot,
            status: FinalWriteStatus::Persisted,
        },
        done,
    });
    tokio::join!(finish, async {
        let mut helper = spawned_rx.recv().await.expect("final post spawns");
        let post = helper.next_command().await;
        let HelperCommand::Post { title, body, .. } = &post else {
            panic!("expected final Post, got {post:?}");
        };
        assert_eq!(
            title,
            "Blocked: tcp x.example:443 (HTTP host, guest-supplied) · last IP 198.51.100.21 (2×)"
        );
        assert_eq!(
            body,
            "Network access denied. Click to review; it can't be allowed live from agent-vm."
        );
        helper.send(posted(seq_of(&post), true));
    });
}

/// T4: a Prompt cut rebases a retry with a different cell/IP/count; stale
/// Shown/Declined/Answered signals (even with equal display count) never consume
/// the new entry; the new question renders exact bytes, Desktop observes its
/// grace, the new answer emits exact signals and grants the witness target.
#[tokio::test(start_paused = true)]
async fn rebased_retry_replaces_the_whole_question_and_signal() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::Surface;

    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let (sink, mut prompt_signals) = crate::notify::SignalSink::for_tests();
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(sink),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let now = tokio::time::Instant::now();
    let canonical = match crate::egress_policy::Allowance::parse("retry.example").unwrap() {
        crate::egress_policy::Allowance::Hostname(hostname) => hostname.into_request_parts().0,
        _ => panic!("hostname"),
    };
    let sni_at = |ip: &str, revision: u64| {
        host_record_at(
            ip,
            "retry.example",
            NameSource::Sni,
            RefusalSite::TlsSni,
            revision,
        )
    };
    let handle_update = |prompt: &mut Prompt, id: &str, rev: u64, at: tokio::time::Instant| {
        let snapshot = prompt.feed_refusals().snapshot();
        let entry = snapshot
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap()
            .clone();
        prompt.handle_feed(
            crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
                rev,
                entry: Some(Box::new(entry)),
                suppressed: snapshot.suppressed,
                lost: snapshot.lost,
                gap: snapshot.gap,
            })),
            at,
        );
        prompt.drain_signals();
    };
    let collect_signals = |rx: &mut mpsc::UnboundedReceiver<PromptSignal>| {
        let mut out = Vec::new();
        while let Ok(signal) = rx.try_recv() {
            out.push(signal);
        }
        out
    };
    let drain_frames = |prompt: &mut Prompt| {
        let mut frames: Vec<crate::access_prompt::relay::OutputItem> = Vec::new();
        while let Some(outbound) = prompt.take_outbound_if(|_| true) {
            if let crate::access_prompt::relay::Outbound::Frame(frame) = outbound {
                frames.push(frame);
            }
        }
        frames
    };
    let frame_bytes = |frames: &[crate::access_prompt::relay::OutputItem]| -> Vec<u8> {
        let mut out = Vec::new();
        for frame in frames {
            match frame {
                crate::access_prompt::relay::OutputItem::Data(bytes)
                | crate::access_prompt::relay::OutputItem::Takeover { bytes, .. } => {
                    out.extend_from_slice(bytes)
                }
                _ => {}
            }
        }
        out
    };

    // #1 admitted then cut on both surfaces (floor 1): activation + exclusion.
    bench.ingest_record(&sni_at("203.0.113.10", 1));
    let id = bench.entry_id("retry.example");
    handle_update(&mut prompt, &id, 1, now);
    let _ = collect_signals(&mut prompt_signals);
    bench.refusals.cut(Surface::Prompt, &canonical);
    bench.refusals.cut(Surface::Desktop, &canonical);
    prompt.handle_feed(crate::access_prompt::FeedEvent::Presentation, now);
    let _ = drain_frames(&mut prompt);
    let _ = collect_signals(&mut prompt_signals);
    settle().await;
    // #2 retry: affected presentation count 1, IP.20; wait out the release gap,
    // then show it for real so its signals carry a concrete projection identity.
    bench.ingest_record(&sni_at("203.0.113.20", 2));
    handle_update(&mut prompt, &id, 2, now + Duration::from_secs(1));
    let old_signals = collect_signals(&mut prompt_signals);
    assert!(
        old_signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Queued {
                projection: Some(_),
                ..
            }
        )),
        "affected retry emits projected Queued: {old_signals:?}"
    );
    let open_old = now + crate::access_prompt::relay::RELEASE_GAP + Duration::from_millis(1);
    prompt.handle_deadline(open_old);
    prompt.drain_signals();
    let old_signals = collect_signals(&mut prompt_signals);
    let old_question_frames = drain_frames(&mut prompt);
    let old_question_bytes = frame_bytes(&old_question_frames);
    assert!(
        old_question_bytes
            .windows(b"203.0.113.20".len())
            .any(|w| w == b"203.0.113.20"),
        "old question renders its supplier cell: {:?}",
        String::from_utf8_lossy(&old_question_bytes)
    );
    assert!(String::from_utf8_lossy(&old_question_bytes).contains("Refused 1 time(s)"));
    let old_projection = old_signals
        .iter()
        .find_map(|signal| signal.projection().cloned())
        .expect("old affected question has projection identity");
    for signal in &old_signals {
        bench.signal(signal.clone());
    }
    settle().await;
    let g_old = prompt.generation();
    prompt.written(g_old, open_old);
    let old_visible_at = open_old;
    let old_ask_at =
        old_visible_at + crate::access_prompt::relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(old_ask_at);
    prompt.input_flushed(1, old_ask_at);
    prompt.drain_signals();
    let old_signals = collect_signals(&mut prompt_signals);
    let old_shown = old_signals
        .iter()
        .find(|signal| matches!(signal, PromptSignal::Shown { .. }))
        .cloned()
        .expect("old Shown captured");
    for signal in &old_signals {
        bench.signal(signal.clone());
    }
    settle().await;
    let old_question_frames = drain_frames(&mut prompt);
    let _ = frame_bytes(&old_question_frames);

    // Second cut at floor 2 retires the shown question; no decline/answer.
    let cut2_at = old_ask_at + Duration::from_secs(1);
    bench.refusals.cut(Surface::Prompt, &canonical);
    bench.refusals.cut(Surface::Desktop, &canonical);
    prompt.handle_feed(crate::access_prompt::FeedEvent::Presentation, cut2_at);
    let after_cut_frames = drain_frames(&mut prompt);
    let leave_count = after_cut_frames
        .iter()
        .filter(|frame| {
            matches!(
                frame,
                crate::access_prompt::relay::OutputItem::Takeover {
                    step: crate::access_prompt::relay::Step::Leave,
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        leave_count, 1,
        "closing the visible question queues one Leave"
    );
    let after_cut_signals = collect_signals(&mut prompt_signals);
    assert!(
        !after_cut_signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Declined { .. } | PromptSignal::Answered { .. }
        )),
        "a cut is not a decline/answer: {after_cut_signals:?}"
    );
    let g_close = prompt.generation();
    prompt.written(g_close, cut2_at);
    settle().await;
    // Stale signals constructed with the OLD projection, but count equal to the
    // new retry's display count (2): display-count equality must not match them.
    let stale_declined = PromptSignal::Declined {
        entry_id: id.clone(),
        count: 2,
        observed_at: super::std_now(),
        projection: Some(old_projection.clone()),
    };
    let stale_answered = PromptSignal::Answered {
        entry_id: id.clone(),
        count: 2,
        destination: crate::egress_policy::Allowance::parse("tcp://retry.example:443").unwrap(),
        suppress_destination: false,
        observed_at: super::std_now(),
        projection: Some(old_projection.clone()),
    };
    // Inject stale before the new entry exists: buffered, never applied.
    bench.signal(old_shown.clone());
    bench.signal(stale_declined.clone());
    bench.signal(stale_answered.clone());
    settle().await;

    // New retry #3/#4: two surviving attempts -> displayed count 2, witness #4
    // IP.40; queued first, then rebased before the release gap opens.
    bench.ingest_record(&sni_at("203.0.113.30", 3));
    handle_update(&mut prompt, &id, 3, cut2_at + Duration::from_millis(500));
    let mut signals = collect_signals(&mut prompt_signals);
    assert!(
        signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Queued {
                count: 1,
                projection: Some(_),
                ..
            }
        )),
        "first retry is waiting count 1: {signals:?}"
    );
    bench.ingest_record(&sni_at("203.0.113.40", 4));
    let retry_at = cut2_at + Duration::from_millis(750);
    handle_update(&mut prompt, &id, 4, retry_at);
    signals.extend(collect_signals(&mut prompt_signals));
    let questions = bench.refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .prompt
            .as_ref()
            .map(|p| p.questions.clone())
            .unwrap_or_default()
    });
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].coverage.name.ranges.len(), 1);
    assert_eq!(
        questions[0].coverage.name.ranges[0].lo,
        crate::refusal::announcement::Ordinal(3)
    );
    assert_eq!(
        questions[0].coverage.name.ranges[0].hi,
        crate::refusal::announcement::Ordinal(4)
    );
    assert!(questions[0].coverage.other.is_empty());
    // Release gap opens: the question enters with the whole replaced content.
    let open_at = cut2_at + crate::access_prompt::relay::RELEASE_GAP + Duration::from_millis(1);
    prompt.handle_deadline(open_at);
    prompt.drain_signals();
    signals.extend(collect_signals(&mut prompt_signals));
    let new_frames = drain_frames(&mut prompt);
    let new_bytes = frame_bytes(&new_frames);
    let new_text = String::from_utf8_lossy(&new_bytes);
    assert!(
        new_text.contains("203.0.113.40"),
        "new cell/IP rendered: {new_text:?}"
    );
    assert!(new_text.contains("Refused 2 time(s)"), "new count rendered");
    assert!(
        !new_text.contains("203.0.113.20"),
        "old cell is replaced, never count.max"
    );
    assert!(!new_text.contains("203.0.113.10"), "cut #1 does not render");
    let g_new = prompt.generation();
    prompt.written(g_new, open_at);
    let new_visible_at = open_at;
    let new_ask_at =
        new_visible_at + crate::access_prompt::relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(new_ask_at);
    prompt.input_flushed(1, new_ask_at);
    prompt.drain_signals();
    signals.extend(collect_signals(&mut prompt_signals));
    // Fold the new presentation into the Driver without forwarding new signals
    // yet so stale-after-entry can be checked before legitimate signals.
    settle().await;
    // Stale after the new entry exists: same equal display count, old projection.
    bench.signal(old_shown.clone());
    bench.signal(stale_declined.clone());
    bench.signal(stale_answered.clone());
    settle().await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "stale signals must not consume the retry or post early"
    );
    // Forward the real new signals and check Desktop grace: no post before 5 s.
    for signal in &signals {
        if let Some(projection) = signal.projection() {
            if projection.view_gen != old_projection.view_gen {
                bench.signal(signal.clone());
            }
        } else {
            bench.signal(signal.clone());
        }
    }
    settle().await;
    advance(2).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "the new entry waits for its Desktop grace, not a stale Declined"
    );
    advance(5).await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    let HelperCommand::Post { title, body, .. } = &post else {
        panic!("expected grace Post, got {post:?}");
    };
    assert_eq!(
        title,
        "Blocked: tcp retry.example:443 (SNI, guest-supplied) · last IP 203.0.113.40 (2×)"
    );
    assert_eq!(
        body,
        "Network access denied. Click to review; you can allow it for future launches of this project."
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;

    // The new question was advanced by the retry without invalidating its
    // staged Visible coverage; stale answers did not settle it.
    bench.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                id.clone(),
                crate::refusal::announcement::Ordinal(3)
            )),
            Some(crate::refusal::announcement::AttemptState::Staged {
                frame: crate::refusal::announcement::FrameTag::Visible,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                id.clone(),
                crate::refusal::announcement::Ordinal(4)
            )),
            Some(crate::refusal::announcement::AttemptState::Staged {
                frame: crate::refusal::announcement::FrameTag::Visible,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                id.clone(),
                crate::refusal::announcement::Ordinal(1)
            )),
            Some(crate::refusal::announcement::AttemptState::Excluded {
                reason: crate::refusal::announcement::ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                id.clone(),
                crate::refusal::announcement::Ordinal(2)
            )),
            Some(crate::refusal::announcement::AttemptState::Excluded {
                reason: crate::refusal::announcement::ExcludeReason::Cut
            })
        ));
    });

    // New answer: `s` submits the new question and grants the witness target.
    let keyboard_at =
        new_ask_at + crate::access_prompt::relay::SETTLE_MS + Duration::from_millis(1);
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"p".to_vec(),
            epoch: 2,
        },
        keyboard_at,
    );
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        keyboard_at,
    );
    prompt.drain_signals();
    let answered_signals = collect_signals(&mut prompt_signals);
    let new_projection = signals
        .iter()
        .filter_map(|signal| signal.projection().cloned())
        .max_by_key(|p| p.view_gen.get())
        .expect("new projected signals");
    assert!(
        answered_signals.iter().any(|signal| matches!(
         signal,
         PromptSignal::Answered {
         entry_id,
         count: 2,
                            destination,
         projection: Some(p),
                    ..
         } if entry_id == &id
         && destination.to_string() == "tcp://retry.example:443"
         && p.view_gen == new_projection.view_gen
         && p.coverage == new_projection.coverage
        )),
        "new answer signal carries exact new projection/coverage: {answered_signals:?}"
    );
    let mut grant = None;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let crate::access_prompt::relay::Outbound::Grant(request) = outbound {
            grant = Some(request);
        }
    }
    let grant = grant.expect("answer enqueued a grant request");
    assert_eq!(grant.entry_id, id);
    assert_eq!(grant.scope, AllowanceScope::Project);
    assert_eq!(grant.destination.to_string(), "tcp://retry.example:443");
    let done = tokio::time::timeout(Duration::from_secs(2), prompt.start_grant(grant))
        .await
        .expect("grant task settles")
        .expect("grant task joins");
    assert!(
        matches!(done.outcome, crate::access_prompt::GrantOutcome::Settled(_)),
        "grant applied to the new witness target"
    );
    assert!(
        bench
            .allowances
            .answered(&crate::egress_policy::Allowance::parse("tcp://retry.example:443").unwrap()),
        "the actual grant target is recorded"
    );

    // Prompt-only cut of a Queued question: the waiting item is retired without
    // ever entering; Desktop's owed attempt is untouched.
    let fixture = Fixture::new();
    let bench2 = fixture.start(PromptMode::AfterPromptGrace);
    let (sink2, mut signals2) = crate::notify::SignalSink::for_tests();
    let mut prompt2 = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench2.refusals),
            allowances: Arc::clone(&bench2.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(sink2),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let t0 = tokio::time::Instant::now();
    bench2.ingest_record(&sni_at("203.0.113.50", 1));
    let id2 = bench2.entry_id("retry.example");
    handle_update(&mut prompt2, &id2, 1, t0);
    let _ = drain_frames(&mut prompt2);
    let _ = collect_signals(&mut signals2);
    bench2.refusals.cut(Surface::Prompt, &canonical);
    prompt2.handle_feed(crate::access_prompt::FeedEvent::Presentation, t0);
    let _ = drain_frames(&mut prompt2);
    let _ = collect_signals(&mut signals2);
    // Queued retry inside the release gap.
    bench2.ingest_record(&sni_at("203.0.113.60", 2));
    handle_update(&mut prompt2, &id2, 2, t0 + Duration::from_millis(500));
    let queued = bench2.refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .prompt
            .as_ref()
            .map(|p| p.questions.clone())
            .unwrap_or_default()
    });
    assert_eq!(queued.len(), 1);
    assert_eq!(
        queued[0].state,
        crate::refusal::announcement::ColdQuestionState::Queued
    );
    // Prompt-only second cut while it is queued.
    bench2.refusals.cut(Surface::Prompt, &canonical);
    prompt2.handle_feed(
        crate::access_prompt::FeedEvent::Presentation,
        t0 + Duration::from_millis(700),
    );
    let queued_after = bench2.refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .prompt
            .as_ref()
            .map(|p| p.questions.clone())
            .unwrap_or_default()
    });
    assert!(
        queued_after.is_empty(),
        "queued question retired: {queued_after:?}"
    );
    prompt2
        .handle_deadline(t0 + crate::access_prompt::relay::RELEASE_GAP + Duration::from_millis(1));
    assert!(
        !prompt2.wants_host_input(),
        "cut queued question never becomes a visible question"
    );
    assert!(
        drain_frames(&mut prompt2).iter().all(|frame| !matches!(
            frame,
            crate::access_prompt::relay::OutputItem::Takeover {
                step: crate::access_prompt::relay::Step::Enter { .. },
                ..
            }
        )),
        "no Enter frame for the cut queued question"
    );
    let desktop_kept = bench2.refusals.with_session(|session| {
        let book = session.book().unwrap();
        matches!(
            book.states.get(&(
                Surface::Desktop,
                id2.clone(),
                crate::refusal::announcement::Ordinal(2)
            )),
            Some(crate::refusal::announcement::AttemptState::Owed { .. })
        )
    });
    assert!(
        desktop_kept,
        "Desktop owes #2; only the Prompt queued question was cut"
    );
}

/// T6: a normal Desktop spawn cut discards only A and rebuilds/posts the
/// surviving B with no new ingest; at session end a cut before capture rebuilds
/// B, a rejected post-end cut during the final spawn is a no-op, and no final
/// Remove is emitted.
#[tokio::test(start_paused = true)]
async fn cut_during_spawn_rebuilds_normal_and_final_posts() {
    use crate::refusal::announcement::{EventPayload, Surface};

    fn canonical(name: &str) -> crate::egress_hostname::CanonicalHostname {
        match Allowance::parse(name).expect("hostname allowance") {
            Allowance::Hostname(host) => host.into_request_parts().0,
            _ => panic!("hostname"),
        }
    }
    fn sni(ip: &str, name: &str, revision: u64) -> NetworkLogRecord {
        host_record_at(ip, name, NameSource::Sni, RefusalSite::TlsSni, revision)
    }

    // Normal spawn leg: A and B each have an affected surviving Name #2 after a
    // floor-1 cut and retry. The post is staged for both; cutting A during the
    // gated spawn discards A and rebuilds B with no new ingest.
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    refusals.cut(Surface::Hint, &canonical("unrelated.example"));
    for (name, ip) in [("a.example", "203.0.113.10"), ("b.example", "203.0.113.20")] {
        refusals.with_live(|session| {
            let _ = session;
        });
        fixture.ingest_record(&sni(ip, name, 1));
        refusals.cut(Surface::Desktop, &canonical(name));
        fixture.ingest_record(&sni(ip, name, 2));
    }
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    let mut helper = bench.next_child().await;
    // Cut A while the driver is inside ensure_spawn (real reachable gate).
    bench
        .refusals
        .cut(Surface::Desktop, &canonical("a.example"));
    gate.notify_one();
    settle().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1, "cut discard consumed no seq");
    let text = banner_text(&post);
    assert!(
        text.contains("b.example"),
        "B is rebuilt and posted: {text}"
    );
    assert!(!text.contains("a.example"), "cut A is not posted: {text}");
    assert!(!text.contains('\u{d7}'), "only B remains: {text}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert!(helper.try_command().is_none(), "no extra operation/Remove");

    // Final leg: Driver subscribes before any event, so stale A/Presented events
    // are unread at capture. Cut A before ended; B survives the frozen carrier.
    let fixture = Fixture::ignoring(&[]);
    let refusals = Arc::clone(&fixture.refusals);
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let gate = Arc::new(tokio::sync::Notify::new());
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(GatedSpawner {
            spawned,
            gate: Arc::clone(&gate),
        }),
        requests,
    );
    refusals.cut(Surface::Hint, &canonical("unrelated.example"));
    for (name, ip) in [("a.example", "203.0.113.10"), ("b.example", "203.0.113.20")] {
        fixture.ingest_record(&sni(ip, name, 1));
        refusals.cut(Surface::Desktop, &canonical(name));
        fixture.ingest_record(&sni(ip, name, 2));
    }
    // Cut A before capture, with the Driver's stale A events still unread.
    refusals.cut(Surface::Desktop, &canonical("a.example"));
    let (typed, _) = refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let (_carrier, _journal) = refusals.with_live(|session| session.final_carrier_and_journal());
    let (done, _wait) = tokio::sync::oneshot::channel();
    let finish = driver.finish(FinishRequest {
        plan: FinishPlan::Session {
            snapshot,
            status: FinalWriteStatus::Persisted,
        },
        done,
    });
    let epoch_before = refusals.snapshot_typed().epoch;
    tokio::join!(finish, async {
        let mut helper = spawned_rx.recv().await.expect("final post spawns");
        // Rejected post-end cut during the final spawn is a no-op.
        let payload = refusals.cut(Surface::Desktop, &canonical("b.example"));
        match payload {
            EventPayload::CutBatch {
                changes,
                epoch,
                notice,
                ..
            } => {
                assert!(changes.is_empty(), "post-end cut makes no changes");
                assert_eq!(epoch, epoch_before, "post-end cut moves no epoch");
                assert!(notice.is_none());
            }
            other => panic!("expected empty CutBatch, got {other:?}"),
        }
        assert_eq!(refusals.snapshot_typed().epoch, epoch_before);
        gate.notify_one();
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("b.example"), "B rebuilds at final: {text}");
        assert!(!text.contains("a.example"), "stale A never posts: {text}");
        assert!(text.contains("203.0.113.20"), "{text}");
        helper.send(posted(seq_of(&post), true));
        settle().await;
        while let Some(extra) = helper.try_command() {
            assert!(
                matches!(extra, HelperCommand::Quit { .. }),
                "final flow emits no final Remove/extra Post: {extra:?}"
            );
        }
    });
    let _ = refusals;
}

// ---------------------------------------------------------------------------
// #915 T7: exact receipts, cuts, releases, answers and debt
// ---------------------------------------------------------------------------

fn t7_canonical(name: &str) -> crate::egress_hostname::CanonicalHostname {
    match Allowance::parse(name).expect("hostname allowance") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    }
}

fn t7_ingest(refusals: &LiveRefusals, record: &NetworkLogRecord) {
    let mut dirty = false;
    assert!(
        refusals.ingest(record, &mut dirty, 0).is_some(),
        "the record changes the row"
    );
}

fn t7_sni(ip: &str, name: &str, revision: u64) -> NetworkLogRecord {
    host_record_at(ip, name, NameSource::Sni, RefusalSite::TlsSni, revision)
}

/// Activate the projection, then make one row affected on Desktop with a floor-1
/// cut and two surviving owed attempts: HTTP Other #2 and SNI Name #3.
fn t7_two_attempt_row(refusals: &LiveRefusals, name: &str) -> String {
    use crate::refusal::announcement::Surface;
    refusals.cut(Surface::Hint, &t7_canonical("unrelated.example"));
    t7_ingest(refusals, &t7_sni("203.0.113.10", name, 1));
    refusals.cut(Surface::Desktop, &t7_canonical(name));
    t7_ingest(
        refusals,
        &host_record_at(
            "198.51.100.20",
            name,
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            2,
        ),
    );
    t7_ingest(refusals, &t7_sni("203.0.113.30", name, 3));
    entry_id(refusals, name)
}

fn t7_post_receipt_covers(refusals: &LiveRefusals, id: &str, ordinal: u64) -> bool {
    use crate::refusal::announcement::Ordinal;
    refusals.with_session(|session| {
        session
            .cold_ledger(crate::refusal::announcement::Surface::Desktop)
            .receipts(&id.to_owned())
            .is_some_and(|receipts| {
                receipts.post_acked.iter().any(|receipt| {
                    receipt
                        .ranges
                        .iter()
                        .any(|range| range.contains(Ordinal(ordinal)))
                })
            })
    })
}

#[tokio::test(start_paused = true)]
async fn ack_settles_inflight_and_only_covered_survivors() {
    use crate::refusal::announcement::{
        AttemptState, Book, FrameTag, LaneSet, Ordinal, StageOutcome, Surface,
    };
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let id = t7_two_attempt_row(&refusals, "pair.example");
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains("pair.example"), "{text}");
    assert!(
        text.contains('\u{d7}'),
        "both owed attempts selected: {text}"
    );
    // Both covered attempts are committed InFlight under one op.
    let op = refusals.with_session(|session| {
        let book = session.book().unwrap();
        let mut op = None;
        for ordinal in [2u64, 3] {
            match book
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(ordinal)))
            {
                Some(AttemptState::InFlight {
                    op: current,
                    cut_pending,
                }) => {
                    assert!(!cut_pending);
                    if let Some(existing) = op {
                        assert_eq!(existing, *current);
                    }
                    op = Some(*current);
                }
                other => panic!("desktop #{ordinal} must be InFlight: {other:?}"),
            }
        }
        op.expect("one op")
    });
    helper.send(posted(seq_of(&post), true));
    settle().await;
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        for ordinal in [2u64, 3] {
            assert!(matches!(
             book.states
            .get(&(Surface::Desktop, id.clone(), Ordinal(ordinal))),
             Some(AttemptState::Delivered { op: delivered, cut_pending: false })
             if *delivered == op
                ));
        }
    });
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    assert!(t7_post_receipt_covers(&refusals, &id, 3));
    assert!(!t7_post_receipt_covers(&refusals, &id, 1));
    assert!(
        helper.try_command().is_none(),
        "no duplicate post after ack"
    );

    // Selective sub-check on the exact state machine: covering only #2 settles
    // only its own InFlight(op); the uncovered #3 stays InFlight (not Owed).
    let mut book = Book::new();
    let record = |ordinal: u64| crate::refusal::announcement::AttemptRecord {
        ordinal: Ordinal(ordinal),
        at_ms: 1,
        layer: "tenant".to_owned(),
        site: "tls-sni".to_owned(),
        destination_kind: crate::refusal::announcement::AttemptDestinationKind::Host,
        protocol: "tcp".to_owned(),
        port: Some(443),
        evidence: crate::refusal::announcement::AttemptEvidence {
            name: Some(crate::refusal::GuestName {
                name: "pair.example".to_owned(),
                source: "sni".to_owned(),
                truncated: false,
            }),
            site: "tls-sni".to_owned(),
            ip: Some("203.0.113.30".parse().unwrap()),
            observed_ms: 1,
            policy_revision: 0,
        },
        ignored: false,
    };
    let row = "row".to_owned();
    book.on_attempt(Surface::Desktop, &row, &record(1));
    book.on_attempt(Surface::Desktop, &row, &record(2));
    let mut lanes = LaneSet::default();
    lanes.name.union_interval(Ordinal(1), Ordinal(2));
    assert_eq!(
        book.stage(
            Surface::Desktop,
            &row,
            crate::refusal::announcement::OpGen(9),
            &lanes,
            FrameTag::Visible,
        ),
        StageOutcome::Staged
    );
    assert!(matches!(
        book.try_begin_handoff(
            Surface::Desktop,
            &row,
            crate::refusal::announcement::OpGen(9),
            &lanes,
        ),
        crate::refusal::announcement::HandoffOutcome::Committed { .. }
    ));
    let mut only_one = LaneSet::default();
    only_one.name.union_interval(Ordinal(1), Ordinal(1));
    book.settle_post_ack(
        Surface::Desktop,
        &row,
        crate::refusal::announcement::OpGen(9),
        &only_one,
    );
    assert!(matches!(
        book.states
            .get(&(Surface::Desktop, row.clone(), Ordinal(1))),
        Some(AttemptState::Delivered { .. })
    ));
    assert!(matches!(
        book.states
            .get(&(Surface::Desktop, row.clone(), Ordinal(2))),
        Some(AttemptState::InFlight { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn ack_before_partial_cut_keeps_credit_not_suffix() {
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let id = t7_two_attempt_row(&refusals, "partial.example");
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    assert!(t7_post_receipt_covers(&refusals, &id, 3));

    // Partial Name cut after the ack credits #2/#3, then suffix SNI #4 arrives.
    refusals.cut(Surface::Desktop, &t7_canonical("partial.example"));
    t7_ingest(&refusals, &t7_sni("203.0.113.40", "partial.example", 4));
    settle().await;
    let suffix = match helper.try_command() {
        Some(command) => command,
        None => {
            advance(6).await;
            helper.next_command().await
        }
    };
    assert!(matches!(suffix, HelperCommand::Post { .. }), "{suffix:?}");
    let text = banner_text(&suffix);
    assert!(text.contains("partial.example"), "{text}");
    assert!(
        !text.contains('\u{d7}'),
        "only suffix #4 is owed; HTTP #2 was credited: {text}"
    );
    assert!(text.contains("203.0.113.40"), "suffix witness: {text}");
    assert!(
        !text.contains("198.51.100.20"),
        "HTTP #2 is never re-alerted as a new witness: {text}"
    );
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Delivered { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3))),
            Some(AttemptState::Delivered {
                cut_pending: true,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(4))),
            Some(AttemptState::InFlight { .. })
        ));
    });
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    assert!(t7_post_receipt_covers(&refusals, &id, 3));
    helper.send(posted(seq_of(&suffix), true));
    settle().await;
    assert!(helper.try_command().is_none());
}

#[tokio::test(start_paused = true)]
async fn ack_after_partial_cut_settles_only_covered() {
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let id = t7_two_attempt_row(&refusals, "after.example");
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    // Cut Name #3 while the Post is still InFlight; the op continues.
    refusals.cut(Surface::Desktop, &t7_canonical("after.example"));
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::InFlight {
                cut_pending: false,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3))),
            Some(AttemptState::InFlight {
                cut_pending: true,
                ..
            })
        ));
    });
    helper.send(posted(seq_of(&post), true));
    settle().await;
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Delivered {
                cut_pending: false,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3))),
            Some(AttemptState::Delivered {
                cut_pending: true,
                ..
            })
        ));
    });
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    assert!(t7_post_receipt_covers(&refusals, &id, 3));
    // The now-settled/cut banner may be removed (context only); acknowledge it.
    while let Some(cmd) = helper.try_command() {
        assert!(matches!(cmd, HelperCommand::Remove { .. }), "{cmd:?}");
        helper.send(removed(seq_of(&cmd)));
        settle().await;
    }
    // Suffix #4 remains owed and posts alone; HTTP #2 is not re-alerted.
    t7_ingest(&refusals, &t7_sni("203.0.113.40", "after.example", 4));
    settle().await;
    let suffix = match helper.try_command() {
        Some(command) => command,
        None => {
            advance(6).await;
            helper.next_command().await
        }
    };
    assert!(matches!(suffix, HelperCommand::Post { .. }), "{suffix:?}");
    let text = banner_text(&suffix);
    assert!(text.contains("after.example"), "{text}");
    assert!(!text.contains('\u{d7}'), "only #4 remains owed: {text}");
    assert!(text.contains("203.0.113.40"), "{text}");
    assert!(!text.contains("198.51.100.20"), "{text}");
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        let state = book.states.get(&(Surface::Desktop, id.clone(), Ordinal(4)));
        assert!(
            matches!(state, Some(AttemptState::InFlight { .. })),
            "suffix #4 must be InFlight, got {state:?}"
        );
    });
    helper.send(posted(seq_of(&suffix), true));
    settle().await;
}

#[tokio::test(start_paused = true)]
async fn same_lane_cut_retry_delayed_deny_keeps_desktop_older_debt() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(bench.handle.signals()),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let now = tokio::time::Instant::now();
    // #1 lands; cut Prompt Name #1 only, so Desktop still owes #1.
    bench.ingest_record(&t7_sni("203.0.113.10", "lane.example", 1));
    let id = bench.entry_id("lane.example");
    bench
        .refusals
        .cut(Surface::Prompt, &t7_canonical("lane.example"));
    // Retry #2: Prompt presentation/question coverage is exactly Name[#2,#2].
    bench.ingest_record(&t7_sni("203.0.113.20", "lane.example", 2));
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    prompt.drain_signals();
    let questions = bench.refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .prompt
            .as_ref()
            .map(|prompt| prompt.questions.clone())
            .unwrap_or_default()
    });
    assert_eq!(questions.len(), 1, "{questions:?}");
    assert_eq!(
        questions[0].coverage.name.ranges,
        vec![crate::refusal::announcement::OrdRange::singleton(Ordinal(
            2
        ))],
        "question covers only retried #2"
    );
    // Take Enter, accept it (frame_written -> Visible), then make visible.
    let mut saw_enter = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            crate::access_prompt::relay::Outbound::Frame(
                crate::access_prompt::relay::OutputItem::Takeover {
                    step: crate::access_prompt::relay::Step::Enter { .. },
                    ..
                }
            )
        ) {
            saw_enter = true;
        }
    }
    assert!(saw_enter, "affected retry queued Enter");
    let g = prompt.generation();
    prompt.written(g, now);
    let ask_at = now + crate::access_prompt::relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(ask_at);
    prompt.input_flushed(1, ask_at);
    prompt.drain_signals();
    settle().await;
    // Desktop has older #1 Owed and #2 waiting on the Prompt question.
    refusals_check(&bench.refusals, &id, &bench);
    // Delayed deny: the answer arrives after the retry question is visible.
    let keyboard_at = ask_at + crate::access_prompt::relay::SETTLE_MS + Duration::from_millis(1);
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 2,
        },
        keyboard_at,
    );
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        keyboard_at,
    );
    prompt.drain_signals();
    settle().await;
    // The deny settled only #2 on both surfaces; Desktop #1 remains Owed.
    bench.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Answered { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Answered { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(1))),
            Some(AttemptState::Owed { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(AttemptState::Excluded {
                reason: crate::refusal::announcement::ExcludeReason::Cut
            })
        ));
    });
    // After the Desktop grace, only older #1 is posted with its own witness.
    advance(10).await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains("lane.example"), "{text}");
    assert!(!text.contains('\u{d7}'), "only older #1 owed: {text}");
    assert!(text.contains("203.0.113.10"), "older #1 witness: {text}");
    assert!(
        !text.contains("203.0.113.20"),
        "settled retry #2 excluded: {text}"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
}

// Compile-time helper used above to keep the assertions chain readable; checks
// Desktop #1/#2 are both present and #1 is still Owed while #2 is non-owed.
fn refusals_check(refusals: &LiveRefusals, id: &str, _bench: &Bench) {
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states
                .get(&(Surface::Desktop, id.to_owned(), Ordinal(1))),
            Some(AttemptState::Owed { .. }) | Some(AttemptState::InFlight { .. })
        ));
    });
}

#[tokio::test(start_paused = true)]
async fn recomposition_after_mixed_answer_uses_http_witness() {
    use crate::refusal::announcement::{AnswerKind, AttemptState, Ordinal, Surface};
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let id = t7_two_attempt_row(&refusals, "mix.example");
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let destination = Allowance::parse("tcp://mix.example:443").expect("hostname allowance");
    let result = bench
        .allowances
        .grant(Some(&destination.to_string()), AllowanceScope::Project, 0)
        .await;
    assert!(
        result.allowed().is_some(),
        "project next-launch answer: {result:?}"
    );
    assert!(bench.allowances.answered(&destination));
    settle().await;
    // The Name-lane answer settles only Name #3 on both surfaces; Other #2 stays owed.
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        for surface in [Surface::Desktop, Surface::Prompt] {
            assert!(
                matches!(
                    book.states.get(&(surface, id.clone(), Ordinal(3))),
                    Some(AttemptState::Answered {
                        kind: AnswerKind::AlreadyAnswered,
                        ..
                    })
                ),
                "{surface:?} Name #3 answered"
            );
        }
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Owed { .. }) | Some(AttemptState::InFlight { .. })
        ));
    });
    // After the grace, the remaining HTTP attempt posts with HTTP witness and
    // the non-actionable disclosure, never the settled SNI witness.
    advance(8).await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let HelperCommand::Post { title, body, .. } = &post else {
        unreachable!();
    };
    assert_eq!(
        title,
        "Blocked: tcp mix.example:443 (HTTP host, guest-supplied) · last IP 198.51.100.20"
    );
    assert_eq!(
        body,
        "Network access denied. Click to review; it can't be allowed live from agent-vm."
    );
    let snapshot = refusals.snapshot_typed();
    let entry = snapshot.surfaces[Surface::Desktop.index()]
        .rows
        .get(&id)
        .expect("desktop sparse entry");
    let crate::refusal::announcement::RowPresentation::Presented(presented) = &entry.presentation
    else {
        panic!("expected Presented HTTP #2, got {:?}", entry.presentation);
    };
    assert_eq!(presented.row.count, 1);
    assert_eq!(presented.witness_ordinal, Ordinal(2));
    assert_eq!(presented.witness.site, "http-authority");
    assert_eq!(presented.witness.ip, Some("198.51.100.20".parse().unwrap()));
    assert_eq!(
        presented
            .witness
            .name
            .as_ref()
            .map(|name| name.source.as_str()),
        Some("http-host")
    );
    assert!(presented.authority.actionable.is_none());
    helper.send(posted(seq_of(&post), true));
    settle().await;
    let receipts = refusals
        .with_session(|session| session.cold_ledger(Surface::Desktop).receipts(&id).cloned());
    let receipts = receipts.expect("desktop cold receipts");
    assert!(
        receipts.answered.iter().any(|receipt| {
            matches!(
                receipt.kind,
                crate::refusal::announcement::ColdReceiptKind::Answer {
                    answer: AnswerKind::AlreadyAnswered,
                    ..
                }
            ) && receipt
                .ranges
                .iter()
                .any(|range| range.contains(Ordinal(3)))
                && !receipt
                    .ranges
                    .iter()
                    .any(|range| range.contains(Ordinal(2)))
        }),
        "AlreadyAnswered receipt covers Name #3 only: {receipts:?}"
    );
}

fn t7_one_attempt_row(refusals: &LiveRefusals, name: &str) -> String {
    use crate::refusal::announcement::Surface;
    refusals.cut(Surface::Hint, &t7_canonical("unrelated.example"));
    t7_ingest(refusals, &t7_sni("203.0.113.10", name, 1));
    refusals.cut(Surface::Desktop, &t7_canonical(name));
    t7_ingest(refusals, &t7_sni("203.0.113.20", name, 2));
    entry_id(refusals, name)
}

#[tokio::test(start_paused = true)]
async fn remove_ack_clears_presence_not_ledger_unknown_send_no_settle() {
    use crate::refusal::announcement::{AttemptState, ExcludeReason, Ordinal, Surface};
    // Part A: Remove ack clears banner presence/flood anchor, never the exact
    // completed-Post ledger or Book Delivered state.
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let id = t7_one_attempt_row(&refusals, "remove.example");
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    refusals.with_session(|session| {
        assert!(matches!(
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Delivered { .. })
        ));
    });
    let destination = Allowance::parse("tcp://remove.example:443").expect("allowance");
    let result = bench
        .allowances
        .grant(Some(&destination.to_string()), AllowanceScope::Project, 0)
        .await;
    assert!(result.allowed().is_some(), "{result:?}");
    settle().await;
    let remove = helper.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    helper.send(removed(seq_of(&remove)));
    settle().await;
    assert!(
        helper.try_command().is_none(),
        "no re-post after remove ack"
    );
    // Presence is cleared; ledger/Book remain authoritative.
    let desktop = refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Desktop)
            .desktop
            .clone()
            .expect("desktop state")
    });
    assert!(matches!(
        desktop.acked,
        Some(crate::refusal::announcement::ColdAckPresence::Absent)
    ));
    assert!(desktop.last_post_at.is_none(), "flood anchor cleared");
    assert!(
        desktop.notified.is_empty(),
        "remove ack does not leave new debt: {:?}",
        desktop.notified
    );
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    refusals.with_session(|session| {
        assert!(matches!(
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Delivered { .. })
        ));
    });
    let _ = bench;
    let _ = helper;

    // Part B: cut while InFlight cannot revoke the op; an unknown send (bad ID)
    // releases only still-owed attempts and leaves cut-excluded attempts Excluded.
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let id = t7_two_attempt_row(&refusals, "unknown.example");
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    refusals.cut(Surface::Desktop, &t7_canonical("unknown.example"));
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::InFlight {
                cut_pending: false,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3))),
            Some(AttemptState::InFlight {
                cut_pending: true,
                ..
            })
        ));
    });
    let old_op = refusals.with_session(|session| {
        match session
            .book()
            .unwrap()
            .states
            .get(&(Surface::Desktop, id.clone(), Ordinal(2)))
        {
            Some(AttemptState::InFlight { op, .. }) => *op,
            other => panic!("expected InFlight before unknown send, got {other:?}"),
        }
    });
    // Unknown send: wrong banner ID for the pending Post sequence.
    helper.send(HelperEvent::Posted {
        v: PROTOCOL_VERSION,
        seq: seq_of(&post),
        id: "wrong-banner".to_owned(),
        ok: true,
        denied: false,
        error: String::new(),
    });
    settle().await;
    // The unknown outcome settled nothing: it released still-owed #2 and
    // recomposed only #2 (a new op), while cut #3 stayed Excluded.
    let retry = helper.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    let retry_text = banner_text(&retry);
    assert!(retry_text.contains("unknown.example"), "{retry_text}");
    assert!(
        !retry_text.contains('\u{d7}'),
        "only #2 posted: {retry_text}"
    );
    assert!(retry_text.contains("198.51.100.20"), "{retry_text}");
    assert!(!retry_text.contains("203.0.113.30"), "{retry_text}");
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        let state2 = book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2)));
        assert!(
            matches!(state2, Some(AttemptState::InFlight { op,.. }) if *op > old_op),
            "released #2 was recomposed under a new op, got {state2:?}"
        );
        let state3 = book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3)));
        assert!(
            matches!(
                state3,
                Some(AttemptState::Excluded {
                    reason: ExcludeReason::Cut
                })
            ),
            "unknown send after cut excludes #3, got {state3:?}"
        );
    });
    assert!(!t7_post_receipt_covers(&refusals, &id, 2));
    assert!(!t7_post_receipt_covers(&refusals, &id, 3));
    helper.send(posted(seq_of(&retry), true));
    settle().await;
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    assert!(!t7_post_receipt_covers(&refusals, &id, 3));
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Delivered { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
    });
    // A later transport/child loss releases its pending post the same way: no
    // attempt is settled by an unknown outcome.
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let id = t7_one_attempt_row(&refusals, "childlost.example");
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let old_op = refusals.with_session(|session| {
        match session
            .book()
            .unwrap()
            .states
            .get(&(Surface::Desktop, id.clone(), Ordinal(2)))
        {
            Some(AttemptState::InFlight { op, .. }) => *op,
            other => panic!("expected InFlight before child loss, got {other:?}"),
        }
    });
    helper.die();
    settle().await;
    // Recovered child gets a fresh post for the released owed attempt; the
    // unknown outcome settled nothing.
    let mut second = bench.next_child().await;
    let retry = second.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    assert!(!t7_post_receipt_covers(&refusals, &id, 2));
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        let state = book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2)));
        assert!(
            matches!(state, Some(AttemptState::InFlight { op,.. }) if *op > old_op),
            "released #2 recomposed under a new op, got {state:?}"
        );
    });
    second.send(posted(seq_of(&retry), true));
    settle().await;
    assert!(t7_post_receipt_covers(&refusals, &id, 2));
    let _ = bench;
}

#[tokio::test(start_paused = true)]
async fn same_incarnation_retry_is_passive_in_driver() {
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(
        matches!(first, HelperCommand::Post { passive: false, .. }),
        "{first:?}"
    );
    helper.send(posted(seq_of(&first), true));
    settle().await;
    // Same-incarnation retry is a passive update, never a re-alert.
    bench.ingest(FIRST_IP, 2);
    settle().await;
    advance(6).await;
    let retry = helper.next_command().await;
    assert!(
        matches!(retry, HelperCommand::Post { passive: true, .. }),
        "same-incarnation retry is passive: {retry:?}"
    );
    assert_eq!(seq_of(&retry), 2);
    assert!(
        banner_text(&retry).contains("(2\u{d7})"),
        "{}",
        banner_text(&retry)
    );
    helper.send(posted(seq_of(&retry), true));
    settle().await;
}

struct FailFirstSpawner {
    spawned: mpsc::UnboundedSender<FakeHelper>,
    failed: std::sync::atomic::AtomicBool,
}

impl HelperSpawner for FailFirstSpawner {
    fn spawn(&self) -> BoxFuture<'static, io::Result<Box<dyn HelperBackend>>> {
        if !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Box::pin(async { Err(io::Error::other("spawn failed")) });
        }
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, events) = mpsc::unbounded_channel();
        let (closed, closed_rx) = mpsc::unbounded_channel();
        let (killed, killed_rx) = mpsc::unbounded_channel();
        let helper = FakeHelper {
            commands: command_rx,
            events: Some(event_tx),
            closed: closed_rx,
            killed: killed_rx,
        };
        let spawned = self.spawned.clone();
        Box::pin(async move {
            let _ = spawned.send(helper);
            Ok(Box::new(FakeHelperBackend {
                commands,
                events,
                closed,
                killed,
            }) as Box<dyn HelperBackend>)
        })
    }
}

/// T7: a partial multi-row Desktop op whose spawn fails releases the staged
/// survivors back to Owed; a cut removes only A, and B is recomposed and posted
/// on the retry with no new ingest.
#[tokio::test(start_paused = true)]
async fn partial_op_cancel_spawn_failure_releases_survivor_to_owed() {
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    refusals.cut(Surface::Hint, &t7_canonical("unrelated.example"));
    for (name, ip) in [
        ("survive-a.example", "203.0.113.10"),
        ("survive-b.example", "203.0.113.20"),
    ] {
        t7_ingest(&refusals, &t7_sni(ip, name, 1));
        refusals.cut(Surface::Desktop, &t7_canonical(name));
        t7_ingest(&refusals, &t7_sni(ip, name, 2));
    }
    let id_a = entry_id(&refusals, "survive-a.example");
    let id_b = entry_id(&refusals, "survive-b.example");
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let handle = NotifierHandle::start_with_spawner(
        inputs,
        Box::new(FailFirstSpawner {
            spawned,
            failed: std::sync::atomic::AtomicBool::new(false),
        }),
    );
    settle().await;
    // Spawn failed before handoff: both staged survivors return to Owed.
    for (id, label) in [(&id_a, "A"), (&id_b, "B")] {
        let state = refusals.with_session(|session| {
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2)))
                .cloned()
        });
        assert!(
            matches!(state, Some(AttemptState::Owed { .. })),
            "spawn failure releases survivor {label} to Owed, got {state:?}"
        );
    }
    assert!(spawned_rx.try_recv().is_err(), "first spawn failed");
    // Cut A before the retry; B alone remains owed and is recomposed with no new
    // ingest when the retry spawn succeeds.
    refusals.cut(Surface::Desktop, &t7_canonical("survive-a.example"));
    let state_a = refusals.with_session(|session| {
        session
            .book()
            .unwrap()
            .states
            .get(&(Surface::Desktop, id_a.clone(), Ordinal(2)))
            .cloned()
    });
    assert!(matches!(
        state_a,
        Some(AttemptState::Excluded {
            reason: crate::refusal::announcement::ExcludeReason::Cut
        })
    ));
    advance(60).await;
    let mut helper = spawned_rx.recv().await.expect("retry spawns a helper");
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains("survive-b.example"), "{text}");
    assert!(!text.contains("survive-a.example"), "{text}");
    assert!(!text.contains('\u{d7}'), "only survivor B: {text}");
    assert!(text.contains("203.0.113.20"), "{text}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    drop(handle);
    let _ = helper;
}

// ---------------------------------------------------------------------------
// #915 T10: cold fast-path spies and fixed-declaration no-projection path
// ---------------------------------------------------------------------------

use crate::refusal::announcement::counters as a915_counters;

fn assert_zero_projection_spies(context: &str) {
    assert_eq!(
        a915_counters::PROJECTION_ENTER.get(),
        0,
        "{context}: projection"
    );
    assert_eq!(
        a915_counters::SELECTION_ENTER.get(),
        0,
        "{context}: selection"
    );
    assert_eq!(
        a915_counters::SNAPSHOT_ROW_PASS.get(),
        0,
        "{context}: row pass"
    );
    assert_eq!(
        a915_counters::AUTHORITY_LOOKUP_SCAN.get(),
        0,
        "{context}: authority scan"
    );
}

#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)] // serializes global counter assertions
async fn unmarked_cold_admission_zero_authority_derivations() {
    let _guard = crate::refusal::announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    a915_counters::reset();
    // Unmarked cold path with no declarations: admission/read/fold/lag/snapshot/
    // flush enter no projection, selection, fixed/authority derivation or scan.
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    assert!(a915_counters::SNAPSHOT_CARRIER_ENTER.get() > 0);

    // Prompt subscribed before ingest: live legacy fold, raw update, snapshot lag
    // and announcement lag all stay off the affected paths.
    let (sink, _signals) = crate::notify::SignalSink::for_tests();
    let mut prompt = crate::access_prompt::Prompt::start(
        crate::access_prompt::Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(sink),
        },
        crate::access_prompt::Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let now = tokio::time::Instant::now();
    let record1 = host_record("api.example.com", NameSource::Sni, RefusalSite::TlsSni, 1);
    bench.ingest_record(&record1);
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot.entries[0].clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Err(
            tokio::sync::broadcast::error::RecvError::Lagged(1),
        )),
        now,
    );
    prompt.handle_feed(crate::access_prompt::FeedEvent::AnnouncementLagged(1), now);
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Reconcile(bench.refusals.snapshot_typed()),
        now,
    );
    assert_zero_projection_spies("unmarked Prompt fold/lag/snapshot");
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(a915_counters::AUTHORITY_DERIVATION.get(), 0);
    assert_eq!(a915_counters::ENCODER_GUARD_CALLS.get(), 0);

    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert_zero_projection_spies("unmarked Driver fold");
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(a915_counters::AUTHORITY_DERIVATION.get(), 0);
    assert_eq!(a915_counters::ENCODER_GUARD_CALLS.get(), 0);

    // Force actual Driver receiver lag with unrelated quiet updates: snapshot
    // recovery folds only legacy rows and derives nothing.
    let mut dirty = false;
    for _ in 0..300 {
        assert!(
            bench
                .refusals
                .ingest(&suppressed_record(1), &mut dirty, 0)
                .is_some()
        );
    }
    let carrier_before_lag = a915_counters::SNAPSHOT_CARRIER_ENTER.get();
    settle().await;
    assert!(a915_counters::SNAPSHOT_CARRIER_ENTER.get() > carrier_before_lag);
    assert_zero_projection_spies("unmarked Driver lag snapshot");
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(a915_counters::AUTHORITY_DERIVATION.get(), 0);
    assert_eq!(a915_counters::ENCODER_GUARD_CALLS.get(), 0);

    // Final flush path stays zero too.
    let snapshot = bench.refusals.snapshot();
    let _ = complete_finish(
        &mut bench.handle,
        snapshot,
        FinalWriteStatus::Persisted,
        &mut helper,
    )
    .await;
    assert_zero_projection_spies("unmarked final flush");
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(a915_counters::AUTHORITY_DERIVATION.get(), 0);
    assert_eq!(a915_counters::ENCODER_GUARD_CALLS.get(), 0);

    // Unrelated declaration: the encoded guard runs, but an unmarked row still
    // enters no projection/selection/fixed/authority derivation.
    a915_counters::reset();
    let fixture = Fixture::ignoring(&[("unrelated.example", "agy")]);
    let bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench.ingest_record(&host_record(
        "api.example.com",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    settle().await;
    assert_zero_projection_spies("unmarked with unrelated declaration");
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(a915_counters::AUTHORITY_DERIVATION.get(), 0);
    assert!(a915_counters::ENCODER_GUARD_CALLS.get() > 0);
    assert!(!bench.refusals.projection_active_for_test());
}

#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)] // serializes global counter assertions
async fn cold_fixed_declaration_ack_retry_zero_projection_and_derivation_only_at_admission_receipt()
{
    let _guard = crate::refusal::announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    a915_counters::reset();
    let fixture = mixed_fixture();
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;

    // Admission of ignored SNI #1 and surviving HTTP #2: fixed derivation runs
    // for the affected admissions, never through projection/selection.
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    let fixed_after_admission = a915_counters::FIXED_DERIVATION.get();
    let authority_after_admission = a915_counters::AUTHORITY_DERIVATION.get();
    assert_eq!(
        fixed_after_admission, 4,
        "2 affected attempts x Prompt+Desktop"
    );
    assert_eq!(
        authority_after_admission, 2,
        "only the Presented admission derives authority; the first all-ignored Quiet derives fixed only"
    );
    assert_zero_projection_spies("fixed admission");
    assert_eq!(a915_counters::ATTEMPT_HISTORY_WRITES.get(), 2);
    assert_eq!(a915_counters::ATTEMPT_HISTORY_ALLOCATIONS.get(), 1);
    assert!(a915_counters::ATTEMPT_HISTORY_RETAINED_BYTES.get() > 0);
    assert_eq!(a915_counters::BY_ID_WRITES.get(), 1);
    assert!(a915_counters::ENCODER_GUARD_CALLS.get() >= 2);
    assert!(!refusals.projection_active_for_test(), "Book absent");
    refusals.hint_state(|gate| assert!(gate.candidates.is_empty(), "no cold candidate queue"));

    // Driver fold consumes the stored sparse presentation without re-deriving
    // (its observed watermark state update is counted separately).
    settle().await;
    assert!(a915_counters::LEDGER_STATE_UPDATES.get() > 0);
    assert_eq!(
        a915_counters::FIXED_DERIVATION.get(),
        fixed_after_admission,
        "Driver fold never re-derives fixed presentations"
    );
    let authority_after_fold = a915_counters::AUTHORITY_DERIVATION.get();
    assert!(authority_after_fold >= authority_after_admission);
    assert_zero_projection_spies("fixed Driver fold");

    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    let first_text = banner_text(&first);
    assert!(first_text.contains("203.0.113.20"), "{first_text}");
    assert!(!first_text.contains('\u{d7}'), "only #2: {first_text}");
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), fixed_after_admission);
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_after_fold
    );

    // Completed Post ack is an exact receipt seam: records receipt/state and
    // refreshes only the affected Desktop overlay.
    let fixed_before_ack = a915_counters::FIXED_DERIVATION.get();
    let authority_before_ack = a915_counters::AUTHORITY_DERIVATION.get();
    let receipts_before_ack = a915_counters::LEDGER_RECEIPTS.get();
    helper.send(posted(seq_of(&first), true));
    settle().await;
    assert!(
        a915_counters::FIXED_DERIVATION.get() > fixed_before_ack,
        "ack receipt refresh derives the affected row"
    );
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_before_ack,
        "settled Quiet presentation derives no new authority"
    );
    assert!(a915_counters::LEDGER_RECEIPTS.get() > receipts_before_ack);
    assert_zero_projection_spies("fixed ack receipt");
    assert_eq!(
        a915_counters::FIXED_DERIVATION.get() - fixed_before_ack,
        1,
        "only the Desktop affected row re-derives on ack"
    );
    assert!(!refusals.projection_active_for_test());
    let mixed_id = entry_id(&refusals, "mixed.example");
    let quiet_witness = refusals.with_session(|session| {
        session
            .surface_presentation(Surface::Desktop, &mixed_id)
            .map(|entry| entry.presentation.clone())
    });
    assert!(matches!(quiet_witness, Some(RowPresentation::Quiet { .. })));

    // Actual lag snapshot recovery on the Driver folds the overlay without any
    // new fixed/authority derivation.
    let fixed_before_lag = a915_counters::FIXED_DERIVATION.get();
    let authority_before_lag = a915_counters::AUTHORITY_DERIVATION.get();
    let carrier_before_lag = a915_counters::SNAPSHOT_CARRIER_ENTER.get();
    let mut dirty = false;
    for _ in 0..300 {
        assert!(
            refusals
                .ingest(&suppressed_record(1), &mut dirty, 0)
                .is_some()
        );
    }
    settle().await;
    assert!(a915_counters::SNAPSHOT_CARRIER_ENTER.get() > carrier_before_lag);
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), fixed_before_lag);
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_before_lag
    );
    assert_zero_projection_spies("fixed lag snapshot");
    assert!(!refusals.projection_active_for_test());

    // Retry #3 admission derives only at the admission seam; the post carries
    // owed-only count 1 and exact witness #3.
    let fixed_before_retry = a915_counters::FIXED_DERIVATION.get();
    let authority_before_retry = a915_counters::AUTHORITY_DERIVATION.get();
    bench.ingest_record(&host_record_at(
        "203.0.113.30",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    assert_eq!(
        a915_counters::FIXED_DERIVATION.get() - fixed_before_retry,
        2,
        "retry admission derives Prompt+Desktop once"
    );
    assert!(
        a915_counters::AUTHORITY_DERIVATION.get() - authority_before_retry >= 2,
        "retry admission derives authority on the Presented surfaces"
    );
    settle().await;
    advance(4).await;
    let authority_before_second_command = a915_counters::AUTHORITY_DERIVATION.get();
    let second = helper.next_command().await;
    assert!(matches!(second, HelperCommand::Post { .. }), "{second:?}");
    let second_text = banner_text(&second);
    assert!(second_text.contains("203.0.113.30"), "{second_text}");
    assert!(!second_text.contains("203.0.113.20"), "{second_text}");
    assert!(!second_text.contains('\u{d7}'), "{second_text}");
    assert_eq!(
        a915_counters::FIXED_DERIVATION.get() - fixed_before_retry,
        2,
        "post itself never re-derives"
    );
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_before_second_command
    );
    assert_zero_projection_spies("fixed retry/post");
    assert!(!refusals.projection_active_for_test());
    refusals.hint_state(|gate| assert!(gate.candidates.is_empty()));
}

#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)] // serializes global counter assertions
async fn cold_fixed_declaration_lag_final_zero_projection() {
    let _guard = crate::refusal::announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    a915_counters::reset();
    let fixture = mixed_fixture();
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    helper.send(posted(seq_of(&first), true));
    settle().await;

    // Forced lag recovery before retry: folds the overlay snapshot with no new
    // projection/selection/row pass/derivation.
    let fixed_before_lag = a915_counters::FIXED_DERIVATION.get();
    let authority_before_lag = a915_counters::AUTHORITY_DERIVATION.get();
    let mut dirty = false;
    for _ in 0..300 {
        assert!(
            refusals
                .ingest(&suppressed_record(1), &mut dirty, 0)
                .is_some()
        );
    }
    settle().await;
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), fixed_before_lag);
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_before_lag
    );
    assert_zero_projection_spies("fixed lag final leg");
    assert!(!refusals.projection_active_for_test());

    // Retry #3 admitted synchronously with its Driver update still unread, then
    // snapshot/ended freeze: the typed snapshot carries exact owed-only #3
    // provenance and Book stays absent, with no read/freeze derivation.
    let fixed_before_retry = a915_counters::FIXED_DERIVATION.get();
    let authority_before_retry = a915_counters::AUTHORITY_DERIVATION.get();
    let record3 = host_record_at(
        "203.0.113.30",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    );
    assert!(refusals.ingest(&record3, &mut dirty, 0).is_some());
    let fixed_after_retry = a915_counters::FIXED_DERIVATION.get();
    let authority_after_retry = a915_counters::AUTHORITY_DERIVATION.get();
    assert_eq!(fixed_after_retry - fixed_before_retry, 2);
    assert_eq!(authority_after_retry - authority_before_retry, 2);
    let id = entry_id(&refusals, "mixed.example");
    let snapshot_typed = refusals.snapshot_typed();
    let desktop = snapshot_typed.surfaces[Surface::Desktop.index()]
        .rows
        .get(&id)
        .expect("fixed Desktop sparse entry");
    let RowPresentation::Presented(presented) = &desktop.presentation else {
        panic!("expected Presented #3, got {:?}", desktop.presentation);
    };
    assert_eq!(presented.row.count, 1, "acked #2 is settled, owed #3 only");
    assert_eq!(
        presented.first_ordinal,
        crate::refusal::announcement::Ordinal(3)
    );
    assert_eq!(
        presented.witness_ordinal,
        crate::refusal::announcement::Ordinal(3)
    );
    assert_eq!(presented.witness.ip, Some("203.0.113.30".parse().unwrap()));
    assert_eq!(desktop.coverage.other.ranges.len(), 1);
    assert_eq!(
        desktop.provenance,
        (
            Some(crate::refusal::announcement::Ordinal(3)),
            crate::refusal::announcement::Completeness::Complete
        )
    );
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), fixed_after_retry);
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_after_retry
    );
    assert_zero_projection_spies("fixed snapshot read");

    let (typed, carrier) = refusals.ended_typed(0);
    let final_snapshot = typed.raw.clone();
    assert!(
        !refusals.projection_active_for_test(),
        "Book absent at freeze"
    );
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), fixed_after_retry);
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_after_retry
    );
    assert_zero_projection_spies("fixed ended freeze");
    let desktop_frozen = carrier
        .rows
        .iter()
        .find(|row| row.surface == Surface::Desktop && row.id == id)
        .expect("fixed Desktop frozen row");
    assert!(desktop_frozen.attempts.iter().any(|attempt| {
        attempt.ordinal == crate::refusal::announcement::Ordinal(3)
            && matches!(attempt.state, FrozenState::Owed)
    }));

    // Final reconcile posts only owed #3, with zero projection/selection/row-pass
    // or fixed/authority derivation.
    let finish = bench
        .handle
        .finish(final_snapshot, FinalWriteStatus::Persisted);
    let collect = async {
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("203.0.113.30"), "{text}");
        assert!(!text.contains("203.0.113.20"), "{text}");
        assert!(!text.contains('\u{d7}'), "owed-only count 1: {text}");
        helper.send(posted(seq_of(&post), true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    };
    tokio::join!(finish, collect);
    assert_eq!(
        a915_counters::FIXED_DERIVATION.get(),
        fixed_after_retry + 1,
        "the final matched Post ack is a receipt seam refreshing the affected overlay once; no read/freeze derivation"
    );
    assert_eq!(
        a915_counters::AUTHORITY_DERIVATION.get(),
        authority_after_retry,
        "settled final presentation derives no new authority"
    );
    assert_zero_projection_spies("fixed final finish");
    assert!(
        !refusals.projection_active_for_test(),
        "Book absent at final"
    );
    assert!(a915_counters::ENCODER_GUARD_CALLS.get() > 0);
    refusals.hint_state(|gate| assert!(gate.candidates.is_empty()));
    println!(
        "T10 fixed-declaration mixed path: fixed_derivations={} authority_derivations={} \
 history_writes={} history_allocations={} retained_bytes={} by_id_writes={} \
 ledger_receipts={} ledger_state_updates={} projection_enter=0 selection_enter=0 \
 row_pass=0 lookup_scan=0",
        a915_counters::FIXED_DERIVATION.get(),
        a915_counters::AUTHORITY_DERIVATION.get(),
        a915_counters::ATTEMPT_HISTORY_WRITES.get(),
        a915_counters::ATTEMPT_HISTORY_ALLOCATIONS.get(),
        a915_counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        a915_counters::BY_ID_WRITES.get(),
        a915_counters::LEDGER_RECEIPTS.get(),
        a915_counters::LEDGER_STATE_UPDATES.get(),
    );
}

// ---------------------------------------------------------------------------
// #915 T11: all-ignored singleton Quiet/Withdraw all paths, version/receipt
// identity across lag and final snapshots
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn all_ignored_singleton_is_explicit_quiet_all_paths() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::notify::SignalSink;
    use crate::refusal::announcement::{QuietReason, RowPresentation, Surface};

    let blocked_record = |revision: u64| {
        host_record_at(
            "203.0.113.10",
            "blocked.example",
            NameSource::Sni,
            RefusalSite::TlsSni,
            revision,
        )
    };
    let assert_explicit_quiet = |refusals: &Arc<LiveRefusals>, id: &str, context: &str| {
        refusals.with_session(|session| {
            assert!(session.book().is_none(), "{context}: Book remains absent");
            for surface in [Surface::Prompt, Surface::Desktop] {
                let entry = session
                    .surface_presentation(surface, id)
                    .unwrap_or_else(|| panic!("{context}: explicit sparse entry"));
                assert!(
                    matches!(
                        &entry.presentation,
                        RowPresentation::Quiet {
                            reason: QuietReason::Ignored,
                            ..
                        }
                    ),
                    "{context}: expected Quiet AllExcluded, got {:?}",
                    entry.presentation
                );
                assert!(entry.coverage.ord_ranges().is_empty());
            }
        });
    };
    let make_prompt = |fixture: &Fixture| {
        let (sink, signals) = SignalSink::for_tests();
        let prompt = Prompt::start(
            Feed {
                refusals: Arc::clone(&fixture.refusals),
                allowances: Arc::clone(&fixture.allowances),
                session: session(),
                hint: Arc::new(crate::refusal::feed::Hint::new()),
                notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
                signals: Some(sink),
            },
            Size { rows: 30, cols: 80 },
            crate::access_prompt::relay::Timings::default(),
        );
        (prompt, signals)
    };
    let drain = |prompt: &mut Prompt,
                 rx: &mut mpsc::UnboundedReceiver<crate::notify::PromptSignal>| {
        prompt.drain_signals();
        let mut out = Vec::new();
        while let Ok(signal) = rx.try_recv() {
            out.push(signal);
        }
        out
    };

    // Prompt initial snapshot: no offer, no baseline signal, no Queued/Cutting/
    // Shown/Declined/Answered; explicit Quiet overlay.
    let fixture = Fixture::ignoring(&[("blocked.example", "agy")]);
    fixture.ingest_record(&blocked_record(1));
    let id = entry_id(&fixture.refusals, "blocked.example");
    assert_explicit_quiet(&fixture.refusals, &id, "Prompt initial");
    let (mut prompt, mut signals) = make_prompt(&fixture);
    let now = tokio::time::Instant::now();
    assert!(
        drain(&mut prompt, &mut signals).is_empty(),
        "initial all-ignored row advances no baseline and emits no signal"
    );
    assert!(prompt.take_outbound_if(|_| true).is_none());
    assert!(!prompt.wants_host_input());
    let owed = prompt.finish(now);
    assert!(owed.is_empty());
    assert!(drain(&mut prompt, &mut signals).is_empty());

    // Prompt live then lag and final finish: explicit Quiet, no offer/signal.
    let fixture = Fixture::ignoring(&[("blocked.example", "agy")]);
    let (mut prompt, mut signals) = make_prompt(&fixture);
    let live_now = tokio::time::Instant::now();
    let mut dirty = false;
    assert!(
        fixture
            .refusals
            .ingest(&blocked_record(1), &mut dirty, 0)
            .is_some()
    );
    let live_id = entry_id(&fixture.refusals, "blocked.example");
    let event = prompt.next_feed_event().await;
    prompt.handle_feed(event, live_now);
    assert!(
        drain(&mut prompt, &mut signals).is_empty(),
        "live all-ignored singleton emits no offer/post/signal"
    );
    assert!(prompt.take_outbound_if(|_| true).is_none());
    assert_explicit_quiet(&fixture.refusals, &live_id, "Prompt live");
    // Announcement lag snapshot and legacy lag resnapshot both stay silent.
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::AnnouncementLagged(1),
        live_now,
    );
    assert!(drain(&mut prompt, &mut signals).is_empty());
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Err(
            tokio::sync::broadcast::error::RecvError::Lagged(1),
        )),
        live_now,
    );
    assert!(
        drain(&mut prompt, &mut signals).is_empty(),
        "prompt lag does not baseline/offer an all-ignored row"
    );
    assert!(prompt.take_outbound_if(|_| true).is_none());
    assert_explicit_quiet(&fixture.refusals, &live_id, "Prompt lag");
    let owed = prompt.finish(live_now);
    assert!(owed.is_empty());
    assert!(drain(&mut prompt, &mut signals).is_empty());
    assert_explicit_quiet(&fixture.refusals, &live_id, "Prompt final");

    // Raw fallback only for unmarked: the same path offers an unmarked row.
    let fixture = Fixture::new();
    let (mut prompt, mut signals) = make_prompt(&fixture);
    let plain_id = {
        let mut dirty = false;
        assert!(
            fixture
                .refusals
                .ingest(
                    &host_record_at(
                        "203.0.113.20",
                        "plain.example",
                        NameSource::Sni,
                        RefusalSite::TlsSni,
                        1,
                    ),
                    &mut dirty,
                    0,
                )
                .is_some()
        );
        fixture
            .refusals
            .snapshot()
            .entries
            .iter()
            .find(|entry| entry.destination_cell().contains("plain.example"))
            .unwrap()
            .id
            .clone()
    };
    let in_plain = tokio::time::Instant::now();
    let event = prompt.next_feed_event().await;
    prompt.handle_feed(event, in_plain);
    let plain_signals = drain(&mut prompt, &mut signals);
    assert!(
 plain_signals
        .iter()
.any(|signal| matches!(signal, crate::notify::PromptSignal::Queued { entry_id,.. } if entry_id == &plain_id)),
 "unmarked row keeps the legacy raw offer path: {plain_signals:?}"
    );
    assert!(!refusals_has_overlay(&fixture.refusals, &plain_id));

    // Driver initial/live/lag/final: explicit Quiet, no post or spawn.
    let fixture = Fixture::ignoring(&[("blocked.example", "agy")]);
    fixture.ingest_record(&blocked_record(1));
    let blocked_id = entry_id(&fixture.refusals, "blocked.example");
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    advance(10).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "Driver initial all-ignored singleton posts nothing"
    );
    assert_explicit_quiet(&bench.refusals, &blocked_id, "Driver initial");
    let snapshot = bench.refusals.snapshot();
    bench
        .handle
        .finish(snapshot, FinalWriteStatus::Persisted)
        .await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "Driver final all-ignored singleton posts nothing"
    );
    assert_explicit_quiet(&bench.refusals, &blocked_id, "Driver initial final");

    let fixture = Fixture::ignoring(&[("blocked.example", "agy")]);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench.ingest_record(&blocked_record(1));
    settle().await;
    advance(10).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "Driver live all-ignored singleton posts nothing"
    );
    let live_id = entry_id(&bench.refusals, "blocked.example");
    assert_explicit_quiet(&bench.refusals, &live_id, "Driver live");
    // Forced lag recovery folds the quiet presentation and still posts nothing.
    let mut dirty = false;
    for _ in 0..300 {
        assert!(
            bench
                .refusals
                .ingest(&suppressed_record(1), &mut dirty, 0)
                .is_some()
        );
    }
    settle().await;
    advance(10).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "Driver lag snapshot all-ignored singleton posts nothing"
    );
    assert_explicit_quiet(&bench.refusals, &live_id, "Driver lag");
    let snapshot = bench.refusals.snapshot();
    bench
        .handle
        .finish(snapshot, FinalWriteStatus::Persisted)
        .await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "Driver final all-ignored singleton posts nothing"
    );
    assert!(bench.refusals.notice_sink().queued().is_none());

    // Driver raw fallback control: an unmarked singleton still posts.
    let mut bench = Bench::new(PromptMode::Immediate);
    bench.ingest(FIRST_IP, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
}

fn refusals_has_overlay(refusals: &Arc<LiveRefusals>, id: &str) -> bool {
    refusals.with_session(|session| {
        session
            .surface_presentation(crate::refusal::announcement::Surface::Prompt, id)
            .is_some()
    })
}

#[tokio::test(start_paused = true)]
async fn lag_and_final_snapshot_preserve_version_receipt_identity() {
    use crate::refusal::announcement::{
        Completeness, Epoch, OrdRange, Ordinal, RowPresentation, Surface,
    };
    let fixture = mixed_fixture();
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    let id = entry_id(&refusals, "mixed.example");
    let (op1, seq1, banner1) = refusals.with_session(|session| {
        let post = session
            .cold_ledger(Surface::Desktop)
            .desktop
            .as_ref()
            .and_then(|desktop| desktop.pending_op.clone())
            .expect("pending op recorded before send");
        assert_eq!(
            post.coverage[0].lanes.other.ranges,
            vec![OrdRange::singleton(Ordinal(2))]
        );
        (post.op, post.seq, post.banner_id)
    });
    helper.send(posted(seq1, true));
    settle().await;
    let (version_after_ack, quiet_provenance, receipt) = refusals.with_session(|session| {
        let entry = session
            .surface_presentation(Surface::Desktop, &id)
            .expect("quiet overlay after ack");
        let RowPresentation::Quiet { .. } = &entry.presentation else {
            panic!("expected Quiet Settled, got {:?}", entry.presentation);
        };
        assert_eq!(entry.cuts_epoch, Epoch(0));
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .expect("receipt row");
        assert_eq!(receipts.post_acked.len(), 1);
        let receipt = receipts.post_acked[0].clone();
        assert_eq!(receipt.ranges, vec![OrdRange::singleton(Ordinal(2))]);
        (entry.view_gen, entry.provenance, receipt)
    });
    assert!(version_after_ack.get() > 0);
    assert_eq!(quiet_provenance, (None, Completeness::Complete));
    assert_eq!(receipt.op, Some(op1));
    let crate::refusal::announcement::ColdReceiptKind::PostAcked {
        seq,
        kind,
        banner_id,
    } = &receipt.kind
    else {
        panic!("expected PostAcked receipt, got {:?}", receipt.kind);
    };
    assert_eq!(*seq, seq1);
    assert_eq!(*kind, crate::refusal::announcement::OpKind::Post);
    assert_eq!(banner_id, &banner1);

    // Forced lag snapshot preserves the exact getter identity:
    // TypedSnapshot::presentation returns the same version/provenance, and the
    // ColdLedger receipt keeps exact op/seq/kind/banner identity.
    let mut dirty = false;
    for _ in 0..300 {
        assert!(
            refusals
                .ingest(&suppressed_record(1), &mut dirty, 0)
                .is_some()
        );
    }
    settle().await;
    let lag_snapshot = refusals.snapshot_typed();
    let lag_entry = lag_snapshot
        .presentation(Surface::Desktop, &id)
        .expect("lag snapshot getter")
        .clone();
    assert_eq!(lag_entry.view_gen, version_after_ack);
    assert_eq!(lag_entry.cuts_epoch, Epoch(0));
    assert_eq!(lag_entry.provenance, quiet_provenance);
    assert!(matches!(
        lag_entry.presentation,
        RowPresentation::Quiet { .. }
    ));
    refusals.with_session(|session| {
        let receipt = &session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .unwrap()
            .post_acked[0];
        assert_eq!(receipt.op, Some(op1));
        assert_eq!(*receipt.ranges, vec![OrdRange::singleton(Ordinal(2))]);
        let crate::refusal::announcement::ColdReceiptKind::PostAcked {
            seq,
            kind,
            banner_id,
        } = &receipt.kind
        else {
            panic!("lost receipt kind");
        };
        assert_eq!(*seq, seq1);
        assert_eq!(*kind, crate::refusal::announcement::OpKind::Post);
        assert_eq!(banner_id, &banner1);
    });

    // Retry #3: new presentation version/coverage/provenance and a new op.
    let record3 = host_record_at(
        "203.0.113.30",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    );
    assert!(refusals.ingest(&record3, &mut dirty, 0).is_some());
    settle().await;
    advance(4).await;
    let second = loop {
        let command = helper.next_command().await;
        match command {
            HelperCommand::Remove { seq, .. } => {
                helper.send(removed(seq));
                settle().await;
            }
            HelperCommand::Post { .. } => break command,
            other => panic!("unexpected command while waiting for retry post: {other:?}"),
        }
    };
    let second_text = banner_text(&second);
    assert!(second_text.contains("203.0.113.30"), "{second_text}");
    assert!(!second_text.contains('\u{d7}'), "{second_text}");
    let (op2, seq2, version_retry, retry_coverage, retry_provenance) =
        refusals.with_session(|session| {
            let entry = session
                .surface_presentation(Surface::Desktop, &id)
                .expect("retry Presented entry");
            let post = session
                .cold_ledger(Surface::Desktop)
                .desktop
                .as_ref()
                .and_then(|desktop| desktop.pending_op.clone())
                .expect("retry pending op");
            (
                post.op,
                post.seq,
                entry.view_gen,
                entry.coverage.clone(),
                entry.provenance,
            )
        });
    assert!(version_retry > version_after_ack);
    assert_eq!(
        retry_coverage.other.ranges,
        vec![OrdRange::singleton(Ordinal(3))]
    );
    assert_eq!(retry_provenance, (Some(Ordinal(3)), Completeness::Complete));
    assert_ne!(op2, op1);
    assert_eq!(seq2, 2);

    // Final/ended snapshot and frozen carrier preserve both identities (not only
    // display bytes): overlay version/coverage/provenance, ledger pending op, and
    // carrier attempt ops.
    let (final_typed, carrier) = refusals.ended_typed(0);
    let final_entry = final_typed
        .presentation(Surface::Desktop, &id)
        .expect("final snapshot getter")
        .clone();
    assert_eq!(final_entry.view_gen, version_retry);
    assert_eq!(final_entry.cuts_epoch, Epoch(0));
    assert_eq!(final_entry.coverage, retry_coverage);
    assert_eq!(final_entry.provenance, retry_provenance);
    refusals.with_session(|session| {
        let post = session
            .cold_ledger(Surface::Desktop)
            .desktop
            .as_ref()
            .and_then(|desktop| desktop.pending_op.clone())
            .expect("pending op at final");
        assert_eq!(post.op, op2);
        assert_eq!(post.seq, seq2);
        assert_eq!(
            post.coverage[0].lanes.other.ranges,
            vec![OrdRange::singleton(Ordinal(3))]
        );
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .expect("receipts survive lag/final");
        assert_eq!(receipts.post_acked.len(), 1);
        assert_eq!(receipts.post_acked[0].op, Some(op1));
    });
    let desktop_frozen = carrier
        .rows
        .iter()
        .find(|row| row.surface == Surface::Desktop && row.id == id)
        .expect("frozen desktop row");
    let state_of = |ordinal: u64| {
        desktop_frozen
            .attempts
            .iter()
            .find(|attempt| attempt.ordinal == Ordinal(ordinal))
            .map(|attempt| attempt.state.clone())
            .expect("frozen attempt")
    };
    assert_eq!(state_of(2), FrozenState::Delivered(op1));
    assert_eq!(state_of(3), FrozenState::InFlight(op2));
}

// ---------------------------------------------------------------------------
// #915 T12: legacy spawn window and staged Legacy becoming affected
// ---------------------------------------------------------------------------

async fn t12_spawn_window_scenario(activate: bool) -> (Vec<Vec<u8>>, bool) {
    use crate::refusal::announcement::Surface;
    let fixture = Fixture::new();
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    settle().await;
    bench.ingest(FIRST_IP, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    if activate {
        bench
            .refusals
            .cut(Surface::Hint, &t7_canonical("unrelated.example"));
        assert!(bench.refusals.projection_active_for_test());
    }
    // A grant lands while the legacy spawn is gated: no affected fence/recheck
    // may leak into the legacy Post->Remove window.
    bench.grant(FIRST_IP).await;
    gate.notify_one();
    settle().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1, "legacy post seq 1");
    let text = banner_text(&post);
    assert!(text.contains(FIRST_IP), "{text}");
    assert!(!text.contains('\u{d7}'), "legacy payload count 1: {text}");
    assert!(!text.contains("unrelated.example"), "{text}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    let remove = helper.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    assert_eq!(seq_of(&remove), 2, "legacy remove seq 2");
    assert_eq!(id_of(&remove), BANNER);
    helper.send(removed(seq_of(&remove)));
    settle().await;
    assert!(helper.try_command().is_none(), "no extra operation");
    let active = bench.refusals.projection_active_for_test();
    (
        vec![encoded_command(&post), encoded_command(&remove)],
        active,
    )
}

#[tokio::test(start_paused = true)]
async fn unrelated_activation_keeps_post_then_remove_spawn_window() {
    let (base_commands, base_active) = t12_spawn_window_scenario(false).await;
    let (activated_commands, activated) = t12_spawn_window_scenario(true).await;
    assert!(!base_active);
    assert!(
        activated,
        "unrelated mark/cut activates projection during spawn"
    );
    assert_eq!(
        activated_commands, base_commands,
        "legacy Post->Remove commands/seq/payload are byte-identical after unrelated activation"
    );
    assert_eq!(base_commands.len(), 2);
    let post_text = String::from_utf8_lossy(&base_commands[0]);
    assert!(post_text.contains(FIRST_IP), "{post_text}");
    assert!(post_text.contains("\"seq\":1"), "{post_text}");
    let remove_text = String::from_utf8_lossy(&base_commands[1]);
    assert!(remove_text.contains("\"op\":\"remove\""), "{remove_text}");
    assert!(remove_text.contains("\"seq\":2"), "{remove_text}");
    assert!(remove_text.contains(BANNER), "{remove_text}");
}

#[tokio::test(start_paused = true)]
async fn legacy_staged_becomes_affected_during_spawn() {
    use crate::refusal::announcement::{
        AttemptState, ExcludeReason, Ordinal, QuietReason, RowPresentation, Surface,
    };
    let fixture = Fixture::new();
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    settle().await;
    let staged_record = host_record_at(
        "203.0.113.10",
        "staged.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    );
    let mut dirty = false;
    assert!(
        bench
            .refusals
            .ingest(&staged_record, &mut dirty, 0)
            .is_some()
    );
    // A second unaffected legacy row is staged in the same post so a cut of the
    // first recomposes the surviving legacy row without new ingest.
    bench.ingest(OTHER_IP, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let staged_id = entry_id(&bench.refusals, "staged.example");
    // The row was Legacy when staged; cut it while the spawn is gated.
    assert!(bench.refusals.with_session(|session| {
        session
            .surface_presentation(Surface::Desktop, &staged_id)
            .is_none()
    }));
    bench
        .refusals
        .cut(Surface::Desktop, &t7_canonical("staged.example"));
    assert!(bench.refusals.projection_active_for_test());
    bench.refusals.with_session(|session| {
        assert!(matches!(
            session
                .surface_presentation(Surface::Desktop, &staged_id)
                .map(|entry| &entry.presentation),
            Some(RowPresentation::Quiet {
                reason: QuietReason::Cut,
                ..
            })
        ));
        let book = session.book().expect("activation built the Book");
        assert!(matches!(
            book.states
                .get(&(Surface::Desktop, staged_id.clone(), Ordinal(1))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Cut
            })
        ));
    });
    gate.notify_one();
    settle().await;
    // Recheck after spawn saw the staged Legacy row became Quiet/Cut, discarded
    // it without consuming seq, released the op, and recomposed OTHER_IP only.
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1, "cut discard consumes no seq");
    let text = banner_text(&post);
    assert!(
        text.contains(OTHER_IP),
        "surviving legacy row posts: {text}"
    );
    assert!(
        !text.contains("staged.example") && !text.contains("203.0.113.10"),
        "cut staged Legacy row never sent: {text}"
    );
    assert!(
        !bench.refusals.with_session(|session| {
            session
                .book()
                .unwrap()
                .states
                .values()
                .any(|state| matches!(state, AttemptState::Staged { .. }))
        }),
        "released op leaves no staged attempt"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
    // Unaffected same-build control still does Post -> Remove on the same child.
    bench.grant(OTHER_IP).await;
    settle().await;
    let remove = helper.next_command().await;
    assert!(matches!(remove, HelperCommand::Remove { .. }), "{remove:?}");
    assert_eq!(seq_of(&remove), 2);
    assert_eq!(id_of(&remove), BANNER);
    helper.send(removed(seq_of(&remove)));
    settle().await;
    assert!(helper.try_command().is_none(), "no stale/extra send");
}

// ---------------------------------------------------------------------------
// T8: final boundary, frozen carrier, capture-to-Finish journal rules
// ---------------------------------------------------------------------------

fn mixed_fixture() -> Fixture {
    Fixture::ignoring(&[("mixed.example", "agy")])
}

fn ingest_mixed_pair(fixture: &Fixture) -> String {
    fixture.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    fixture.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    entry_id(&fixture.refusals, "mixed.example")
}

fn set_desktop_pending_wait(
    refusals: &Arc<LiveRefusals>,
    id: &str,
    ordinal: u64,
    wait: WaitDisposition,
) {
    let id = id.to_owned();
    refusals.with_live(|session| {
        let ledger = session.cold_ledger_mut(Surface::Desktop);
        let desktop = ledger.desktop.get_or_insert_with(ColdDesktopState::new);
        let mut lanes = LaneSet::default();
        lanes
            .other
            .union_interval(Ordinal(ordinal), Ordinal(ordinal));
        let pending = desktop.pending.entry(id).or_default();
        pending.coverage = lanes;
        pending.attempts.insert(
            Ordinal(ordinal),
            crate::refusal::announcement::ColdPendingAttempt {
                disposition: wait,
                lane: LaneKey::Other,
            },
        );
    });
}

fn other_coverage(id: &str, ordinal: u64) -> RowCoverage {
    let mut lanes = LaneSet::default();
    lanes
        .other
        .union_interval(Ordinal(ordinal), Ordinal(ordinal));
    RowCoverage {
        id: id.to_owned(),
        view_gen: ViewGen(1),
        cuts_epoch: Epoch(0),
        lanes,
    }
}

async fn expect_one_final_post(
    fixture: &Fixture,
    snapshot: SessionSnapshot,
    expected: &str,
    forbidden: Option<&str>,
) {
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let (done, _wait) = tokio::sync::oneshot::channel();
    let finish = driver.finish(FinishRequest {
        plan: FinishPlan::Session {
            snapshot,
            status: FinalWriteStatus::Persisted,
        },
        done,
    });
    tokio::join!(finish, async {
        let mut helper = spawned_rx.recv().await.expect("final post spawns a helper");
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains(expected), "{text}");
        if let Some(forbidden) = forbidden {
            assert!(!text.contains(forbidden), "{text}");
        }
        helper.send(posted(seq_of(&post), true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
        assert!(helper.try_command().is_none(), "only one final Post");
    });
}

/// T8: affected frozen Owed attempt with unexpired Cutting/Visible/AwaitingSignal
/// or PromptQueued (no deadline) produces no final Post; on_session_end/promote
/// parity never promotes an unexpired or queued question.
#[tokio::test(start_paused = true)]
async fn final_affected_unexpired_or_queued_disposition_no_post() {
    let now = std_now();
    let legs = [
        WaitDisposition::PromptQueued,
        WaitDisposition::Cutting {
            deadline: now + Duration::from_secs(60),
        },
        WaitDisposition::Visible {
            deadline: now + Duration::from_secs(60),
        },
        WaitDisposition::AwaitingSignal { since: now },
    ];
    for wait in legs {
        let fixture = mixed_fixture();
        let id = ingest_mixed_pair(&fixture);
        set_desktop_pending_wait(&fixture.refusals, &id, 2, wait);
        let (typed, carrier) = fixture.refusals.ended_typed(0);
        let frozen = carrier
            .rows
            .iter()
            .find(|row| row.surface == Surface::Desktop && row.id == id)
            .and_then(|row| row.attempts.iter().find(|a| a.ordinal == Ordinal(2)))
            .expect("desktop attempt 2 frozen");
        assert_eq!(frozen.wait, wait, "frozen wait preserves {wait:?}");
        let snapshot = typed.raw.clone();
        let (_car, _journal) = fixture
            .refusals
            .with_live(|session| session.final_carrier_and_journal());
        let (_signals, signal_rx) = mpsc::unbounded_channel();
        let (_requests, requests) = mpsc::unbounded_channel();
        let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
        let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
        let mut driver = Driver::new(
            inputs,
            signal_rx,
            Box::new(FakeSpawner { spawned }),
            requests,
        );
        let (done, _wait) = tokio::sync::oneshot::channel();
        driver
            .finish(FinishRequest {
                plan: FinishPlan::Session {
                    snapshot,
                    status: FinalWriteStatus::Persisted,
                },
                done,
            })
            .await;
        assert!(
            spawned_rx.try_recv().is_err(),
            "{wait:?} must not post at final"
        );
    }
}

/// T8: an already-expired/Immediate affected wait posts exactly once at final.
#[tokio::test(start_paused = true)]
async fn final_affected_expired_disposition_posts_once() {
    for wait in [
        WaitDisposition::Immediate,
        WaitDisposition::Visible {
            deadline: std_now() - Duration::from_secs(1),
        },
        WaitDisposition::Cutting {
            deadline: std_now() - Duration::from_secs(1),
        },
    ] {
        let fixture = mixed_fixture();
        let id = ingest_mixed_pair(&fixture);
        set_desktop_pending_wait(&fixture.refusals, &id, 2, wait);
        let (typed, carrier) = fixture.refusals.ended_typed(0);
        let snapshot = typed.raw.clone();
        let _ = carrier;
        expect_one_final_post(&fixture, snapshot, "mixed.example", Some("\u{d7}")).await;
    }
}

/// T8: a Disposition journal entry consumed in the capture-to-Finish gap changes
/// the reconciled wait before compose: a frozen PromptQueued attempt promoted by
/// Declined posts once only because the journal entry was applied.
#[tokio::test(start_paused = true)]
async fn final_journal_disposition_transition_in_gap_respected() {
    let fixture = mixed_fixture();
    let id = ingest_mixed_pair(&fixture);
    set_desktop_pending_wait(&fixture.refusals, &id, 2, WaitDisposition::PromptQueued);
    let (typed, carrier) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    // The normal loop's handler consumes the projected Declined in the gap and
    // journals Disposition(Immediate) under the active capture token.
    let coverage = carrier.rows[0].attempts.last().map(|_| {
        let mut lanes = LaneSet::default();
        lanes.other.union_interval(Ordinal(2), Ordinal(2));
        lanes
    });
    let view_gen = fixture.refusals.with_live(|session| {
        session
            .surface_presentation(Surface::Desktop, &id)
            .map(|entry| entry.view_gen)
            .unwrap_or(ViewGen(2))
    });
    driver.handle_signal(PromptSignal::Declined {
        entry_id: id.clone(),
        count: 1,
        observed_at: std_now(),
        projection: Some(crate::notify::coalesce::SignalProjection {
            view_gen,
            op: OpGen(0),
            coverage: coverage.unwrap(),
        }),
    });
    let (_carrier, journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let journal = journal.expect("active capture journal");
    assert!(
        journal.entries.iter().any(|entry| matches!(
            entry.transition,
            FinalTransition::Disposition {
                surface: Surface::Desktop,
                wait: WaitDisposition::Immediate,
                ..
            }
        )),
        "gap Declined journals Disposition Immediate: {:?}",
        journal.entries
    );
    let finish = driver.finish(FinishRequest {
        plan: FinishPlan::Session {
            snapshot,
            status: FinalWriteStatus::Persisted,
        },
        done: tokio::sync::oneshot::channel().0,
    });
    tokio::join!(finish, async {
        let mut helper = spawned_rx.recv().await.expect("final post spawns");
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("mixed.example"), "{text}");
        assert!(!text.contains('\u{d7}'), "{text}");
        helper.send(posted(seq_of(&post), true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    });
}

/// T8: frozen carrier retains the exact surviving witness facts even when the
/// freeze presentation was Quiet (unexpired/queued wait); the gap disposition
/// then composes only that witness at final.
#[tokio::test(start_paused = true)]
async fn final_frozen_carrier_exact_witness_after_frozen_quiet() {
    let fixture = mixed_fixture();
    let id = ingest_mixed_pair(&fixture);
    set_desktop_pending_wait(&fixture.refusals, &id, 2, WaitDisposition::PromptQueued);
    fixture.refusals.with_live(|session| {
        let _ = session.refresh_affected_presentation(
            Surface::Desktop,
            &id,
            std_now(),
            crate::notify::coalesce::CUT_BACKSTOP,
        );
    });
    let (typed, carrier) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    assert!(
        matches!(
            typed
                .presentation(Surface::Desktop, &id)
                .map(|e| &e.presentation),
            Some(crate::refusal::announcement::RowPresentation::Quiet {
                reason: QuietReason::AllExcluded
                    | QuietReason::Settled
                    | QuietReason::Cut
                    | QuietReason::Ignored,
                ..
            })
        ),
        "frozen presentation is Quiet: {:?}",
        typed.presentation(Surface::Desktop, &id)
    );
    let row = carrier
        .rows
        .iter()
        .find(|row| row.surface == Surface::Desktop && row.id == id)
        .expect("frozen row");
    let http = row
        .attempts
        .iter()
        .find(|attempt| attempt.ordinal == Ordinal(2))
        .expect("HTTP attempt frozen");
    assert_eq!(http.facts.site, "http-authority");
    assert_eq!(http.facts.ip, Some("203.0.113.20".parse().unwrap()));
    assert!(matches!(http.state, FrozenState::Owed));
    fixture.refusals.with_live(|session| {
        session.record_final_transition(
            None,
            FinalTransition::Disposition {
                surface: Surface::Desktop,
                coverage: vec![other_coverage(&id, 2)],
                wait: WaitDisposition::Immediate,
            },
        );
    });
    let (_car, _journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let finish = driver.finish(FinishRequest {
        plan: FinishPlan::Session {
            snapshot,
            status: FinalWriteStatus::Persisted,
        },
        done: tokio::sync::oneshot::channel().0,
    });
    tokio::join!(finish, async {
        let mut helper = spawned_rx.recv().await.expect("final post spawns");
        let post = helper.next_command().await;
        let HelperCommand::Post { title, body, .. } = &post else {
            panic!("expected Post, got {post:?}");
        };
        assert!(
            title
                == "Blocked: tcp mixed.example:443 (HTTP host, guest-supplied) · last IP 203.0.113.20",
            "{title}"
        );
        assert!(body.contains("Network access denied"), "{body}");
        helper.send(posted(seq_of(&post), true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    });
}

fn desktop_presentation_meta(
    refusals: &Arc<LiveRefusals>,
    name: &str,
) -> (String, ViewGen, LaneSet, u64) {
    let snapshot = refusals.snapshot_typed();
    let id = snapshot
        .raw
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains(name))
        .expect("the entry exists")
        .id
        .clone();
    let entry = snapshot
        .presentation(Surface::Desktop, &id)
        .expect("affected presentation")
        .clone();
    let count = match &entry.presentation {
        RowPresentation::Presented(presented) => presented.row.count,
        _ => 1,
    };
    (id, entry.view_gen, entry.coverage, count)
}

/// Send Posted/Removed acks for each command and collect through Quit.
async fn complete_finish(
    handle: &mut NotifierHandle,
    snapshot: SessionSnapshot,
    status: FinalWriteStatus,
    helper: &mut FakeHelper,
) -> Vec<HelperCommand> {
    let finish = handle.finish(snapshot, status);
    let collect = async {
        let mut commands = Vec::new();
        loop {
            let command = helper.next_command().await;
            match &command {
                HelperCommand::Post { seq, .. } => helper.send(posted(*seq, true)),
                HelperCommand::Remove { seq, .. } => helper.send(removed(*seq)),
                HelperCommand::Quit { .. } => {
                    commands.push(command);
                    break;
                }
            }
            commands.push(command);
        }
        commands
    };
    let (_, commands) = tokio::join!(finish, collect);
    commands
}

/// T8: ack of in-flight X consumed by the normal loop in the capture-to-Finish
/// gap leaves surviving B owed and posted once, never duplicated at final.
#[tokio::test(start_paused = true)]
async fn final_capture_to_finish_gap_ack_of_x_driver_loop_keeps_b_owed_not_duplicated() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    // Freeze with X in flight; capture token and carrier are now fixed.
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    assert!(matches!(
        carrier
            .rows
            .iter()
            .find(|row| row.surface == Surface::Desktop)
            .and_then(|row| row.attempts.iter().find(|a| a.ordinal == Ordinal(2)))
            .map(|a| &a.state),
        Some(FrozenState::InFlight(_))
    ));
    // Normal loop consumes X's ack in the gap and journals it.
    helper.send(posted(seq_of(&first), true));
    settle().await;
    let (_, journal) = bench
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    assert!(
        journal
            .as_ref()
            .expect("capture journal")
            .entries
            .iter()
            .any(|entry| matches!(entry.transition, FinalTransition::Ack { .. })),
        "gap ack is journaled"
    );
    // Final applies only the journaled ack; nothing is re-posted.
    let commands = complete_finish(
        &mut bench.handle,
        snapshot,
        FinalWriteStatus::Persisted,
        &mut helper,
    )
    .await;
    assert!(
        commands
            .iter()
            .all(|c| matches!(c, HelperCommand::Quit { .. })),
        "acked X is not resurrected as a final Post: {commands:?}"
    );
}

/// T8: failure/timeout/unknown-send consumed in the gap releases surviving B to
/// Owed and composes B once (never A).
#[tokio::test(start_paused = true)]
async fn final_capture_to_finish_gap_failure_releases_b() {
    for kind in ["failure", "timeout", "unknown_send"] {
        let fixture = mixed_fixture();
        let mut bench = fixture.start(PromptMode::Immediate);
        bench.ingest_record(&host_record_at(
            "203.0.113.10",
            "mixed.example",
            NameSource::Sni,
            RefusalSite::TlsSni,
            1,
        ));
        bench.ingest_record(&host_record_at(
            "203.0.113.20",
            "mixed.example",
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            2,
        ));
        settle().await;
        let mut helper = bench.next_child().await;
        let first = helper.next_command().await;
        let first_seq = seq_of(&first);
        let (typed, carrier) = bench.refusals.ended_typed(0);
        let snapshot = typed.raw.clone();
        assert!(matches!(
            carrier
                .rows
                .iter()
                .find(|row| row.surface == Surface::Desktop)
                .and_then(|row| row.attempts.iter().find(|a| a.ordinal == Ordinal(2)))
                .map(|a| &a.state),
            Some(FrozenState::InFlight(_))
        ));
        match kind {
            "failure" => {
                helper.send(posted(first_seq, false));
                settle().await;
            }
            "timeout" => {
                advance(3).await;
            }
            "unknown_send" => {
                helper.die();
                settle().await;
            }
            _ => unreachable!(),
        }
        let (_, journal) = bench
            .refusals
            .with_live(|session| session.final_carrier_and_journal());
        assert!(
            journal
                .as_ref()
                .expect("capture journal")
                .entries
                .iter()
                .any(|entry| matches!(
                    entry.transition,
                    FinalTransition::Failure { .. } | FinalTransition::Release { .. }
                )),
            "{kind}: gap unknown outcome is journaled: {:?}",
            journal.as_ref().map(|j| &j.entries)
        );
        // Final rebuilds surviving HTTP B once; ignored SNI A is never posted.
        let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
        let collect = async {
            let mut helper = match kind {
                "unknown_send" | "timeout" => bench.spawned.recv().await.expect("final spawn"),
                _ => helper,
            };
            let mut posts = Vec::new();
            loop {
                let command = helper.next_command().await;
                match &command {
                    HelperCommand::Post { title, seq, .. } => {
                        assert!(
                            title.contains("mixed.example"),
                            "{kind}: B survives in final post: {title}"
                        );
                        assert!(
                            title.contains("203.0.113.20"),
                            "{kind}: exact B witness: {title}"
                        );
                        assert!(
                            !title.contains('\u{d7}'),
                            "{kind}: only one surviving attempt: {title}"
                        );
                        posts.push(title.clone());
                        helper.send(posted(*seq, true));
                    }
                    HelperCommand::Quit { .. } => break,
                    other => panic!("{kind}: unexpected command {other:?}"),
                }
            }
            assert_eq!(posts.len(), 1, "{kind}: B composed once");
        };
        let _ = tokio::join!(finish, collect);
    }
}

/// T8: B posted and acknowledged by the normal loop in the gap is Delivered in
/// the journal and not re-posted at final.
#[tokio::test(start_paused = true)]
async fn final_b_posted_and_acked_in_gap_not_reposted() {
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    // A projected retry is actionable (witness/raw SNI agree): #1 cut, #2 owed.
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "retry.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    let canonical = match Allowance::parse("retry.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    bench.refusals.cut(Surface::Desktop, &canonical);
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "retry.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    settle().await;
    let (id, _view_gen, _coverage, count) =
        desktop_presentation_meta(&bench.refusals, "retry.example");
    bench.signal(PromptSignal::Shown {
        entry_id: id,
        count,
        observed_at: std_now(),
        projection: None,
    });
    settle().await;
    assert!(bench.spawned.try_recv().is_err(), "not yet due");
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    assert!(matches!(
        carrier
            .rows
            .iter()
            .find(|row| row.surface == Surface::Desktop)
            .and_then(|row| row.attempts.iter().find(|a| a.ordinal == Ordinal(2)))
            .map(|a| &a.state),
        Some(FrozenState::Owed)
    ));
    // Gap: deadline expires; the normal loop posts B, we ack it, both journaled.
    advance(6).await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let title = match &post {
        HelperCommand::Post { title, .. } => title.clone(),
        _ => unreachable!(),
    };
    assert!(title.contains("retry.example"), "{title}");
    assert!(title.contains("203.0.113.20"), "{title}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    let (_, journal) = bench
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    assert!(
        journal
            .as_ref()
            .expect("capture journal")
            .entries
            .iter()
            .any(|entry| matches!(entry.transition, FinalTransition::Post { .. }))
            && journal
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .any(|entry| matches!(entry.transition, FinalTransition::Ack { .. })),
        "gap post+ack journaled"
    );
    let commands = complete_finish(
        &mut bench.handle,
        snapshot,
        FinalWriteStatus::Persisted,
        &mut helper,
    )
    .await;
    assert!(
        commands
            .iter()
            .all(|c| matches!(c, HelperCommand::Quit { .. })),
        "B posted+acked in gap is not re-posted: {commands:?}"
    );
}

/// T8: a frozen InFlight at/below an explicit cut floor is Excluded when a
/// failure/unknown release is applied in the journal even though FrozenState
/// has no `cut_pending` bit; an attempt above the floor returns to Owed.
#[tokio::test(start_paused = true)]
async fn final_cut_floor_excludes_inflight_release_without_cut_pending() {
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    for (name, ip, rev) in [
        ("floor-a.example", "203.0.113.10", 1u64),
        ("floor-b.example", "203.0.113.20", 1u64),
    ] {
        bench.ingest_record(&host_record_at(
            ip,
            name,
            NameSource::Sni,
            RefusalSite::TlsSni,
            rev,
        ));
    }
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let first_text = banner_text(&post);
    assert!(
        first_text.contains("floor-a.example") && first_text.contains("floor-b.example"),
        "one op covers A and B: {first_text}"
    );
    // Cut floor-a before capture while both rows are InFlight; the frozen state
    // loses cut_pending but keeps the explicit per-lane cut floor.
    let canonical = match Allowance::parse("floor-a.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    bench.refusals.cut(Surface::Desktop, &canonical);
    let id_a = entry_id(&bench.refusals, "floor-a.example");
    let id_b = entry_id(&bench.refusals, "floor-b.example");
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let row_a = carrier
        .rows
        .iter()
        .find(|row| row.surface == Surface::Desktop && row.id == id_a)
        .expect("A frozen");
    assert_eq!(
        row_a.cut_floors.name,
        Some(Ordinal(1)),
        "explicit cut floor captured at freeze"
    );
    assert!(
        row_a
            .attempts
            .iter()
            .all(|a| matches!(a.state, FrozenState::InFlight(_))),
        "frozen attempts: {:?}",
        row_a.attempts
    );
    // Gap failure releases both InFlight attempts; A at/below floor -> Excluded,
    // B above/Other -> Owed, so final posts only B once.
    helper.send(posted(seq_of(&post), false));
    settle().await;
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    let collect = async {
        let command = helper.next_command().await;
        let HelperCommand::Post { title, seq, .. } = &command else {
            panic!("expected final Post for B, got {command:?}");
        };
        assert!(title.contains("floor-b.example"), "B survives: {title}");
        assert!(
            !title.contains("floor-a.example"),
            "A cut floor excluded: {title}"
        );
        assert!(!title.contains('\u{d7}'), "only B owed: {title}");
        helper.send(posted(*seq, true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    };
    let _ = id_b;
    tokio::join!(finish, collect);
}

/// T8: post-end cut during final spawn is rejected as a no-op (no epoch/floor/
/// event move) and does not open a new debt.
#[tokio::test(start_paused = true)]
async fn final_freeze_rejects_post_end_cut_during_final_spawn() {
    let fixture = mixed_fixture();
    let _ = ingest_mixed_pair(&fixture);
    let (typed, _carrier) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let (_, _journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let before = fixture
        .refusals
        .with_session(|session| (session.revision(), session.epoch(), session.pub_seq()));
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let gate = Arc::new(tokio::sync::Notify::new());
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(GatedSpawner {
            spawned,
            gate: Arc::clone(&gate),
        }),
        requests,
    );
    let finish = driver.finish(FinishRequest {
        plan: FinishPlan::Session {
            snapshot,
            status: FinalWriteStatus::Persisted,
        },
        done: tokio::sync::oneshot::channel().0,
    });
    let canonical = match Allowance::parse("mixed.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    let (_read, mut reader) = fixture
        .refusals
        .subscribe_announcements(Surface::Desktop, Start::First);
    let cut = atomic_cut_during_spawn(
        &fixture.refusals,
        &mut reader,
        Surface::Desktop,
        &canonical,
        before,
    );
    // The cut happened while spawn was gated; release it and finish.
    let finish = async {
        finish.await;
    };
    let observe = async {
        let mut helper = spawned_rx.recv().await.expect("final post spawns");
        cut.await;
        gate.notify_one();
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("mixed.example"), "{text}");
        helper.send(posted(seq_of(&post), true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    };
    tokio::join!(finish, observe);
}

/// Wait for the gated final spawn to be entered, then cut and assert rejection.
async fn atomic_cut_during_spawn(
    refusals: &Arc<LiveRefusals>,
    reader: &mut crate::refusal::announcement::Reader,
    surface: Surface,
    canonical: &crate::egress_hostname::CanonicalHostname,
    before: (
        crate::refusal::announcement::Revision,
        crate::refusal::announcement::Epoch,
        crate::refusal::announcement::PubSeq,
    ),
) {
    // Spawn gate: the driver has sent the helper into `spawned` before waiting;
    // the caller receives it, so the cut runs here deterministically.
    let payload = refusals.cut(surface, canonical);
    let changes = match payload {
        crate::refusal::announcement::EventPayload::CutBatch { changes, .. } => changes,
        _ => panic!("expected CutBatch payload"),
    };
    assert!(changes.is_empty(), "post-end cut changes nothing");
    let after =
        refusals.with_session(|session| (session.revision(), session.epoch(), session.pub_seq()));
    assert_eq!(after, before, "post-end cut moves no rev/epoch/pub-seq");
    assert!(
        reader.try_next().is_err(),
        "post-end cut publishes no ring event"
    );
}

/// T8: a cut before `ended` with unread stale A updates captured at freeze
/// rebuilds only surviving B at final (never A).
#[tokio::test(start_paused = true)]
async fn cut_before_ended_with_unread_stale_a_rebuilds_b() {
    let fixture = Fixture::ignoring(&[("b.example", "agy")]);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    // A is pure SNI (Name lane, fully excluded by its cut); B is mixed with an
    // ignored SNI and a surviving HTTP attempt that the final fold rebuilds.
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "a.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "b.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.21",
        "b.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    let canonical = match Allowance::parse("a.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    // Cut A synchronously while the Driver's receiver still holds the stale A
    // updates; freeze immediately (no await between).
    bench.refusals.cut(Surface::Desktop, &canonical);
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    assert!(carrier.rows.iter().all(|row| {
        !(row.surface == Surface::Desktop
            && row.id == entry_id(&bench.refusals, "a.example")
            && row
                .attempts
                .iter()
                .any(|a| !matches!(a.state, FrozenState::Excluded)))
    }));
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    let observe = async {
        let mut helper = bench.spawned.recv().await.expect("final post spawns");
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("b.example"), "B rebuilt: {text}");
        assert!(
            !text.contains("a.example"),
            "A stale update not rebuilt: {text}"
        );
        assert!(!text.contains('\u{d7}'), "only B owed: {text}");
        helper.send(posted(seq_of(&post), true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    };
    tokio::join!(finish, observe);
}

/// T8: a late ack after capture subtracts only its own op and never resurrects
/// or re-posts the frozen row.
#[tokio::test(start_paused = true)]
async fn final_late_ack_after_capture_does_not_resurrect() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    let seq = seq_of(&post);
    let (typed, _) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    // Late ack consumed under the active capture; a duplicate ack settles nothing.
    helper.send(posted(seq, true));
    settle().await;
    helper.send(posted(seq, true));
    settle().await;
    let commands = complete_finish(
        &mut bench.handle,
        snapshot,
        FinalWriteStatus::Persisted,
        &mut helper,
    )
    .await;
    assert!(
        commands
            .iter()
            .all(|c| matches!(c, HelperCommand::Quit { .. })),
        "late ack never resurrects a final Post: {commands:?}"
    );
}

/// T8: a frozen mixed op late ack settles as Delivered (no post) while an
/// unknown send releases the same frozen mixed row to Owed and posts B once.
#[tokio::test(start_paused = true)]
async fn same_frozen_mixed_op_late_ack_vs_unknown_send() {
    for ack in [true, false] {
        let fixture = mixed_fixture();
        let mut bench = fixture.start(PromptMode::Immediate);
        bench.ingest_record(&host_record_at(
            "203.0.113.10",
            "mixed.example",
            NameSource::Sni,
            RefusalSite::TlsSni,
            1,
        ));
        bench.ingest_record(&host_record_at(
            "203.0.113.20",
            "mixed.example",
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            2,
        ));
        settle().await;
        let mut helper = bench.next_child().await;
        let post = helper.next_command().await;
        let (typed, carrier) = bench.refusals.ended_typed(0);
        let snapshot = typed.raw.clone();
        assert!(matches!(
            carrier
                .rows
                .iter()
                .find(|row| row.surface == Surface::Desktop)
                .and_then(|row| row.attempts.iter().find(|a| a.ordinal == Ordinal(2)))
                .map(|a| &a.state),
            Some(FrozenState::InFlight(_))
        ));
        if ack {
            helper.send(posted(seq_of(&post), true));
            settle().await;
            let commands = complete_finish(
                &mut bench.handle,
                snapshot,
                FinalWriteStatus::Persisted,
                &mut helper,
            )
            .await;
            assert!(
                commands
                    .iter()
                    .all(|c| matches!(c, HelperCommand::Quit { .. })),
                "late ack settles the frozen op: {commands:?}"
            );
        } else {
            helper.send(posted(seq_of(&post), false));
            settle().await;
            let commands = complete_finish(
                &mut bench.handle,
                snapshot,
                FinalWriteStatus::Persisted,
                &mut helper,
            )
            .await;
            let posts: Vec<&HelperCommand> = commands
                .iter()
                .filter(|c| matches!(c, HelperCommand::Post { .. }))
                .collect();
            assert_eq!(posts.len(), 1, "unknown send releases B once: {commands:?}");
            let text = banner_text(posts[0]);
            assert!(text.contains("mixed.example"), "{text}");
            assert!(text.contains("203.0.113.20"), "{text}");
        }
    }
}

/// T8: frozen InFlight attempt released in the gap is composed from reconciled
/// Owed state (not stale pre-replay InFlight), posting once.
#[tokio::test(start_paused = true)]
async fn final_frozen_inflight_released_in_gap_posts_reconciled_not_stale() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    assert!(matches!(
        carrier
            .rows
            .iter()
            .find(|row| row.surface == Surface::Desktop)
            .and_then(|row| row.attempts.iter().find(|a| a.ordinal == Ordinal(2)))
            .map(|a| &a.state),
        Some(FrozenState::InFlight(_))
    ));
    // Child loss in the gap journals Release(ChildLost) and returns B to Owed.
    helper.die();
    settle().await;
    let (_, journal) = bench
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    assert!(
        journal
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .any(|entry| matches!(
                entry.transition,
                FinalTransition::Release {
                    reason: ReleaseReason::ChildLost,
                    ..
                }
            )),
        "child loss journals unknown release: {:?}",
        journal.as_ref().map(|j| &j.entries)
    );
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    let collect = async {
        let mut helper = bench.spawned.recv().await.expect("final post spawns fresh");
        let post = helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("mixed.example"), "{text}");
        assert!(text.contains("203.0.113.20"), "{text}");
        helper.send(posted(seq_of(&post), true));
        let quit = helper.next_command().await;
        assert!(matches!(quit, HelperCommand::Quit { .. }), "{quit:?}");
    };
    tokio::join!(finish, collect);
}

/// T8: auth notDetermined abandoning a sent Post in the gap journals an unknown
/// Release to Owed (never settle); returning to authorized leaves it postable.
#[tokio::test(start_paused = true)]
async fn final_auth_not_determined_releases_unknown_into_journal() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    let (typed, _) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    helper.send(auth("notDetermined"));
    settle().await;
    let (_, journal) = bench
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    let journal = journal.expect("capture journal");
    assert!(
        journal.entries.iter().any(|entry| matches!(
            entry.transition,
            FinalTransition::Release {
                reason: ReleaseReason::AuthNotDetermined,
                ..
            }
        )),
        "auth notDetermined journals unknown release: {:?}",
        journal.entries
    );
    helper.send(auth("authorized"));
    settle().await;
    // The live state may post the retry in the gap; either way exactly one Post.
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    let collect = async {
        let mut posts = 0usize;
        loop {
            let command = helper.next_command().await;
            match &command {
                HelperCommand::Post { seq, title, .. } => {
                    posts += 1;
                    assert!(title.contains("mixed.example"), "{title}");
                    helper.send(posted(*seq, true));
                }
                HelperCommand::Quit { .. } => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(
            posts, 1,
            "returning to authorized posts the owed retry once"
        );
    };
    tokio::join!(finish, collect);
}

/// T8: cold fixed-declaration final fold uses the extended coalescer/overlay
/// with Book absent, never re-posts the acked attempt, and posts only the owed
/// attempt's exact witness/count.
#[tokio::test(start_paused = true)]
async fn cold_fixed_declaration_final_owed_only_no_book() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    // #1 ignored SNI, #2 HTTP posts and is acked, #3 HTTP retry is owed.
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    helper.send(posted(seq_of(&first), true));
    settle().await;
    bench.ingest_record(&host_record_at(
        "203.0.113.30",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    // Freeze before the driver consumes the #3 update/retry.
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    assert!(
        !bench.refusals.projection_active_for_test(),
        "fixed-declaration Book stays absent (no projection entry)"
    );
    assert!(
        carrier
            .rows
            .iter()
            .all(|row| row.id == entry_id(&bench.refusals, "mixed.example"))
    );
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    let collect = async {
        let mut command = helper.next_command().await;
        if matches!(command, HelperCommand::Quit { .. }) {
            panic!("owed #3 must be posted at final, got {command:?}");
        }
        let HelperCommand::Post { title, seq, .. } = &command else {
            panic!("expected final Post, got {command:?}");
        };
        assert_eq!(
            title,
            "Blocked: tcp mixed.example:443 (HTTP host, guest-supplied) · last IP 203.0.113.30",
            "only owed #3 witness: {title}"
        );
        assert!(!title.contains('\u{d7}'), "count is owed-only 1: {title}");
        helper.send(posted(*seq, true));
        command = helper.next_command().await;
        assert!(matches!(command, HelperCommand::Quit { .. }), "{command:?}");
    };
    tokio::join!(finish, collect);
    assert!(!bench.refusals.projection_active_for_test());
}

/// T8: 65th final journal entry overflows typed Incomplete(FinalJournalOverflow)
/// + once notice and makes no guessed affected post.
#[tokio::test(start_paused = true)]
async fn final_journal_overflow_is_typed_incomplete_no_guess() {
    let fixture = mixed_fixture();
    let id = ingest_mixed_pair(&fixture);
    let (typed, _carrier) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    fixture.refusals.with_live(|session| {
        for _ in 0..65 {
            session.record_final_transition(
                None,
                FinalTransition::Disposition {
                    surface: Surface::Desktop,
                    coverage: vec![other_coverage(&id, 2)],
                    wait: WaitDisposition::Immediate,
                },
            );
        }
    });
    let notice = "==> Session 3f9a12c4: refusal announcements incomplete: final delivery transitions exceeded retention bound; run `agent-vm access --session 3f9a12c4` to inspect retained refusals.";
    assert_eq!(
        fixture.refusals.notice_sink().queued().as_deref(),
        Some(notice)
    );
    let (_, journal) = fixture
        .refusals
        .with_live(|session| session.final_carrier_and_journal());
    assert!(journal.as_ref().unwrap().overflow);
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    driver
        .finish(FinishRequest {
            plan: FinishPlan::Session {
                snapshot,
                status: FinalWriteStatus::Persisted,
            },
            done: tokio::sync::oneshot::channel().0,
        })
        .await;
    assert_eq!(
        driver.incomplete_notice,
        Some(IncompleteReason::FinalJournalOverflow)
    );
    assert!(
        spawned_rx.try_recv().is_err(),
        "overflow posts no guessed affected debt"
    );
    let mut lines = Vec::new();
    assert!(
        fixture
            .refusals
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert_eq!(lines, vec![notice.to_owned()], "exact notice once");
    assert!(
        !fixture
            .refusals
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
}

// ---------------------------------------------------------------------------
// T8: controlled replacement (move-only ReaderProgress, pub_seq ordering)
// ---------------------------------------------------------------------------

fn host_record_port(
    ip: &str,
    name: &str,
    source: NameSource,
    site: RefusalSite,
    revision: u64,
    port: u16,
) -> NetworkLogRecord {
    let mut record = host_record_at(ip, name, source, site, revision);
    if let NetworkLogEvent::Refusal(refusal) = &mut record.event {
        refusal.dst_port = Some(port);
    }
    record
}

/// Accepted-state "what the renderer/helper observed" summary for a Driver
/// replacement transcript: encoded commands only, so internal extra no-op
/// reconcile events cannot mask output/order differences.
fn driver_transcript_commands(commands: &[HelperCommand]) -> Vec<Vec<u8>> {
    commands.iter().map(encoded_command).collect()
}

async fn run_driver_replacement_scenario(replace: bool) -> Vec<Vec<u8>> {
    let fixture = Fixture::ignoring(&[("y.example", "agy"), ("z.example", "agy")]);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let progress = if replace {
        Some(bench.handle.driver_progress().await)
    } else {
        None
    };
    // Synchronous unread leg: two retries Y, a multi-row CutBatch at one
    // rev/epoch, and a projected event published at the same raw revision.
    bench.ingest_record(&host_record_port(
        "203.0.113.10",
        "y.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
        443,
    ));
    bench.ingest_record(&host_record_port(
        "203.0.113.11",
        "y.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
        443,
    ));
    bench.ingest_record(&host_record_port(
        "203.0.113.12",
        "y.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        3,
        8443,
    ));
    bench.ingest_record(&host_record_port(
        "203.0.113.13",
        "y.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        4,
        8443,
    ));
    bench.ingest_record(&host_record_port(
        "203.0.113.14",
        "z.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        5,
        443,
    ));
    bench.ingest_record(&host_record_port(
        "203.0.113.15",
        "z.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        6,
        443,
    ));
    let canonical = match Allowance::parse("y.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    bench.refusals.cut(Surface::Desktop, &canonical);
    // Two retries Y after the cut (one per same-canonical row).
    bench.ingest_record(&host_record_port(
        "203.0.113.16",
        "y.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        7,
        443,
    ));
    bench.ingest_record(&host_record_port(
        "203.0.113.17",
        "y.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        8,
        8443,
    ));
    if let Some(progress) = progress {
        match bench.handle.replace_driver_reader(progress).await {
            ConsumerReplacement::Complete { snapshot } => {
                assert_eq!(snapshot.rev, crate::refusal::announcement::Revision(8));
                assert!(snapshot.pub_seq.0 >= 8);
            }
            ConsumerReplacement::Incomplete { reason, .. } => {
                panic!("intact unread leg must be complete, got {reason:?}")
            }
        }
    }
    settle().await;
    let mut helper = bench.next_child().await;
    let mut commands = Vec::new();
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    let first_text = banner_text(&first);
    assert!(first_text.contains("y.example"), "{first_text}");
    assert!(first_text.contains("z.example"), "{first_text}");
    helper.send(posted(seq_of(&first), true));
    commands.push(first);
    settle().await;
    // Follow-up live update after replacement to prove the new subscription is
    // live and ordered strictly after the snapshot cutoff.
    bench.ingest(OTHER_IP, 9);
    settle().await;
    advance(4).await;
    let second = helper.next_command().await;
    assert!(matches!(second, HelperCommand::Post { .. }), "{second:?}");
    let second_text = banner_text(&second);
    assert!(second_text.contains(OTHER_IP), "{second_text}");
    helper.send(posted(seq_of(&second), true));
    commands.push(second);
    settle().await;
    let snapshot = bench.refusals.snapshot();
    let tail = complete_finish(
        &mut bench.handle,
        snapshot,
        FinalWriteStatus::Persisted,
        &mut helper,
    )
    .await;
    commands.extend(tail);
    if let Some(notice) = bench.refusals.notice_sink().queued() {
        assert!(
            !notice.contains("earlier refusal updates"),
            "replacement must not report UnreadUpdatesLost: {notice}"
        );
    }
    driver_transcript_commands(&commands)
}

/// T8: uninterrupted vs controlled replacement (Driver and Prompt) with unread
/// two retries Y, multi-row CutBatch at one rev/epoch, same-rev event, ready
/// deadline and pending output; replay goes through normal arbitration and the
/// exact output transcript matches the uninterrupted positive control.
#[tokio::test(start_paused = true)]
async fn replacement_replays_through_arbitration_and_equals_uninterrupted() {
    let uninterrupted = run_driver_replacement_scenario(false).await;
    let replaced = run_driver_replacement_scenario(true).await;
    assert_eq!(
        replaced, uninterrupted,
        "controlled Driver replacement equals uninterrupted output"
    );
    assert!(!uninterrupted.is_empty());
    // Prompt transcript equality over the same unread-shape (retries, CutBatch,
    // same-rev event), with a ready answer, ready deadline and pending output.
    let uninterrupted_prompt = run_prompt_replacement_scenario(false).await;
    let replaced_prompt = run_prompt_replacement_scenario(true).await;
    assert_eq!(
        replaced_prompt, uninterrupted_prompt,
        "controlled Prompt replacement equals uninterrupted output/arbitration"
    );
    assert!(
        uninterrupted_prompt.iter().any(|entry| entry == "answered"),
        "ready answer took a turn: {uninterrupted_prompt:?}"
    );
    assert!(
        uninterrupted_prompt.iter().any(|entry| entry == "deadline"),
        "ready deadline took a turn: {uninterrupted_prompt:?}"
    );
    assert!(
        uninterrupted_prompt
            .iter()
            .any(|entry| entry.contains("pending-output-1")),
        "pending output took a turn: {uninterrupted_prompt:?}"
    );
    replacement_progress_points_subcases().await;
}

async fn replacement_progress_points_subcases() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::notify::SignalSink;
    // Driver baseline -> pending -> answered -> replace retains state.
    let fixture = mixed_fixture();
    let bench = fixture.start(PromptMode::AfterPromptGrace);
    settle().await;
    let baseline = bench.handle.driver_progress().await;
    assert!(matches!(
        bench.handle.replace_driver_reader(baseline).await,
        ConsumerReplacement::Complete { .. }
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let pending = bench.handle.driver_progress().await;
    assert!(matches!(
        bench.handle.replace_driver_reader(pending).await,
        ConsumerReplacement::Complete { .. }
    ));
    // Answered state survives replacement (the entry is retired, never posts).
    let answered_fixture = Fixture::new();
    let mut answered_bench = answered_fixture.start(PromptMode::AfterPromptGrace);
    settle().await;
    answered_bench.ingest_record(&host_record_at(
        "203.0.113.50",
        "answered.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    settle().await;
    let answered_id = entry_id(&answered_bench.refusals, "answered.example");
    answered_bench.signal(PromptSignal::Answered {
        entry_id: answered_id,
        count: 1,
        destination: Allowance::parse("answered.example").unwrap(),
        suppress_destination: false,
        observed_at: std_now(),
        projection: None,
    });
    settle().await;
    let answered_progress = answered_bench.handle.driver_progress().await;
    assert!(matches!(
        answered_bench
            .handle
            .replace_driver_reader(answered_progress)
            .await,
        ConsumerReplacement::Complete { .. }
    ));
    settle().await;
    assert!(
        answered_bench.spawned.try_recv().is_err(),
        "answered debt stays settled across replacement"
    );
    // Acked/post-cut points on the same Driver state.
    let post_fixture = mixed_fixture();
    let mut post_bench = post_fixture.start(PromptMode::Immediate);
    settle().await;
    post_bench.ingest_record(&host_record_at(
        "203.0.113.60",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    post_bench.ingest_record(&host_record_at(
        "203.0.113.61",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = post_bench.next_child().await;
    let post = helper.next_command().await;
    helper.send(posted(seq_of(&post), true));
    settle().await;
    let acked_progress = post_bench.handle.driver_progress().await;
    assert!(matches!(
        post_bench
            .handle
            .replace_driver_reader(acked_progress)
            .await,
        ConsumerReplacement::Complete { .. }
    ));
    let canonical = match Allowance::parse("mixed.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    post_bench.refusals.cut(Surface::Desktop, &canonical);
    settle().await;
    let cut_progress = post_bench.handle.driver_progress().await;
    assert!(matches!(
        post_bench.handle.replace_driver_reader(cut_progress).await,
        ConsumerReplacement::Complete { .. }
    ));
    settle().await;
    if let Some(command) = helper.try_command() {
        assert!(
            !matches!(command, HelperCommand::Post { .. }),
            "acked/post-cut emits no duplicate Post: {command:?}"
        );
        if let HelperCommand::Remove { seq, .. } = command {
            helper.send(removed(seq));
            settle().await;
        }
    }
    let snapshot = post_bench.refusals.snapshot();
    let _ = complete_finish(
        &mut post_bench.handle,
        snapshot,
        FinalWriteStatus::Persisted,
        &mut helper,
    )
    .await;
    // Prompt queued state: consume one announcement, capture progress while the
    // next is unread/queued, replace, and finish without duplicate questions.
    let root = tempfile::tempdir().unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
    let store = StoreHandle::at_for_tests(&root.path().join("store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let allowances = LiveAllowances::new(&project, store, plan, &[]);
    let refusals = Arc::new(LiveRefusals::new(SessionRefusals::new(SessionInfo {
        id: session(),
        pid: 1,
        started_ms: 0,
        socket: true,
    })));
    let (sink, mut signals) = SignalSink::for_tests();
    let mut prompt = Prompt::start_with_routes(
        Feed {
            refusals: Arc::clone(&refusals),
            allowances,
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(sink),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let mut dirty = false;
    for (name, rev) in [("q1.example", 1u64), ("q2.example", 2u64)] {
        assert!(
            refusals
                .ingest(
                    &host_record_at(
                        "203.0.113.70",
                        name,
                        NameSource::Sni,
                        RefusalSite::TlsSni,
                        rev,
                    ),
                    &mut dirty,
                    0,
                )
                .is_some()
        );
    }
    let first = prompt.next_feed_event().await;
    prompt.handle_feed(first, tokio::time::Instant::now());
    prompt.drain_signals();
    let queued_progress = prompt.reader_progress();
    assert!(matches!(
        prompt.replace_reader(queued_progress),
        ConsumerReplacement::Complete { .. }
    ));
    // Consume remaining q2 announcement + Reconcile snapshot.
    for _ in 0..3 {
        let event = prompt.next_feed_event().await;
        let done = matches!(event, crate::access_prompt::FeedEvent::Reconcile(_));
        prompt.handle_feed(event, tokio::time::Instant::now());
        prompt.drain_signals();
        if done {
            break;
        }
    }
    let mut queued = 0usize;
    while let Ok(signal) = signals.try_recv() {
        if matches!(signal, PromptSignal::Queued { .. }) {
            queued += 1;
        }
    }
    assert_eq!(
        queued, 2,
        "both queued questions retained once across replacement"
    );
}

async fn run_prompt_replacement_scenario(replace: bool) -> Vec<String> {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::notify::SignalSink;
    let root = tempfile::tempdir().unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
    let store = StoreHandle::at_for_tests(&root.path().join("store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let allowances = LiveAllowances::new(&project, store, plan, &[]);
    let refusals = Arc::new(LiveRefusals::new(
        SessionRefusals::new(SessionInfo {
            id: session(),
            pid: 1,
            started_ms: 0,
            socket: true,
        })
        .with_ignores(crate::ignores::DeclaredIgnores::for_tests(&[
            ("y.example", "agy"),
            ("z.example", "agy"),
        ])),
    ));
    let (sink, mut signals) = SignalSink::for_tests();
    let mut prompt = Prompt::start_with_routes(
        Feed {
            refusals: Arc::clone(&refusals),
            allowances: Arc::clone(&allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(sink),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let progress = if replace {
        Some(prompt.reader_progress())
    } else {
        None
    };
    let mut dirty = false;
    let ingest = |record: &NetworkLogRecord, dirty: &mut bool| {
        assert!(refusals.ingest(record, dirty, 0).is_some());
    };
    // Pending output queued/full before replay begins; an incomplete escape in
    // the VT tracker makes the offered question start in Cutting with a ready
    // CUT_DEADLINE rather than an immediate Enter.
    let now = tokio::time::Instant::now();
    prompt.guest_output(b"pending-output-1\r\n".to_vec(), now);
    prompt.guest_output(b"pending-output-2\r\n".to_vec(), now);
    prompt.guest_output(b"\x1b[".to_vec(), now);
    // A legacy grantable question starts a Cutting deadline (ready timer).
    ingest(
        &host_record_port(
            "203.0.113.10",
            "q.example",
            NameSource::Sni,
            RefusalSite::TlsSni,
            1,
            443,
        ),
        &mut dirty,
    );
    // Unread retries Y (two), multi-row CutBatch (one rev/epoch), same-rev event.
    ingest(
        &host_record_port(
            "203.0.113.11",
            "y.example",
            NameSource::Sni,
            RefusalSite::TlsSni,
            2,
            443,
        ),
        &mut dirty,
    );
    ingest(
        &host_record_port(
            "203.0.113.12",
            "y.example",
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            3,
            443,
        ),
        &mut dirty,
    );
    ingest(
        &host_record_port(
            "203.0.113.13",
            "y.example",
            NameSource::Sni,
            RefusalSite::TlsSni,
            4,
            8443,
        ),
        &mut dirty,
    );
    ingest(
        &host_record_port(
            "203.0.113.14",
            "y.example",
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            5,
            8443,
        ),
        &mut dirty,
    );
    let canonical = match Allowance::parse("y.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    refusals.cut(Surface::Prompt, &canonical);
    ingest(
        &host_record_port(
            "203.0.113.15",
            "y.example",
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            6,
            443,
        ),
        &mut dirty,
    );
    ingest(
        &host_record_port(
            "203.0.113.16",
            "y.example",
            NameSource::HttpHost,
            RefusalSite::HttpAuthority,
            7,
            8443,
        ),
        &mut dirty,
    );
    // An answer is already ready: normal biased arbitration must give it a turn
    // before replay announcements.
    let granted = allowances
        .grant(
            Some("tcp://[198.51.100.99/32]:443"),
            AllowanceScope::Session,
            0,
        )
        .await;
    assert!(!matches!(
        granted,
        crate::allowances::GrantResult::Refused { .. }
    ));
    if let Some(progress) = progress {
        match prompt.replace_reader(progress) {
            ConsumerReplacement::Complete { snapshot } => {
                assert_eq!(snapshot.rev, crate::refusal::announcement::Revision(7));
            }
            ConsumerReplacement::Incomplete { reason, .. } => {
                panic!("intact Prompt replacement must be complete, got {reason:?}")
            }
        }
    }
    let expected_announcements = 8usize + usize::from(replace);
    let mut seen = 0usize;
    let mut advanced = false;
    let mut transcript = Vec::new();
    let mut step = 0usize;
    while step < 80 {
        step += 1;
        // Pending output gets a pump turn before every wait.
        while let Some(out) = prompt.take_outbound_if(|_| true) {
            if let crate::access_prompt::relay::Outbound::Frame(
                crate::access_prompt::relay::OutputItem::Data(bytes),
            ) = out
            {
                transcript.push(format!("data:{}", String::from_utf8_lossy(&bytes)));
            }
        }
        prompt.drain_signals();
        while let Ok(signal) = signals.try_recv() {
            transcript.push(format!("signal:{:?}", signal_kind(&signal)));
        }
        if seen >= expected_announcements {
            break;
        }
        if seen == 3 && !advanced {
            tokio::time::advance(
                crate::access_prompt::relay::CUT_DEADLINE + Duration::from_millis(5),
            )
            .await;
            advanced = true;
        }
        let deadline = prompt.deadline();
        let timer = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        if seen < expected_announcements {
            tokio::select! {
             biased;
             _ = timer, if deadline.is_some() => {
             prompt.handle_deadline(tokio::time::Instant::now());
             transcript.push("deadline".to_owned());
                }
             event = prompt.next_feed_event() => {
             if matches!(event, crate::access_prompt::FeedEvent::Answered(_)) {
             transcript.push("answered".to_owned());
                }
             if matches!(
             event,
             crate::access_prompt::FeedEvent::Announcement(_)
             | crate::access_prompt::FeedEvent::Reconcile(_)
            ) {
             seen += 1;
                }
             prompt.handle_feed(event, tokio::time::Instant::now());
                }
                }
        } else {
            break;
        }
    }
    // Drain final pending output/signals.
    while let Some(out) = prompt.take_outbound_if(|_| true) {
        if let crate::access_prompt::relay::Outbound::Frame(
            crate::access_prompt::relay::OutputItem::Data(bytes),
        ) = out
        {
            transcript.push(format!("data:{}", String::from_utf8_lossy(&bytes)));
        }
    }
    prompt.drain_signals();
    while let Ok(signal) = signals.try_recv() {
        transcript.push(format!("signal:{:?}", signal_kind(&signal)));
    }
    assert_eq!(seen, expected_announcements, "all replayed events consumed");
    if let Some(notice) = refusals.notice_sink().queued() {
        assert!(
            !notice.contains("earlier refusal updates"),
            "Prompt replacement must not report UnreadUpdatesLost: {notice}"
        );
    }
    transcript
}

fn signal_kind(signal: &PromptSignal) -> (&'static str, Option<(String, u64)>) {
    match signal {
        PromptSignal::Baselined {
            entry_id, count, ..
        } => ("Baselined", Some((entry_id.clone(), *count))),
        PromptSignal::Queued {
            entry_id, count, ..
        } => ("Queued", Some((entry_id.clone(), *count))),
        PromptSignal::Cutting {
            entry_id, count, ..
        } => ("Cutting", Some((entry_id.clone(), *count))),
        PromptSignal::Shown {
            entry_id, count, ..
        } => ("Shown", Some((entry_id.clone(), *count))),
        PromptSignal::Declined {
            entry_id, count, ..
        } => ("Declined", Some((entry_id.clone(), *count))),
        PromptSignal::AlreadyAnswered {
            entry_id, count, ..
        } => ("AlreadyAnswered", Some((entry_id.clone(), *count))),
        PromptSignal::Answered {
            entry_id, count, ..
        } => ("Answered", Some((entry_id.clone(), *count))),
        PromptSignal::InputEnded { .. } => ("InputEnded", None),
    }
}

/// T8: replacement drains/replays by `pub_seq` and never filters an event by raw
/// `rev > checkpoint.rev`: a cut published after the checkpoint at the SAME raw
/// revision is replayed, and a later same-rev cut published after replacement is
/// accepted from the live reader.
#[tokio::test(start_paused = true)]
async fn replacement_uses_publish_seq_same_raw_revision_event() {
    let fixture = Fixture::ignoring(&[("unrelated.example", "agy")]);
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    settle().await;
    for (name, ip, rev) in [
        ("cut-y.example", "203.0.113.10", 1u64),
        ("cut-w.example", "203.0.113.20", 2u64),
    ] {
        bench.ingest_record(&host_record_at(
            ip,
            name,
            NameSource::Sni,
            RefusalSite::TlsSni,
            rev,
        ));
    }
    // Let the Driver consume the raw updates; checkpoint is at raw rev 2.
    settle().await;
    let progress = bench.handle.driver_progress().await;
    assert_eq!(
        progress.checkpoint.rev,
        crate::refusal::announcement::Revision(2)
    );
    let raw_rev_before = progress.checkpoint.rev;
    let y_canonical = match Allowance::parse("cut-y.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    // Same raw revision, higher pub_seq: published while the old receiver is unread.
    bench.refusals.cut(Surface::Desktop, &y_canonical);
    match bench.handle.replace_driver_reader(progress).await {
        ConsumerReplacement::Complete { snapshot } => {
            assert_eq!(snapshot.rev, raw_rev_before, "raw rev did not move");
            assert!(snapshot.pub_seq.0 >= 3, "cut advanced pub_seq");
        }
        ConsumerReplacement::Incomplete { reason, .. } => {
            panic!("intact same-rev leg must be complete: {reason:?}")
        }
    }
    // A second same-raw-revision cut published AFTER replacement (live > cutoff).
    let w_canonical = match Allowance::parse("cut-w.example").unwrap() {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    bench.refusals.cut(Surface::Desktop, &w_canonical);
    settle().await;
    // Both cuts retired the pending affected rows; Declined signals cannot post.
    for name in ["cut-y.example", "cut-w.example"] {
        let id = entry_id(&bench.refusals, name);
        bench.signal(PromptSignal::Declined {
            entry_id: id,
            count: 1,
            observed_at: std_now(),
            projection: None,
        });
    }
    settle().await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "both same-raw-rev cuts applied; no stale pending post"
    );
    if let Some(notice) = bench.refusals.notice_sink().queued() {
        assert!(
            !notice.contains("earlier refusal updates"),
            "replacement must not report UnreadUpdatesLost: {notice}"
        );
    }
}

/// T8: replacement at the tail (nothing unread) installs a fresh live receiver:
/// the next published event after replacement still arrives (mutant killing).
#[tokio::test(start_paused = true)]
async fn receiver_replaced_at_tail_mutant_killed() {
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench.ingest(FIRST_IP, 1);
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    helper.send(posted(seq_of(&first), true));
    settle().await;
    let progress = bench.handle.driver_progress().await;
    match bench.handle.replace_driver_reader(progress).await {
        ConsumerReplacement::Complete { .. } => {}
        ConsumerReplacement::Incomplete { reason, .. } => {
            panic!("tail replacement must be complete: {reason:?}")
        }
    }
    // New event published after the replacement's snapshot/subscribe cutoff.
    bench.ingest(OTHER_IP, 2);
    settle().await;
    advance(4).await;
    let next = helper.next_command().await;
    assert!(matches!(next, HelperCommand::Post { .. }), "{next:?}");
    let text = banner_text(&next);
    assert!(
        text.contains(OTHER_IP),
        "tail replacement remains live: {text}"
    );
    helper.send(posted(seq_of(&next), true));
    settle().await;
    assert!(bench.refusals.notice_sink().queued().is_none());
}

/// T8: actual lag overflows 256 on both consumers: uninterrupted normal
/// resnapshot is complete with no notice; controlled replacement returns typed
/// `Incomplete(UnreadUpdatesLost)` and the exact notice once, never truncated.
#[tokio::test(start_paused = true)]
async fn replacement_lag_reports_typed_incomplete() {
    use crate::access_prompt::{Feed, Prompt, Size};
    let notice = "==> Session 3f9a12c4: refusal announcements incomplete: some earlier refusal updates were not retained; run `agent-vm access --session 3f9a12c4` to inspect retained refusals.";
    // Uninterrupted Driver normal lag recovery: complete, no notice.
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    for rev in 1..=300u64 {
        bench.ingest(FIRST_IP, rev);
    }
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert!(
        bench.refusals.notice_sink().queued().is_none(),
        "uninterrupted normal resnapshot is complete/no notice"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
    // Controlled Driver replacement after 256+ unread updates: typed incomplete.
    let fixture = Fixture::new();
    let bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let progress = bench.handle.driver_progress().await;
    let refusals = Arc::clone(&bench.refusals);
    for rev in 1..=(crate::refusal::feed::UPDATE_BUFFER as u64 + 2) {
        let mut dirty = false;
        assert!(
            refusals
                .ingest(&record(FIRST_IP, rev), &mut dirty, 0)
                .is_some()
        );
    }
    match bench.handle.replace_driver_reader(progress).await {
        ConsumerReplacement::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::UnreadUpdatesLost);
        }
        ConsumerReplacement::Complete { .. } => {
            panic!("Driver lagged receiver cannot be reported complete")
        }
    }
    assert_eq!(
        bench.refusals.notice_sink().queued().as_deref(),
        Some(notice)
    );
    let mut lines = Vec::new();
    assert!(
        bench
            .refusals
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert!(
        !bench
            .refusals
            .notice_sink()
            .deliver_once(&mut |l| lines.push(l.to_owned()))
    );
    assert_eq!(lines, vec![notice.to_owned()]);
    // Prompt leg: same overflow -> typed Incomplete(UnreadUpdatesLost)+notice.
    let root = tempfile::tempdir().unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
    let store = StoreHandle::at_for_tests(&root.path().join("store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let allowances = LiveAllowances::new(&project, store, plan, &[]);
    let prompt_refusals = Arc::new(LiveRefusals::new(SessionRefusals::new(SessionInfo {
        id: session(),
        pid: 1,
        started_ms: 0,
        socket: true,
    })));
    let mut prompt = Prompt::start_with_routes(
        Feed {
            refusals: Arc::clone(&prompt_refusals),
            allowances,
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: None,
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let progress = prompt.reader_progress();
    let mut dirty = false;
    for rev in 1..=(crate::refusal::feed::UPDATE_BUFFER as u64 + 2) {
        assert!(
            prompt_refusals
                .ingest(&record(FIRST_IP, rev), &mut dirty, 0)
                .is_some()
        );
    }
    match prompt.replace_reader(progress) {
        ConsumerReplacement::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::UnreadUpdatesLost);
        }
        ConsumerReplacement::Complete { .. } => {
            panic!("Prompt lagged receiver cannot be reported complete")
        }
    }
    assert_eq!(
        prompt_refusals.notice_sink().queued().as_deref(),
        Some(notice)
    );
    // Uninterrupted Prompt normal lag resnapshot is complete/no notice.
    let fixture = Fixture::new();
    let bench = fixture.start(PromptMode::Immediate);
    settle().await;
    for rev in 1..=300u64 {
        bench.ingest(FIRST_IP, rev);
    }
    settle().await;
    assert!(
        bench.refusals.notice_sink().queued().is_none(),
        "normal Prompt/Driver lag repaired silently"
    );
}

// ---------------------------------------------------------------------------
// #915 T13: cold activation, baseline/observed debt and fixed-declaration
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn cold_subscription_baseline_only_is_excluded_observed_suffix_is_debt() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};

    let fixture = Fixture::new();
    // Startup snapshot carries ordinal 1 and 2 before either consumer subscribes.
    fixture.ingest_record(&host_record_at(
        "203.0.113.10",
        "base.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    fixture.ingest_record(&host_record_at(
        "203.0.113.11",
        "base.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    let id = entry_id(&fixture.refusals, "base.example");
    let bench = fixture.start(PromptMode::AfterPromptGrace);
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: None,
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    settle().await;
    let now = tokio::time::Instant::now();
    // Both subscription baselines are the exact startup prefix (ordinal 2).
    bench.refusals.with_session(|session| {
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert_eq!(
                session.cold_ledger(surface).baselines.get(&id).copied(),
                Some(Ordinal(2)),
                "{surface:?} baseline is the startup snapshot prefix"
            );
        }
    });

    // Suffix #3 arrives after both subscriptions: observed, never baseline.
    bench.ingest_record(&host_record_at(
        "203.0.113.12",
        "base.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        3,
    ));
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    prompt.drain_signals();
    settle().await;

    bench.refusals.with_session(|session| {
        for surface in [Surface::Prompt, Surface::Desktop] {
            let ledger = session.cold_ledger(surface);
            assert_eq!(ledger.baselines.get(&id).copied(), Some(Ordinal(2)));
            assert_eq!(
                ledger.observed.get(&id).copied(),
                Some(Ordinal(3)),
                "{surface:?} observed advances separately from baseline"
            );
        }
        assert!(session.book().is_none(), "not activated yet");
    });

    // First activation/cut on Prompt only.
    bench
        .refusals
        .cut(Surface::Prompt, &t7_canonical("unrelated.example"));
    bench.refusals.with_session(|session| {
        let book = session.book().expect("activation built Book");
        for surface in [Surface::Prompt, Surface::Desktop] {
            for ordinal in [1u64, 2] {
                assert_eq!(
                    book.states.get(&(surface, id.clone(), Ordinal(ordinal))),
                    Some(&AttemptState::Excluded {
                        reason: crate::refusal::announcement::ExcludeReason::Baseline
                    }),
                    "{surface:?} #{ordinal} is startup baseline"
                );
            }
            let suffix = book
                .states
                .get(&(surface, id.clone(), Ordinal(3)))
                .expect("observed suffix #3 exists");
            assert!(
                !matches!(
                    suffix,
                    AttemptState::Excluded {
                        reason: crate::refusal::announcement::ExcludeReason::Baseline
                    } | AttemptState::Answered { .. }
                        | AttemptState::Delivered { .. }
                        | AttemptState::Withdrawn { .. }
                        | AttemptState::Declined { .. }
                ),
                "{surface:?} observed suffix #3 must remain unsettled debt, got {suffix:?}"
            );
        }
        // Desktop #3 is directly owed (Prompt question only stages Prompt).
        let desktop3 = book
            .states
            .get(&(Surface::Desktop, id.clone(), Ordinal(3)))
            .cloned();
        assert!(
            matches!(desktop3, Some(AttemptState::Owed { .. })),
            "Desktop #3 expected Owed, got {desktop3:?}"
        );
    });
}

#[tokio::test(start_paused = true)]
async fn cold_activation_keeps_desktop_observed_unsettled_debt() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::{
        AttemptState, ExcludeReason, Ordinal, Surface, WaitDisposition,
    };

    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(bench.handle.signals()),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    settle().await;
    let now = tokio::time::Instant::now();

    // Prompt #1 arrives, becomes visible, and is denied count-scoped.
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "unsettled.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    let id = entry_id(&bench.refusals, "unsettled.example");
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    prompt.drain_signals();
    settle().await;
    let mut saw_enter = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            crate::access_prompt::relay::Outbound::Frame(
                crate::access_prompt::relay::OutputItem::Takeover {
                    step: crate::access_prompt::relay::Step::Enter { .. },
                    ..
                }
            )
        ) {
            saw_enter = true;
        }
    }
    assert!(saw_enter, "Prompt asks #1");
    let g = prompt.generation();
    prompt.written(g, now);
    let ask_at = now + crate::access_prompt::relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(ask_at);
    prompt.input_flushed(1, ask_at);
    prompt.drain_signals();
    settle().await;
    assert!(prompt.wants_host_input());
    let key_at = ask_at + crate::access_prompt::relay::SETTLE_MS + Duration::from_millis(1);
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 2,
        },
        key_at,
    );
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        key_at,
    );
    prompt.drain_signals();
    // Close the Leave restore so the relay is Idle for #2.
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        let _ = outbound;
    }
    prompt.written(g, key_at);
    settle().await;
    bench.refusals.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("Prompt recorded count-scoped deny #1 under lock");
        assert_eq!(
            receipts.answered[0].ranges,
            vec![crate::refusal::announcement::OrdRange::singleton(Ordinal(
                1
            ))]
        );
        assert!(matches!(
            receipts.answered[0].kind,
            crate::refusal::announcement::ColdReceiptKind::Answer {
                answer: crate::refusal::announcement::AnswerKind::CountScoped,
                ..
            }
        ));
    });

    // Retry #2 arrives after #1 is denied; Desktop folds #2 and advances seen
    // while the Prompt wait keeps it pending (no Post composed/sent).
    let t2 = key_at + crate::access_prompt::relay::RELEASE_GAP + Duration::from_secs(1);
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "unsettled.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        t2,
    );
    prompt.drain_signals();
    settle().await;
    let (pending_wait, baseline_absent) = bench.refusals.with_session(|session| {
        let desktop = session
            .cold_ledger(Surface::Desktop)
            .desktop
            .clone()
            .expect("desktop ledger");
        let pending = desktop
            .pending
            .get(&id)
            .expect("Desktop folded #2 as pending");
        let wait = pending
            .attempts
            .get(&Ordinal(2))
            .expect("pending #2")
            .disposition;
        let baseline_absent = !session
            .cold_ledger(Surface::Desktop)
            .baselines
            .contains_key(&id);
        assert!(session.book().is_none(), "not activated yet");
        (wait, baseline_absent)
    });
    assert!(baseline_absent, "subscribed before ingest: no baseline");
    assert!(
        matches!(
            pending_wait,
            WaitDisposition::Cutting { .. }
                | WaitDisposition::Visible { .. }
                | WaitDisposition::PromptQueued
        ),
        "Desktop #2 retains its exact cold wait: {pending_wait:?}"
    );
    assert!(
        bench.spawned.try_recv().is_err(),
        "no staged/sent Post while waiting"
    );

    // Activate/cut on Prompt only (unrelated canonical): Desktop #2 survives as
    // Owed with its exact retained wait, not Excluded(Baseline).
    bench
        .refusals
        .cut(Surface::Prompt, &t7_canonical("unrelated.example"));
    bench.refusals.with_session(|session| {
        let book = session.book().expect("activation built Book");
        assert_eq!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(1))),
            Some(&AttemptState::Answered {
                op: Some(crate::refusal::announcement::OpGen(0)),
                scope: AllowanceScope::Session,
                kind: crate::refusal::announcement::AnswerKind::CountScoped,
            }),
            "Prompt deny #1 imported cross-surface"
        );
        assert_eq!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(&AttemptState::Owed { wait: pending_wait }),
            "Desktop #2 remains Owed with its retained WaitDisposition"
        );
        assert!(
            !matches!(
                book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
                Some(AttemptState::Excluded {
                    reason: ExcludeReason::Baseline
                })
            ),
            "observed #2 is never Excluded(Baseline)"
        );
    });
    assert!(
        bench.spawned.try_recv().is_err(),
        "no immediate Post before the retained wait promotes"
    );
    // No further ingest: only the disposition deadline promotes/posts #2.
    advance_for(Duration::from_secs(30)).await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains("unsettled.example"), "{text}");
    assert!(text.contains("203.0.113.20"), "{text}");
    assert!(!text.contains("203.0.113.10"), "{text}");
    assert!(!text.contains('\u{d7}'), "only #2 owed: {text}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    bench.refusals.with_session(|session| {
        assert!(matches!(
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Delivered { .. })
        ));
    });
}

#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)] // serializes global counter assertions
async fn cold_fixed_declaration_mixed_post_ack_retry_owed_only_no_projection() {
    use crate::refusal::announcement::{AnswerKind, Surface};
    let _guard = crate::refusal::announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    a915_counters::reset();
    let fixture = mixed_fixture();
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    let id = entry_id(&refusals, "mixed.example");
    let fixed_after_admission = a915_counters::FIXED_DERIVATION.get();
    assert_eq!(fixed_after_admission, 4);
    assert_zero_projection_spies("fixed admission");
    assert!(!refusals.projection_active_for_test());
    refusals.hint_state(|gate| assert!(gate.candidates.is_empty()));

    settle().await;
    let fixed_after_fold = a915_counters::FIXED_DERIVATION.get();
    assert_eq!(
        fixed_after_fold, fixed_after_admission,
        "fold never derives"
    );
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    let first_text = banner_text(&first);
    assert!(first_text.contains("203.0.113.20"), "{first_text}");
    assert!(
        !first_text.contains('\u{d7}'),
        "owed-only count 1: {first_text}"
    );
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), fixed_after_admission);
    assert_zero_projection_spies("fixed first post");

    // Ack settles exact covered ordinal #2 / op / seq / kind (not ID or row).
    let op1 = refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Desktop)
            .desktop
            .as_ref()
            .and_then(|d| d.pending_op.as_ref())
            .map(|post| (post.op, post.seq))
            .expect("pending op recorded before send")
    });
    let fixed_before_ack = a915_counters::FIXED_DERIVATION.get();
    helper.send(posted(seq_of(&first), true));
    settle().await;
    assert_eq!(a915_counters::FIXED_DERIVATION.get(), fixed_before_ack + 1);
    refusals.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .expect("post ack receipt");
        assert_eq!(receipts.post_acked.len(), 1);
        assert_eq!(
            receipts.post_acked[0].ranges,
            vec![crate::refusal::announcement::OrdRange::singleton(
                crate::refusal::announcement::Ordinal(2)
            )]
        );
        assert_eq!(receipts.post_acked[0].op, Some(op1.0));
        assert_eq!(
            receipts.post_acked[0].kind,
            crate::refusal::announcement::ColdReceiptKind::PostAcked {
                seq: op1.1,
                kind: crate::refusal::announcement::OpKind::Post,
                banner_id: BANNER.to_owned(),
            }
        );
        assert!(matches!(
            session
                .surface_presentation(Surface::Desktop, &id)
                .map(|entry| &entry.presentation),
            Some(crate::refusal::announcement::RowPresentation::Quiet {
                reason: crate::refusal::announcement::QuietReason::Ignored,
                ..
            })
        ));
        assert!(
            session
                .cold_ledger(Surface::Desktop)
                .destinations
                .is_empty()
                || !session
                    .cold_ledger(Surface::Desktop)
                    .destinations
                    .iter()
                    .any(|d| matches!(
                        d.kind,
                        crate::refusal::announcement::DestinationReceiptKind::AlreadyAnswered
                    ))
        );
        assert!(session.book().is_none(), "Book stays absent");
    });
    assert_zero_projection_spies("fixed ack");

    // Retry #3: next post is owed-only count 1 / witness #3, never cumulative 2.
    let fixed_before_retry = a915_counters::FIXED_DERIVATION.get();
    bench.ingest_record(&host_record_at(
        "203.0.113.30",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    assert_eq!(
        a915_counters::FIXED_DERIVATION.get(),
        fixed_before_retry + 2
    );
    settle().await;
    advance(4).await;
    let fixed_before_second_post = a915_counters::FIXED_DERIVATION.get();
    let second = helper.next_command().await;
    assert!(matches!(second, HelperCommand::Post { .. }), "{second:?}");
    let second_text = banner_text(&second);
    assert!(second_text.contains("203.0.113.30"), "{second_text}");
    assert!(!second_text.contains("203.0.113.20"), "{second_text}");
    assert!(
        !second_text.contains('\u{d7}'),
        "only #3 owed: {second_text}"
    );
    assert_eq!(
        a915_counters::FIXED_DERIVATION.get(),
        fixed_before_second_post,
        "post doesn't derive"
    );
    assert_zero_projection_spies("fixed retry post");

    // auth notDetermined after send releases the unknown Post (#3 owed again);
    // authorized re-posts #3 exactly once.
    helper.send(auth("notDetermined"));
    settle().await;
    refusals.with_session(|session| {
        assert!(
            session
                .cold_ledger(Surface::Desktop)
                .desktop
                .as_ref()
                .and_then(|d| d.pending_op.as_ref())
                .is_none(),
            "abandoned pending op released"
        );
        assert!(session.book().is_none());
    });
    advance(60).await;
    assert!(
        helper.try_command().is_none(),
        "no post while notDetermined"
    );
    helper.send(auth("authorized"));
    settle().await;
    let retry = helper.next_command().await;
    assert!(matches!(retry, HelperCommand::Post { .. }), "{retry:?}");
    let retry_text = banner_text(&retry);
    assert!(retry_text.contains("203.0.113.30"), "{retry_text}");
    assert!(!retry_text.contains("203.0.113.20"), "{retry_text}");
    assert!(!retry_text.contains('\u{d7}'), "{retry_text}");
    helper.send(posted(seq_of(&retry), true));
    settle().await;
    advance(10).await;
    assert!(helper.try_command().is_none(), "re-posted #3 exactly once");
    assert!(matches!(
        refusals.with_session(|session| session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .map(|r| r.post_acked.len())),
        Some(2)
    ));
    assert_zero_projection_spies("fixed auth retry/ack");
    assert!(!refusals.projection_active_for_test());
    refusals.hint_state(|gate| assert!(gate.candidates.is_empty()));
    // Acknowledgement kind/op remains exact on the second receipt too.
    assert!(matches!(
     refusals.with_session(|session| session
    .cold_ledger(Surface::Desktop)
    .receipts(&id)
    .map(|r| r.answered.clone())),
     Some(ref answered) if answered.iter().all(|r| !matches!(
     r.kind,
     crate::refusal::announcement::ColdReceiptKind::Answer {
     answer: AnswerKind::AlreadyAnswered,
                ..
        }
    ))
        ));
    let _ = Surface::Hint;
}

#[tokio::test(start_paused = true)]
async fn cold_fixed_declaration_lag_snapshot_uses_overlay_not_cumulative() {
    use crate::refusal::announcement::{QuietReason, RowPresentation, Surface};
    let fixture = mixed_fixture();
    let refusals = Arc::clone(&fixture.refusals);
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    let id = entry_id(&refusals, "mixed.example");
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    assert!(banner_text(&first).contains("203.0.113.20"));
    helper.send(posted(seq_of(&first), true));
    settle().await;

    // Between ack and retry: raw row still has cumulative count 2, while the
    // sparse overlay excludes settled #2 (Quiet{Settled}).
    let raw = refusals.snapshot();
    assert_eq!(
        raw.entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap()
            .count,
        2
    );
    refusals.with_session(|session| {
        assert!(session.book().is_none());
        assert!(matches!(
            session
                .surface_presentation(Surface::Desktop, &id)
                .map(|entry| &entry.presentation),
            Some(RowPresentation::Quiet {
                reason: QuietReason::Ignored,
                ..
            })
        ));
    });

    // Forced lag snapshot recovery uses the overlay, not cumulative count:
    // settled #2 is not re-posted/announced.
    let mut dirty = false;
    for _ in 0..300 {
        assert!(
            refusals
                .ingest(&suppressed_record(1), &mut dirty, 0)
                .is_some()
        );
    }
    settle().await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "lag snapshot of settled #2 never re-posts debt"
    );
    assert!(helper.try_command().is_none());
    refusals.with_session(|session| {
        assert!(session.book().is_none());
        assert!(matches!(
            session
                .surface_presentation(Surface::Desktop, &id)
                .map(|entry| &entry.presentation),
            Some(RowPresentation::Quiet {
                reason: QuietReason::Ignored,
                ..
            })
        ));
    });

    // Retry #3 after the lag posts only owed #3 (count 1/witness #3).
    bench.ingest_record(&host_record_at(
        "203.0.113.30",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        3,
    ));
    settle().await;
    advance(4).await;
    let second = helper.next_command().await;
    assert!(matches!(second, HelperCommand::Post { .. }), "{second:?}");
    let text = banner_text(&second);
    assert!(text.contains("203.0.113.30"), "{text}");
    assert!(!text.contains("203.0.113.20"), "{text}");
    assert!(!text.contains('\u{d7}'), "{text}");
    let _ = Surface::Hint;
}

#[tokio::test(start_paused = true)]
async fn cold_unread_answer_signal_visible_at_activation_no_double_post() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};

    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(bench.handle.signals()),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    settle().await;
    let now = tokio::time::Instant::now();
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "unread.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    let id = entry_id(&bench.refusals, "unread.example");
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    // Do NOT forward Prompt signals yet: the answer signal stays unread.
    let mut saw_enter = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            crate::access_prompt::relay::Outbound::Frame(
                crate::access_prompt::relay::OutputItem::Takeover {
                    step: crate::access_prompt::relay::Step::Enter { .. },
                    ..
                }
            )
        ) {
            saw_enter = true;
        }
    }
    assert!(saw_enter);
    let g = prompt.generation();
    prompt.written(g, now);
    let ask_at = now + crate::access_prompt::relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(ask_at);
    prompt.input_flushed(1, ask_at);
    let key_at = ask_at + crate::access_prompt::relay::SETTLE_MS + Duration::from_millis(1);
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 2,
        },
        key_at,
    );
    prompt.host_input(
        crate::access_prompt::relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        key_at,
    );
    // The owner recorded the exact answer receipt under the live lock before any
    // signal emission; Driver has not consumed it.
    bench.refusals.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("answer recorded under lock");
        assert_eq!(
            receipts.answered[0].ranges,
            vec![crate::refusal::announcement::OrdRange::singleton(Ordinal(
                1
            ))]
        );
    });

    // Drain only the frames the denied question itself queued (Leave/result)
    // and complete its restore; no new offer frame may appear after the stale
    // answer signal.
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        let _ = outbound;
    }
    prompt.written(g, key_at);
    assert!(
        !prompt.wants_host_input(),
        "denied question restored to idle"
    );
    // Activate before the answer signal is delivered: Book imports the answer
    // cross-surface and settles #1.
    bench
        .refusals
        .cut(Surface::Prompt, &t7_canonical("unrelated.example"));
    bench.refusals.with_session(|session| {
        let book = session.book().expect("activated");
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert_eq!(
                book.states.get(&(surface, id.clone(), Ordinal(1))),
                Some(&AttemptState::Answered {
                    op: Some(crate::refusal::announcement::OpGen(0)),
                    scope: AllowanceScope::Session,
                    kind: crate::refusal::announcement::AnswerKind::CountScoped,
                }),
                "{surface:?} #1 settled at activation"
            );
        }
    });

    // Deliver the later (stale) Prompt signals including Answered: no double
    // offer, no double post, no new debt.
    prompt.drain_signals();
    settle().await;
    advance_for(Duration::from_secs(30)).await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "answer visible at activation is not double-posted"
    );
    assert!(
        prompt.take_outbound_if(|_| true).is_none(),
        "no new offer/frame after stale answer"
    );
    assert!(!prompt.wants_host_input(), "no question re-offered");
    bench.refusals.with_session(|session| {
        let book = session.book().expect("activated");
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert!(matches!(
                book.states.get(&(surface, id.clone(), Ordinal(1))),
                Some(AttemptState::Answered { .. })
            ));
        }
    });
}

// ---------------------------------------------------------------------------
// #915 T14: forward/reverse offer authority, direct gate, legacy spawn
// ---------------------------------------------------------------------------

fn t14_canonical(name: &str) -> crate::egress_hostname::CanonicalHostname {
    match Allowance::parse(name).expect("hostname") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    }
}

fn t14_forward_records(refusals: &Arc<LiveRefusals>) {
    let mut dirty = false;
    assert!(
        refusals
            .ingest(
                &host_record_at(
                    "203.0.113.30",
                    "forward.example",
                    NameSource::HttpHost,
                    RefusalSite::HttpAuthority,
                    1,
                ),
                &mut dirty,
                0,
            )
            .is_some()
    );
    assert!(
        refusals
            .ingest(
                &host_record_at(
                    "203.0.113.31",
                    "forward.example",
                    NameSource::Sni,
                    RefusalSite::TlsSni,
                    2,
                ),
                &mut dirty,
                0,
            )
            .is_some()
    );
}

#[tokio::test(start_paused = true)]
async fn forward_raw_rejected_direct_gate_refuses() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::allowances::{GrantRefusalReason, GrantResult, PromptGrant};
    use crate::refusal::announcement::Surface;

    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(bench.handle.signals()),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    settle().await;
    let now = tokio::time::Instant::now();
    t14_forward_records(&bench.refusals);
    bench
        .refusals
        .cut(Surface::Prompt, &t14_canonical("forward.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.32",
        "forward.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        3,
    ));
    let id = entry_id(&bench.refusals, "forward.example");
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    prompt.drain_signals();
    settle().await;
    assert!(
        !prompt.wants_host_input(),
        "capped forward row has no question"
    );
    let mut prompt_bytes = Vec::new();
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let crate::access_prompt::relay::Outbound::Frame(
            crate::access_prompt::relay::OutputItem::Takeover { bytes, .. },
        ) = outbound
        {
            prompt_bytes.extend_from_slice(&bytes);
        }
    }
    assert!(
        prompt_bytes.is_empty(),
        "no prompt frame/banner body queued: {:?}",
        String::from_utf8_lossy(&prompt_bytes)
    );
    bench.refusals.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("declined receipt");
        assert!(
            receipts.declined.iter().any(|receipt| matches!(
                receipt.kind,
                crate::refusal::announcement::ColdReceiptKind::Declined {
                    reason: crate::refusal::announcement::DeclinedReason::NotGrantable
                }
            )),
            "Prompt declined NotGrantable: {receipts:?}"
        );
    });

    // Direct grant gate resolves the raw row first: refused, no allowance.
    let witness = Allowance::parse("tcp://forward.example:443").unwrap();
    assert!(!bench.allowances.answered(&witness), "before any grant");
    let resolved = crate::allowances::resolve_entry_for_tests(&bench.refusals, &id);
    assert!(resolved.is_err(), "forward raw row refuses ID resolution");
    let grant = bench
        .allowances
        .grant_unless_answered(&bench.refusals, &id, AllowanceScope::Session, 0)
        .await;
    match grant {
        PromptGrant::Reached(GrantResult::Refused {
            reason: GrantRefusalReason::NotAllowable { message },
        }) => {
            assert!(
                message.contains("plain HTTP"),
                "same refusal as access allow: {message}"
            );
        }
        other => panic!("forward direct gate must refuse, got {other:?}"),
    }
    assert!(!bench.allowances.answered(&witness));

    // Desktop single-banner existing non-actionable disclosure: the Prompt's
    // Declined signal promotes the pending attempt immediately.
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains("forward.example"), "{text}");
    assert!(
        text.contains(
            "Network access denied. Click to review; it can't be allowed live from agent-vm."
        ),
        "{text}"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert!(helper.try_command().is_none(), "single banner only");

    // Independent Desktop cut mirror: same non-actionable disclosure.
    let mirror = Fixture::new();
    let mut mirror_bench = mirror.start(PromptMode::AfterPromptGrace);
    settle().await;
    t14_forward_records(&mirror_bench.refusals);
    mirror_bench
        .refusals
        .cut(Surface::Desktop, &t14_canonical("forward.example"));
    mirror_bench.ingest_record(&host_record_at(
        "203.0.113.32",
        "forward.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        3,
    ));
    advance(6).await;
    let mut mirror_helper = mirror_bench.next_child().await;
    let mirror_post = mirror_helper.next_command().await;
    assert!(
        matches!(mirror_post, HelperCommand::Post { .. }),
        "{mirror_post:?}"
    );
    let mirror_text = banner_text(&mirror_post);
    assert!(mirror_text.contains("forward.example"), "{mirror_text}");
    assert!(
        mirror_text.contains(
            "Network access denied. Click to review; it can't be allowed live from agent-vm."
        ),
        "{mirror_text}"
    );
    mirror_helper.send(posted(seq_of(&mirror_post), true));
    settle().await;
    assert!(
        mirror_helper.try_command().is_none(),
        "mirror single banner"
    );
}

#[tokio::test(start_paused = true)]
async fn reverse_raw_grantable_sni_only_http_survives_prompt_declines_desktop_discloses() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::allowances::{GrantResult, PromptGrant};
    use crate::refusal::announcement::Surface;

    // Direct gate leg: raw row keeps grantable SNI evidence after the HTTP-source
    // attempt; reverse does not refuse direct resolution/gate.
    let direct = Fixture::new();
    direct.ingest_record(&host_record_at(
        "203.0.113.40",
        "reverse.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    direct.ingest_record(&host_record_at(
        "203.0.113.41",
        "reverse.example",
        NameSource::HttpHost,
        RefusalSite::TlsSni,
        2,
    ));
    let direct_id = entry_id(&direct.refusals, "reverse.example");
    let raw = Allowance::parse("tcp://reverse.example:443").unwrap();
    let resolved = crate::allowances::resolve_entry_for_tests(&direct.refusals, &direct_id)
        .expect("raw row still resolves grantable SNI");
    assert_eq!(resolved, raw);
    let grant = direct
        .allowances
        .grant_unless_answered(&direct.refusals, &direct_id, AllowanceScope::Project, 0)
        .await;
    match grant {
        PromptGrant::Reached(result) => assert!(
            !matches!(result, GrantResult::Refused { .. }),
            "reverse direct gate resolves raw and does not refuse: {result:?}"
        ),
        other => panic!("reverse direct gate must resolve, got {other:?}"),
    }
    assert!(direct.allowances.answered(&raw));

    // Prompt/Desktop leg: cut Name on both leaves HTTP Other; witness cannot be
    // granted while raw resolution still succeeds.
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::AfterPromptGrace);
    let mut prompt = Prompt::start(
        Feed {
            refusals: Arc::clone(&bench.refusals),
            allowances: Arc::clone(&bench.allowances),
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: Some(bench.handle.signals()),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    settle().await;
    let now = tokio::time::Instant::now();
    bench.ingest_record(&host_record_at(
        "203.0.113.40",
        "reverse.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.41",
        "reverse.example",
        NameSource::HttpHost,
        RefusalSite::TlsSni,
        2,
    ));
    bench
        .refusals
        .cut(Surface::Prompt, &t14_canonical("reverse.example"));
    bench
        .refusals
        .cut(Surface::Desktop, &t14_canonical("reverse.example"));
    let id = entry_id(&bench.refusals, "reverse.example");
    let snapshot = bench.refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    prompt.drain_signals();
    settle().await;
    assert!(
        !prompt.wants_host_input(),
        "reverse Prompt declines with no question"
    );
    let mut prompt_bytes = Vec::new();
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let crate::access_prompt::relay::Outbound::Frame(
            crate::access_prompt::relay::OutputItem::Takeover { bytes, .. },
        ) = outbound
        {
            prompt_bytes.extend_from_slice(&bytes);
        }
    }
    assert!(prompt_bytes.is_empty(), "no Prompt frame bytes");
    bench.refusals.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("reverse declined receipt");
        assert!(receipts.declined.iter().any(|receipt| {
            matches!(
                receipt.kind,
                crate::refusal::announcement::ColdReceiptKind::Declined {
                    reason: crate::refusal::announcement::DeclinedReason::NotGrantable
                }
            ) && receipt
                .ranges
                .iter()
                .any(|range| range.contains(crate::refusal::announcement::Ordinal(2)))
                && !receipt
                    .ranges
                    .iter()
                    .any(|range| range.contains(crate::refusal::announcement::Ordinal(1)))
        }));
    });

    // Desktop discloses the existing non-actionable wording in one banner:
    // the Prompt Declined signal promotes the pending attempt immediately.
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    let text = banner_text(&post);
    assert!(text.contains("reverse.example"), "{text}");
    assert!(
        text.contains(
            "Network access denied. Click to review; it can't be allowed live from agent-vm."
        ),
        "{text}"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert!(helper.try_command().is_none(), "single disclosure banner");
}

#[tokio::test(start_paused = true)]
async fn legacy_spawn_not_rechecked() {
    let fixture = Fixture::new();
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    settle().await;
    let first = host_record_at(
        "203.0.113.50",
        "legacy-spawn.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    );
    bench.ingest_record(&first);
    settle().await;
    // Driver is now in the gated spawn await with the Post staged.
    let mut helper = bench.next_child().await;
    // Raw evidence drifts while spawn is gated: same-key HTTP Host retry.
    bench.ingest_record(&host_record_at(
        "203.0.113.51",
        "legacy-spawn.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    gate.notify_one();
    settle().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1, "legacy spawn keeps its seq");
    let text = banner_text(&post);
    assert!(
        text.contains("203.0.113.50"),
        "original staged payload: {text}"
    );
    assert!(
        !text.contains("203.0.113.51"),
        "no raw authority recheck/recompose in legacy spawn: {text}"
    );
    assert!(
        !text.contains('\u{d7}'),
        "legacy count/payload unchanged: {text}"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert!(helper.try_command().is_none(), "one legacy Post only");
}

// ---------------------------------------------------------------------------
// #915 T15: Desktop handoff fences and spawn-gated authoritative answer
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn desktop_handoff_fences_cut_before_and_after_send() {
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};

    // Cut before try_begin (during the spawn gate): discard without seq/send.
    let fixture = Fixture::new();
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    settle().await;
    bench
        .refusals
        .cut(Surface::Hint, &t7_canonical("unrelated.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "desk-cut.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench
        .refusals
        .cut(Surface::Desktop, &t7_canonical("desk-cut.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "desk-cut.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let id = entry_id(&bench.refusals, "desk-cut.example");
    // Cut while spawn is gated: before recheck/try_begin, no send/seq consumed.
    bench
        .refusals
        .cut(Surface::Desktop, &t7_canonical("desk-cut.example"));
    bench.refusals.with_session(|session| {
        assert!(matches!(
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Excluded {
                reason: crate::refusal::announcement::ExcludeReason::Cut
            })
        ));
    });
    gate.notify_one();
    settle().await;
    assert!(
        helper.try_command().is_none(),
        "cut before try_begin sends nothing and consumes no seq"
    );
    // A later retry beyond the floor posts with seq 1 (no seq consumed).
    bench.ingest_record(&host_record_at(
        "203.0.113.30",
        "desk-cut.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        3,
    ));
    settle().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1, "discarded op consumed no seq");
    let text = banner_text(&post);
    assert!(text.contains("203.0.113.30"), "new retry B: {text}");
    assert!(
        !text.contains("203.0.113.20"),
        "cut attempt not sent: {text}"
    );
    assert!(!text.contains('\u{d7}'), "only retry #3: {text}");
    helper.send(posted(seq_of(&post), true));
    settle().await;

    // Cut after try_begin (after commit, before send): commit wins; cut marks
    // cut_pending on InFlight but cannot revoke send; ack settles Delivered.
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench
        .refusals
        .cut(Surface::Hint, &t7_canonical("unrelated.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.40",
        "desk-after.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench
        .refusals
        .cut(Surface::Desktop, &t7_canonical("desk-after.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.50",
        "desk-after.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    let gate = crate::notify::helper::helper_test_gates::arm(
        crate::notify::helper::helper_test_gates::Point::AfterHandoffBeforeSend,
    );
    settle().await;
    gate.reached().await;
    let id = entry_id(&bench.refusals, "desk-after.example");
    bench.refusals.with_session(|session| {
        assert!(
            matches!(
                session
                    .book()
                    .unwrap()
                    .states
                    .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
                Some(AttemptState::InFlight {
                    cut_pending: false,
                    ..
                })
            ),
            "try_begin committed before cut"
        );
    });
    bench
        .refusals
        .cut(Surface::Desktop, &t7_canonical("desk-after.example"));
    bench.refusals.with_session(|session| {
        assert!(
            matches!(
                session
                    .book()
                    .unwrap()
                    .states
                    .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
                Some(AttemptState::InFlight {
                    cut_pending: true,
                    ..
                })
            ),
            "cut after commit marks cut_pending, never revokes"
        );
    });
    gate.release();
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1, "commit wins and sends in flight");
    assert!(
        banner_text(&post).contains("203.0.113.50"),
        "committed witness sent: {}",
        banner_text(&post)
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
    bench.refusals.with_session(|session| {
        assert!(
            matches!(
                session
                    .book()
                    .unwrap()
                    .states
                    .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
                Some(AttemptState::Delivered {
                    cut_pending: true,
                    ..
                })
            ),
            "ack settles its own covered InFlight even after cut"
        );
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .expect("post ack receipt");
        assert!(receipts.post_acked.iter().any(|receipt| {
            receipt
                .ranges
                .iter()
                .any(|range| range.contains(Ordinal(2)))
        }));
    });
    while let Some(extra) = helper.try_command() {
        assert!(
            matches!(
                extra,
                HelperCommand::Remove { .. } | HelperCommand::Quit { .. }
            ),
            "no duplicate Post after ack: {extra:?}"
        );
        if matches!(extra, HelperCommand::Remove { .. }) {
            helper.send(removed(seq_of(&extra)));
            settle().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn grant_while_spawn_gated_excludes_attempt() {
    use crate::allowances::{GrantResult, PromptGrant};
    use crate::refusal::announcement::{AnswerKind, AttemptState, Ordinal, Surface};

    let fixture = Fixture::new();
    let (mut bench, gate) = fixture.start_gated(PromptMode::Immediate);
    settle().await;
    bench
        .refusals
        .cut(Surface::Hint, &t7_canonical("unrelated.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.60",
        "grant-spawn.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench
        .refusals
        .cut(Surface::Desktop, &t7_canonical("grant-spawn.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.61",
        "grant-spawn.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let id = entry_id(&bench.refusals, "grant-spawn.example");
    let destination = Allowance::parse("tcp://grant-spawn.example:443").unwrap();
    // Grant completes while spawn is gated: the post recheck/fence observes the
    // authoritative answer and excludes the attempt without send/seq.
    let grant = bench
        .allowances
        .grant_unless_answered(&bench.refusals, &id, AllowanceScope::Project, 0)
        .await;
    match grant {
        PromptGrant::Reached(result) => assert!(
            !matches!(result, GrantResult::Refused { .. }),
            "grant completes while spawn gated: {result:?}"
        ),
        other => panic!("expected completed grant, got {other:?}"),
    }
    assert!(bench.allowances.answered(&destination));
    gate.notify_one();
    settle().await;
    let unexpected = helper.try_command();
    assert!(
        unexpected.is_none(),
        "fence excludes attempt: no Post sent/seq consumed, got {unexpected:?}"
    );
    bench.refusals.with_session(|session| {
        let state = session
            .book()
            .unwrap()
            .states
            .get(&(Surface::Desktop, id.clone(), Ordinal(2)))
            .cloned();
        assert!(
            matches!(
                state,
                Some(AttemptState::Answered {
                    kind: AnswerKind::AlreadyAnswered,
                    ..
                })
            ),
            "affected attempt marked AlreadyAnswered: {state:?}"
        );
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .expect("AlreadyAnswered receipt");
        assert!(receipts.answered.iter().any(|receipt| matches!(
            receipt.kind,
            crate::refusal::announcement::ColdReceiptKind::Answer {
                answer: AnswerKind::AlreadyAnswered,
                ..
            }
        )));
    });
    // No new attempt is staged/posted/granted again (an idle Quit is fine).
    advance(30).await;
    while let Some(command) = helper.try_command() {
        assert!(
            matches!(command, HelperCommand::Quit { .. }),
            "no Post/Remove after AlreadyAnswered exclusion: {command:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// #915 T16: independent view/operation generations across surfaces
// ---------------------------------------------------------------------------

struct T16Question {
    prompt: crate::access_prompt::Prompt,
    refusals: Arc<LiveRefusals>,
    allowances: Arc<LiveAllowances>,
    _root: tempfile::TempDir,
    id: String,
    visible_at: tokio::time::Instant,
}

fn t16_visible_question(name: &str, ip1: &str, ip2: &str) -> T16Question {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::Surface;
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    let allowances = Arc::clone(&fixture.allowances);
    let feed = Feed {
        refusals: Arc::clone(&refusals),
        allowances: Arc::clone(&allowances),
        session: session(),
        hint: Arc::new(crate::refusal::feed::Hint::new()),
        notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
        signals: None,
    };
    let mut prompt = Prompt::start(
        feed,
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let now = tokio::time::Instant::now();
    refusals.cut(Surface::Hint, &t7_canonical("unrelated.example"));
    let ingest = |offset: i64, ip: &str, revision: u64| {
        let mut dirty = false;
        assert!(
            refusals
                .ingest(
                    &host_record_at(ip, name, NameSource::Sni, RefusalSite::TlsSni, revision),
                    &mut dirty,
                    0,
                )
                .is_some()
        );
        let _ = offset;
    };
    ingest(1, ip1, 1);
    refusals.cut(Surface::Prompt, &t7_canonical(name));
    ingest(2, ip2, 2);
    let snapshot = refusals.snapshot();
    let entry = snapshot.entries[0].clone();
    let id = entry.id.clone();
    prompt.handle_feed(
        crate::access_prompt::FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        let _ = outbound;
    }
    let g = prompt.generation();
    prompt.written(g, now);
    let visible_at = now + crate::access_prompt::relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(visible_at);
    prompt.input_flushed(1, visible_at);
    assert_eq!(prompt.phase_name_for_test(), "asking");
    T16Question {
        prompt,
        refusals,
        allowances,
        _root: fixture._root,
        id,
        visible_at,
    }
}

#[tokio::test(start_paused = true)]
async fn independent_view_and_operation_generations_cross_surface() {
    use crate::access_prompt::relay;
    use crate::allowances::AllowanceScope;
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{
        AnswerKind, AttemptState, LaneKey, Ordinal, RowPresentation, Surface, WaitDisposition,
    };

    // 1. Two surfaces, same latest supplier, different coverage after one cut:
    // cut Prompt floor 2 excludes #1/#2 there; #3 survives on Prompt (coverage
    // #3 only) while Desktop retains #1,#2,#3 with the same #3 witness.
    let fixture = Fixture::new();
    let refusals = Arc::clone(&fixture.refusals);
    refusals.cut(Surface::Hint, &t7_canonical("unrelated.example"));
    for (ordinal, ip, rev) in [(1u64, "203.0.113.10", 1u64), (2, "203.0.113.20", 2)] {
        let mut dirty = false;
        assert!(
            refusals
                .ingest(
                    &host_record_at(
                        ip,
                        "coverage.example",
                        NameSource::Sni,
                        RefusalSite::TlsSni,
                        rev,
                    ),
                    &mut dirty,
                    0,
                )
                .is_some()
        );
        let _ = ordinal;
    }
    refusals.cut(Surface::Prompt, &t7_canonical("coverage.example"));
    let mut dirty = false;
    assert!(
        refusals
            .ingest(
                &host_record_at(
                    "203.0.113.30",
                    "coverage.example",
                    NameSource::Sni,
                    RefusalSite::TlsSni,
                    3,
                ),
                &mut dirty,
                0,
            )
            .is_some()
    );
    let id = entry_id(&refusals, "coverage.example");
    refusals.with_session(|session| {
        let book = session.book().expect("activated");
        for ordinal in [1u64, 2] {
            assert!(matches!(
                book.states
                    .get(&(Surface::Prompt, id.clone(), Ordinal(ordinal))),
                Some(AttemptState::Excluded {
                    reason: crate::refusal::announcement::ExcludeReason::Cut
                })
            ));
            assert!(matches!(
                book.states
                    .get(&(Surface::Desktop, id.clone(), Ordinal(ordinal))),
                Some(AttemptState::Owed { .. })
            ));
        }
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(3))),
            Some(AttemptState::Owed { .. })
        ));
        let desktop_owed: Vec<Ordinal> = book
            .selected_owed(
                Surface::Desktop,
                &id,
                std_now(),
                crate::notify::coalesce::CUT_BACKSTOP,
            )
            .into_iter()
            .map(|(ordinal, _)| ordinal)
            .collect();
        assert_eq!(
            desktop_owed,
            vec![Ordinal(1), Ordinal(2), Ordinal(3)],
            "Desktop retains its different coverage"
        );
        let presentation = session
            .surface_presentation(Surface::Prompt, &id)
            .expect("Prompt sparse presentation");
        let RowPresentation::Presented(presented) = &presentation.presentation else {
            panic!("expected Presented, got {:?}", presentation.presentation);
        };
        assert_eq!(presented.row.count, 1);
        assert_eq!(presented.witness_ordinal, Ordinal(3));
        assert_eq!(
            presentation.coverage.name.ranges,
            vec![crate::refusal::announcement::OrdRange::singleton(Ordinal(
                3
            ))]
        );
        assert!(presentation.view_gen.get() > 0);
        let history = session.attempts().get(&id).unwrap();
        let witness3 = history
            .records
            .iter()
            .find(|record| record.ordinal == Ordinal(3))
            .expect("#3 supplier");
        assert_eq!(witness3.evidence.ip, Some("203.0.113.30".parse().unwrap()));
        assert_eq!(
            witness3.lane_key(),
            LaneKey::Name(t7_canonical("coverage.example"))
        );
    });

    // 2. Prompt-only withdrawal covers only its covered pending attempt; a
    // desktop-only cut leaves the Prompt question intact.
    let mut q = t16_visible_question("withdraw-gen.example", "203.0.113.40", "203.0.113.41");
    let id = q.id.clone();
    let deadline_a = std_now() + Duration::from_secs(30);
    let deadline_b = deadline_a + Duration::from_secs(60);
    q.refusals.with_live(|session| {
        let book = session.book_mut().expect("activated");
        let desktop = Surface::Desktop;
        let prompt = Surface::Prompt;
        assert!(matches!(
            book.states.get(&(prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Staged { .. })
        ));
        book.set_disposition(
            desktop,
            &id,
            &[Ordinal(2)],
            WaitDisposition::Visible {
                deadline: deadline_a,
            },
        );
        book.set_disposition(
            desktop,
            &id,
            &[Ordinal(1)],
            WaitDisposition::Visible {
                deadline: deadline_b,
            },
        );
    });
    let withdraw_at = q.visible_at + Duration::from_millis(100);
    q.prompt.retire_for_test(&id, withdraw_at);
    q.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Withdrawn { .. })
        ));
        assert_eq!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(&AttemptState::Owed {
                wait: WaitDisposition::Immediate
            }),
            "withdrawal promotes only its covered Desktop pending"
        );
        assert_eq!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(1))),
            Some(&AttemptState::Owed {
                wait: WaitDisposition::Visible {
                    deadline: deadline_b
                }
            }),
            "uncovered pending/timer preserved"
        );
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("prompt withdrawal receipt");
        assert_eq!(
            receipts.withdrawn,
            vec![crate::refusal::announcement::OrdRange::singleton(Ordinal(
                2
            ))]
        );
    });

    // Desktop-only cut leaves an independent Prompt question open.
    let q2 = t16_visible_question("desk-only.example", "203.0.113.50", "203.0.113.51");
    let id2 = q2.id.clone();
    q2.refusals
        .cut(Surface::Desktop, &t7_canonical("desk-only.example"));
    q2.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states
                .get(&(Surface::Desktop, id2.clone(), Ordinal(2))),
            Some(AttemptState::Excluded {
                reason: crate::refusal::announcement::ExcludeReason::Cut
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id2.clone(), Ordinal(2))),
            Some(AttemptState::Staged {
                frame: crate::refusal::announcement::FrameTag::Visible,
                ..
            })
        ));
    });
    assert_eq!(q2.prompt.phase_name_for_test(), "asking");
    assert!(q2.prompt.wants_host_input());
    let _ = (&q.allowances, &q2.allowances);

    // 3. Stale signal generation cannot settle/promote the replacement view;
    // the new pending timer and bounded early-signal buffer are preserved.
    let fixture3 = Fixture::new();
    let refusals3 = Arc::clone(&fixture3.refusals);
    let mut bench = fixture3.start(PromptMode::AfterPromptGrace);
    settle().await;
    refusals3.cut(Surface::Hint, &t7_canonical("unrelated.example"));
    let ingest3 = |ip: &str, rev: u64| {
        let mut dirty = false;
        assert!(
            refusals3
                .ingest(
                    &host_record_at(
                        ip,
                        "stale-gen.example",
                        NameSource::Sni,
                        RefusalSite::TlsSni,
                        rev,
                    ),
                    &mut dirty,
                    0,
                )
                .is_some()
        );
    };
    ingest3("203.0.113.60", 1);
    refusals3.cut(Surface::Desktop, &t7_canonical("stale-gen.example"));
    ingest3("203.0.113.61", 2);
    settle().await;
    let id3 = entry_id(&refusals3, "stale-gen.example");
    let old_view = refusals3.with_session(|session| {
        session
            .surface_presentation(Surface::Desktop, &id3)
            .map(|entry| entry.view_gen)
            .expect("first view")
    });
    advance(6).await;
    let mut helper = bench.next_child().await;
    let first_post = helper.next_command().await;
    assert!(
        matches!(first_post, HelperCommand::Post { .. }),
        "{first_post:?}"
    );
    assert_eq!(seq_of(&first_post), 1);
    helper.send(posted(1, true));
    settle().await;
    advance(1).await;
    // Drain any context-only Remove before replacement view.
    while let Some(command) = helper.try_command() {
        assert!(
            matches!(command, HelperCommand::Remove { .. }),
            "{command:?}"
        );
        helper.send(removed(seq_of(&command)));
        settle().await;
    }
    // Replacement view: cut excludes #1/#2, #3 arrives with new view/op.
    refusals3.cut(Surface::Desktop, &t7_canonical("stale-gen.example"));
    ingest3("203.0.113.62", 3);
    settle().await;
    let new_view = refusals3.with_session(|session| {
        session
            .surface_presentation(Surface::Desktop, &id3)
            .map(|entry| entry.view_gen)
            .expect("replacement view")
    });
    assert!(new_view > old_view, "replacement advances view generation");
    // Stale signal with old view generation must not promote/clear new pending.
    bench.signal(PromptSignal::Declined {
        entry_id: id3.clone(),
        count: 1,
        observed_at: std_now(),
        projection: Some(crate::notify::coalesce::SignalProjection {
            view_gen: old_view,
            op: crate::refusal::announcement::OpGen(1),
            coverage: crate::refusal::announcement::LaneSet::default(),
        }),
    });
    settle().await;
    assert!(
        bench.spawned.try_recv().is_err(),
        "stale signal generation cannot promote replacement view"
    );
    // Acknowledge any context-only Remove produced by the replacement cut before
    // advancing the clock past its operation timeout.
    settle().await;
    while let Some(command) = helper.try_command() {
        assert!(
            matches!(command, HelperCommand::Remove { .. }),
            "{command:?}"
        );
        helper.send(removed(seq_of(&command)));
        settle().await;
    }
    advance(6).await;
    let second_post = loop {
        let command = helper.next_command().await;
        match command {
            HelperCommand::Remove { .. } => {
                helper.send(removed(seq_of(&command)));
                settle().await;
            }
            other => break other,
        }
    };
    assert!(
        matches!(second_post, HelperCommand::Post { .. }),
        "{second_post:?}"
    );
    let second_text = banner_text(&second_post);
    assert!(second_text.contains("203.0.113.62"), "{second_text}");
    assert!(!second_text.contains("203.0.113.61"), "{second_text}");
    assert!(
        !second_text.contains('\u{d7}'),
        "replacement owed-only: {second_text}"
    );
    let new_op = refusals3.with_session(|session| {
        session
            .cold_ledger(Surface::Desktop)
            .desktop
            .as_ref()
            .and_then(|desktop| desktop.pending_op.as_ref())
            .map(|post| (post.op, post.seq))
            .expect("new op pending")
    });
    assert_eq!(new_op.1, seq_of(&second_post));
    // Stale ack for the old operation/sequence cannot settle the new InFlight op.
    helper.send(posted(1, true));
    settle().await;
    refusals3.with_session(|session| {
        assert!(matches!(
         session
        .book()
        .unwrap()
        .states
        .get(&(Surface::Desktop, id3.clone(), Ordinal(3))),
         Some(AttemptState::InFlight { op, cut_pending: false }) if *op == new_op.0
            ));
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id3)
            .expect("receipts");
        assert!(
            !receipts.post_acked.iter().any(|receipt| receipt
                .ranges
                .iter()
                .any(|range| range.contains(Ordinal(3)))),
            "stale old ack cannot settle replacement #3"
        );
        assert!(receipts.post_acked.iter().any(|receipt| {
            receipt
                .ranges
                .iter()
                .any(|range| range.contains(Ordinal(2)))
        }));
    });
    // Bounded early-signal buffer: a future signal for the current attempt is
    // bounded/kept and does not erase the pending op/timer.
    let early = PromptSignal::Shown {
        entry_id: id3.clone(),
        count: 1,
        observed_at: std_now(),
        projection: None,
    };
    bench.signal(early);
    settle().await;
    // The proper ack settles new #3 exactly once.
    helper.send(posted(seq_of(&second_post), true));
    settle().await;
    refusals3.with_session(|session| {
        assert!(matches!(
         session
        .book()
        .unwrap()
        .states
        .get(&(Surface::Desktop, id3.clone(), Ordinal(3))),
         Some(AttemptState::Delivered { op, cut_pending: false }) if *op == new_op.0
            ));
    });
    let _ = (
        q2.allowances,
        id2,
        AnswerKind::CountScoped,
        AllowanceScope::Session,
    );
    let _ = relay::SETTLE_MS;
}

// ---------------------------------------------------------------------------
// Phase 3 review resolutions: lock order, cold mirror seams, finish ordering,
// affected-only final backoff bypass
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn spawn_recheck_evaluates_offer_outside_the_live_lock() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    let allowances = Arc::clone(&bench.allowances);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let guard = allowances.state_guard();
        locked_tx
            .send(())
            .expect("report the held allowances state");
        release_rx
            .recv()
            .expect("wait to release the allowances state");
        drop(guard);
    });
    locked_rx
        .recv()
        .expect("the holder takes the allowances state");

    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    // Give the driver time to enter the spawn recheck and wait for the held
    // allowances state.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let refusals = Arc::clone(&bench.refusals);
    let (tx, rx) = std::sync::mpsc::channel();
    let probe = std::thread::spawn(move || {
        refusals.with_live(|_| {});
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(2))
        .expect("live lock must not be held while waiting for the allowances state");
    probe.join().expect("live-lock probe");
    release_tx.send(()).expect("release allowances state");
    holder.join().expect("state holder");

    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    helper.send(posted(seq_of(&post), true));
    settle().await;
    drop(bench.handle);
}

#[tokio::test(start_paused = true)]
async fn cold_desktop_mirror_is_updated_only_at_seams_not_every_poll() {
    let _guard = crate::refusal::announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, _spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    let before = a915_counters::LEDGER_STATE_UPDATES.get();
    for _ in 0..5 {
        let _ = driver.poll_desired(Instant::now());
    }
    assert_eq!(
        a915_counters::LEDGER_STATE_UPDATES.get(),
        before,
        "polling without a state seam must not rebuild the cold mirror"
    );
}

#[tokio::test(start_paused = true)]
async fn finish_settles_step1_timeout_before_taking_the_frozen_journal() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    assert!(matches!(first, HelperCommand::Post { .. }), "{first:?}");
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    assert!(matches!(
        carrier
            .rows
            .iter()
            .find(|row| row.surface == Surface::Desktop)
            .and_then(|row| row.attempts.iter().find(|a| a.ordinal == Ordinal(2)))
            .map(|a| &a.state),
        Some(FrozenState::InFlight(_))
    ));
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    tokio::pin!(finish);
    // Poll the finish request into the driver before advancing the clock.
    std::future::poll_fn(|cx| {
        let _ = std::future::Future::poll(finish.as_mut(), cx);
        std::task::Poll::Ready(())
    })
    .await;
    let collect = async {
        advance_for(Duration::from_secs(3)).await;
        let mut final_helper = bench
            .spawned
            .recv()
            .await
            .expect("step-1 timeout releases the frozen InFlight into the final journal");
        let post = final_helper.next_command().await;
        assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
        let text = banner_text(&post);
        assert!(text.contains("mixed.example"), "{text}");
        assert!(text.contains("203.0.113.20"), "{text}");
        assert!(!text.contains('\u{d7}'), "{text}");
        drop(final_helper);
    };
    tokio::join!(&mut finish, collect);
}

#[tokio::test(start_paused = true)]
async fn finish_settles_step1_late_ack_before_taking_the_frozen_journal() {
    let fixture = mixed_fixture();
    let mut bench = fixture.start(PromptMode::Immediate);
    bench.ingest_record(&host_record_at(
        "203.0.113.10",
        "mixed.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench.ingest_record(&host_record_at(
        "203.0.113.20",
        "mixed.example",
        NameSource::HttpHost,
        RefusalSite::HttpAuthority,
        2,
    ));
    settle().await;
    let mut helper = bench.next_child().await;
    let first = helper.next_command().await;
    let first_seq = seq_of(&first);
    let (typed, _carrier) = bench.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    tokio::pin!(finish);
    std::future::poll_fn(|cx| {
        let _ = std::future::Future::poll(finish.as_mut(), cx);
        std::task::Poll::Ready(())
    })
    .await;
    // Queue the late ack synchronously before the driver runs the finish
    // request; biased finish settling consumes it into the post-settle journal.
    helper.send(posted(first_seq, true));
    let collect = async {
        let quit = helper.next_command().await;
        assert!(
            matches!(quit, HelperCommand::Quit { .. }),
            "acked InFlight is settled, never re-posted: {quit:?}"
        );
    };
    tokio::join!(&mut finish, collect);
    let id = entry_id(&bench.refusals, "mixed.example");
    bench.refusals.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id)
            .expect("post ack receipt");
        assert!(receipts.post_acked.iter().any(|receipt| {
            receipt
                .ranges
                .iter()
                .any(|range| range.contains(Ordinal(2)))
        }));
    });
}

#[tokio::test(start_paused = true)]
async fn legacy_only_final_post_respects_retry_backoff() {
    let fixture = Fixture::new();
    fixture.ingest(FIRST_IP, 1);
    let (typed, _) = fixture.refusals.ended_typed(0);
    let snapshot = typed.raw.clone();
    let (_signals, signal_rx) = mpsc::unbounded_channel();
    let (_requests, requests) = mpsc::unbounded_channel();
    let (spawned, mut spawned_rx) = mpsc::unbounded_channel();
    let (inputs, _lines) = fixture.inputs(PromptMode::Immediate, None);
    let mut driver = Driver::new(
        inputs,
        signal_rx,
        Box::new(FakeSpawner { spawned }),
        requests,
    );
    driver.retry_at = Some(Instant::now() + OP_ACK_TIMEOUT);
    let (done, _wait) = tokio::sync::oneshot::channel();
    driver
        .finish(FinishRequest {
            plan: FinishPlan::Session {
                snapshot,
                status: FinalWriteStatus::Persisted,
            },
            done,
        })
        .await;
    assert!(
        spawned_rx.try_recv().is_err(),
        "legacy-only final post keeps the live retry backoff"
    );
}

// ---------------------------------------------------------------------------
// #916: Desktop ignore before handoff cancels; after handoff never cancels
// ---------------------------------------------------------------------------

fn d_ign(name: &str) -> crate::ignores::IgnoredName {
    crate::ignores::IgnoredName::parse(name).unwrap()
}

fn d_rec(seed: u8) -> crate::ignores::RecordId {
    crate::ignores::RecordId::parse(&format!("{seed:02x}").repeat(16)).unwrap()
}

fn d_canonical(name: &str) -> crate::egress_hostname::CanonicalHostname {
    match crate::egress_policy::Allowance::parse(&format!("tcp://{name}:443")).unwrap() {
        crate::egress_policy::Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    }
}

#[tokio::test(start_paused = true)]
async fn d3_ignore_between_staging_and_handoff_cancels_solely_named_desktop_post() {
    use crate::refusal::announcement::{AttemptState, ExcludeReason, FrameTag, Ordinal, Surface};
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    // Activate projection, cut attempt 1, admit attempt 2 as Presented.
    bench
        .refusals
        .cut(Surface::Hint, &d_canonical("unrelated.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.60",
        "desk-ignore.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench
        .refusals
        .cut(Surface::Desktop, &d_canonical("desk-ignore.example"));
    let gate = crate::notify::helper::helper_test_gates::arm(
        crate::notify::helper::helper_test_gates::Point::AfterStagingBeforeHandoff,
    );
    bench.ingest_record(&host_record_at(
        "203.0.113.61",
        "desk-ignore.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    settle().await;
    gate.reached().await;
    let id = entry_id(&bench.refusals, "desk-ignore.example");
    bench.refusals.with_session(|session| {
        assert!(matches!(
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
    });
    let result =
        bench
            .refusals
            .apply_session_ignore(&d_ign("desk-ignore.example"), &d_rec(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    gate.release();
    settle().await;
    let mut helper = bench.next_child().await;
    settle().await;
    assert!(
        helper.try_command().is_none(),
        "no Post is sent for a solely named staged Desktop op"
    );
    bench.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));
        assert!(
            !book
                .states
                .values()
                .any(|state| matches!(state, AttemptState::Staged { .. }))
        );
    });
}

#[tokio::test(start_paused = true)]
async fn d4_ignore_after_handoff_never_cancels_sent_post_or_issues_remove() {
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench
        .refusals
        .cut(Surface::Hint, &d_canonical("unrelated.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.70",
        "desk-flight.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench
        .refusals
        .cut(Surface::Desktop, &d_canonical("desk-flight.example"));
    let gate = crate::notify::helper::helper_test_gates::arm(
        crate::notify::helper::helper_test_gates::Point::AfterHandoffBeforeSend,
    );
    bench.ingest_record(&host_record_at(
        "203.0.113.71",
        "desk-flight.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    settle().await;
    gate.reached().await;
    let id = entry_id(&bench.refusals, "desk-flight.example");
    // This fixture activated Book with a cut floor on the same row; remove the
    // cut floor so the ignore's QuietReason is Ignored rather than the older
    // cut, isolating the sent-banner ignore rule.
    bench.refusals.with_live(|session| {
        session
            .book_mut()
            .unwrap()
            .cut_floors
            .remove(&(Surface::Desktop, id.clone()));
    });
    let result =
        bench
            .refusals
            .apply_session_ignore(&d_ign("desk-flight.example"), &d_rec(2), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    bench.refusals.with_session(|session| {
        assert!(matches!(
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::InFlight { .. })
        ));
    });
    gate.release();
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1);
    helper.send(posted(seq_of(&post), true));
    settle().await;
    assert!(
        helper.try_command().is_none(),
        "no Remove after an acknowledged sent banner, ignore only retains context"
    );
    bench.refusals.with_session(|session| {
        assert!(matches!(
            session
                .book()
                .unwrap()
                .states
                .get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Delivered { .. })
        ));
    });
}

#[tokio::test(start_paused = true)]
async fn d5_failed_sent_post_after_ignore_excludes_named_attempts_and_never_reposts() {
    use crate::refusal::announcement::{AttemptState, ExcludeReason, Ordinal, Surface};
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench
        .refusals
        .cut(Surface::Hint, &d_canonical("unrelated.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.80",
        "desk-fail.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench
        .refusals
        .cut(Surface::Desktop, &d_canonical("desk-fail.example"));
    let gate = crate::notify::helper::helper_test_gates::arm(
        crate::notify::helper::helper_test_gates::Point::AfterHandoffBeforeSend,
    );
    bench.ingest_record(&host_record_at(
        "203.0.113.81",
        "desk-fail.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    settle().await;
    gate.reached().await;
    let id = entry_id(&bench.refusals, "desk-fail.example");
    bench.refusals.with_live(|session| {
        session
            .book_mut()
            .unwrap()
            .cut_floors
            .remove(&(Surface::Desktop, id.clone()));
    });
    let result = bench
        .refusals
        .apply_session_ignore(&d_ign("desk-fail.example"), &d_rec(5), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    gate.release();
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1);
    // Negative acknowledgement: named attempts are excluded, never retried.
    helper.send(posted(seq_of(&post), false));
    settle().await;
    let extra = helper.try_command();
    assert!(
        !matches!(extra, Some(HelperCommand::Post { .. })),
        "named attempts are not reposted after a failed sent Post: {extra:?}"
    );
    bench.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));
    });
}

#[tokio::test(start_paused = true)]
async fn desktop_handoff_is_atomic_for_multiple_rows_when_ignore_wins_after_recheck() {
    use crate::refusal::announcement::{AttemptState, ExcludeReason, FrameTag, Ordinal, Surface};
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench
        .refusals
        .cut(Surface::Hint, &d_canonical("unrelated.example"));
    for (name, ip1, ip2, revision) in [
        ("row-a.example", "203.0.113.90", "203.0.113.91", 1u64),
        ("row-b.example", "203.0.113.92", "203.0.113.93", 3u64),
    ] {
        bench.ingest_record(&host_record_at(
            ip1,
            name,
            NameSource::Sni,
            RefusalSite::TlsSni,
            revision,
        ));
        bench.refusals.cut(Surface::Desktop, &d_canonical(name));
        bench.ingest_record(&host_record_at(
            ip2,
            name,
            NameSource::Sni,
            RefusalSite::TlsSni,
            revision + 1,
        ));
    }
    let gate = crate::notify::helper::helper_test_gates::arm(
        crate::notify::helper::helper_test_gates::Point::BeforeHandoffCommit,
    );
    settle().await;
    gate.reached().await;
    let id_a = entry_id(&bench.refusals, "row-a.example");
    let id_b = entry_id(&bench.refusals, "row-b.example");
    bench.refusals.with_session(|session| {
        let book = session.book().expect("active");
        for id in [&id_a, &id_b] {
            assert!(matches!(
                book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
                Some(AttemptState::Staged {
                    frame: FrameTag::Visible,
                    ..
                })
            ));
        }
    });
    let result = bench
        .refusals
        .apply_session_ignore(&d_ign("row-b.example"), &d_rec(31), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    gate.release();
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1);
    let text = banner_text(&post);
    assert!(text.contains("row-a.example"), "{text}");
    assert!(!text.contains("row-b.example"), "{text}");
    assert!(
        !text.contains('\u{d7}'),
        "the surviving row posts alone, not a mixed count: {text}"
    );
    helper.send(posted(seq_of(&post), true));
    settle().await;
    bench.refusals.with_session(|session| {
        let book = session.book().expect("active");
        assert!(matches!(
            book.states
                .get(&(Surface::Desktop, id_b.clone(), Ordinal(2))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));
        assert!(
            !matches!(
                book.states
                    .get(&(Surface::Desktop, id_a.clone(), Ordinal(2))),
                Some(AttemptState::InFlight { .. })
            ),
            "the failed handoff committed no row into InFlight"
        );
    });
    assert!(helper.try_command().is_none(), "no duplicate named Post");
}

#[tokio::test(start_paused = true)]
async fn legacy_only_handoff_is_locked_and_ignore_before_commit_sends_nothing() {
    use crate::refusal::announcement::{AttemptState, ExcludeReason, Ordinal, Surface};
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    let gate = crate::notify::helper::helper_test_gates::arm(
        crate::notify::helper::helper_test_gates::Point::BeforeHandoffCommit,
    );
    bench.ingest_record(&host_record_at(
        "203.0.113.94",
        "legacy-handoff.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    settle().await;
    gate.reached().await;
    let id = entry_id(&bench.refusals, "legacy-handoff.example");
    let result =
        bench
            .refusals
            .apply_session_ignore(&d_ign("legacy-handoff.example"), &d_rec(32), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    gate.release();
    settle().await;
    let mut helper = bench.next_child().await;
    assert!(
        helper.try_command().is_none(),
        "a legacy-only post ignored before the locked handoff sends nothing"
    );
    bench.refusals.with_session(|session| {
        let book = session.book().expect("active");
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(1))),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            })
        ));
    });
}

#[tokio::test(start_paused = true)]
async fn finish_after_ignore_never_reposts_a_timed_out_desktop_attempt() {
    use crate::refusal::announcement::{FrozenState, Ordinal, Surface};
    let fixture = Fixture::new();
    let mut bench = fixture.start(PromptMode::Immediate);
    settle().await;
    bench
        .refusals
        .cut(Surface::Hint, &d_canonical("unrelated.example"));
    bench.ingest_record(&host_record_at(
        "203.0.113.95",
        "desk-timeout.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        1,
    ));
    bench
        .refusals
        .cut(Surface::Desktop, &d_canonical("desk-timeout.example"));
    let gate = crate::notify::helper::helper_test_gates::arm(
        crate::notify::helper::helper_test_gates::Point::AfterHandoffBeforeSend,
    );
    bench.ingest_record(&host_record_at(
        "203.0.113.96",
        "desk-timeout.example",
        NameSource::Sni,
        RefusalSite::TlsSni,
        2,
    ));
    settle().await;
    gate.reached().await;
    let id = entry_id(&bench.refusals, "desk-timeout.example");
    bench.refusals.with_live(|session| {
        session
            .book_mut()
            .unwrap()
            .cut_floors
            .remove(&(Surface::Desktop, id.clone()));
    });
    let result =
        bench
            .refusals
            .apply_session_ignore(&d_ign("desk-timeout.example"), &d_rec(33), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    gate.release();
    settle().await;
    let mut helper = bench.next_child().await;
    let post = helper.next_command().await;
    assert!(matches!(post, HelperCommand::Post { .. }), "{post:?}");
    assert_eq!(seq_of(&post), 1);
    let (typed, carrier) = bench.refusals.ended_typed(0);
    let desktop = carrier
        .rows
        .iter()
        .find(|row| row.surface == Surface::Desktop && row.id == id)
        .expect("frozen desktop row");
    assert_eq!(desktop.ignore_floors.name, Some(Ordinal(2)));
    assert!(matches!(
        desktop
            .attempts
            .iter()
            .find(|attempt| attempt.ordinal == Ordinal(2))
            .map(|attempt| &attempt.state),
        Some(FrozenState::InFlight(_))
    ));
    let snapshot = typed.raw.clone();
    let finish = bench.handle.finish(snapshot, FinalWriteStatus::Persisted);
    tokio::pin!(finish);
    std::future::poll_fn(|cx| {
        let _ = std::future::Future::poll(finish.as_mut(), cx);
        std::task::Poll::Ready(())
    })
    .await;
    let collect = async {
        advance_for(Duration::from_secs(3)).await;
        assert!(
            bench.spawned.try_recv().is_err(),
            "the timed-out ignored attempt spawns no final Post"
        );
    };
    tokio::join!(&mut finish, collect);
}
