//! The launcher's per-session control socket, and the one place a launch's
//! refusal feed lives.
//!
//! The launcher owns the socket and the CLI is a thin client (agent-vm#301): a
//! Unix socket in a host-only directory, peer-UID checked, never TCP — because
//! `--allow-host` exposes host loopback. The protocol is revisioned NDJSON so a
//! later GUI can use the same interface, and `subscribe`'s snapshot and
//! subscription are taken under the ingest lock, so an update can be neither lost
//! nor repeated across the handoff.
//!
//! Nothing here may fail a launch (AC14). Every failure degrades: no socket (one
//! notice), no log (one notice), a stalled subscriber (dropped), a path over the
//! kernel's `sun_path` budget (one notice, launch continues). The VM always
//! outranks its record.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use futures::StreamExt as _;
use microsandbox::Sandbox;
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::JoinSet;

use crate::refusal::feed::{self, Hint, LiveRefusals, LogStream, Opener, Persister};
use crate::refusal::log::{ObservedLog, SessionsDir};
use crate::refusal::{SessionId, SessionInfo, SessionRefusals, SessionSnapshot, Update};
use crate::session::ProjectSession;

mod mutations;
pub(crate) use mutations::{MUTATION_TIMEOUT, PROTOCOL_VERSION, allowances, grant, revoke};

/// The version this build's **read** calls ask for: `list` and `subscribe` only,
/// with `v: 1` replies, so an older server sees byte-identical requests (AC10).
///
/// Named for the client's side on purpose: `PROTOCOL_VERSION` is what a mutation
/// and `allowances` use, `EGRESS_VERSION` is what `egress` uses, and
/// `SUPPORTED_VERSIONS` is what this build serves — four questions, four names
/// (C-m9).
pub(crate) const CLIENT_READ_VERSION: u32 = 1;
/// The only request a client sends at this version. A launcher that predates it
/// answers `unsupported-version`, which is how `access egress` reports a session
/// it cannot ask.
pub(crate) const EGRESS_VERSION: u32 = 3;
/// The version `access ignores` asks for at the old read-only contract
/// (#904 PR 1). v4 pages carry tool sources only.
pub(crate) const IGNORES_VERSION: u32 = 4;
/// Session-only mutable ignore/unignore and the v5 `ignores` page with session
/// sources (#916).
pub(crate) const SESSION_IGNORE_VERSION: u32 = 5;
/// Every version this build serves. `v: 2` adds `grant`, `revoke`, `allowances`;
/// `v: 3` adds `egress`; `v: 4` adds the read-only `ignores` page; `v: 5` adds
/// session-only `ignore`/`unignore` and the session-source `ignores` page.
const SUPPORTED_VERSIONS: &[u32] = &[1, 2, 3, 4, 5];

/// A request is one short JSON line. Anything longer is not a request.
const MAX_REQUEST_BYTES: usize = 4 * 1024;
/// The most bytes one reply may occupy.
///
/// The bound must exceed anything this build can emit: a reply can carry a
/// session's 256 live allowances (`allowances::apply::MAX_LIVE_ALLOWANCES`), each
/// with a destination, a `via` reference and a status, and 256 worst-case entries
/// at a generous 4 KiB apiece still fit inside 1 MiB. The bound exists for the
/// opposite case: the socket's peer runs as this user, so without it a hostile
/// launcher could make every `access` command allocate without limit. A reply
/// larger than the bound is refused, never echoed.
const MAX_REPLY_BYTES: usize = 1024 * 1024;
/// Per-line deadline for a client that connects and then says nothing, and for
/// one that stops reading. A subscriber that does not read is dropped rather
/// than allowed to pin a slot.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);
/// At most this many connections at once, of which at most [`MAX_SUBSCRIBERS`]
/// may be subscribers: `list` always has a slot, so a monitoring tool cannot lock
/// out the command a user just ran.
const MAX_CONNECTIONS: usize = 16;
const MAX_SUBSCRIBERS: usize = 16 - 4;
/// How long `finish` waits for open connections after telling them the session
/// ended, before aborting them.
const CONNECTION_GRACE: Duration = Duration::from_millis(500);
/// The whole teardown drain, `open` included. A drain that cannot open the
/// runtime's file has nothing to read, and waiting for one is not worth the
/// teardown's time.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// The backstop join on the follower after its stop is set. Its own waits all
/// honour the stop, so this only decides how long an uncancellable `open` may
/// hold up the teardown.
const FOLLOWER_STOP_WAIT: Duration = Duration::from_secs(1);

/// A notice that must not delay a launch or a teardown.
fn notice(message: impl std::fmt::Display) {
    drop(crate::launch_notice::LaunchNotices::to_stderr().emit_detached(message));
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Explicit test setup for [`LiveSession::start`] — no hidden construction and
/// no production default (Ruling 1, B3, M1). Production goes through
/// [`crate::session_egress::SessionEgress::boot`] and `start_with`.
#[cfg(test)]
pub(crate) struct LiveSetup<'a> {
    pub(crate) project: &'a crate::project::ProjectDir,
    pub(crate) store: crate::allowances::StoreHandle,
    pub(crate) plan: crate::network::LivePolicyPlan,
    /// This launch's declared ignores (ADR-0088), fixed here and never changed:
    /// the feed decides which attempts are announced, and the log's rows carry the
    /// mark, so no later mutation path exists (that is #904).
    pub(crate) ignores: crate::ignores::DeclaredIgnores,
    pub(crate) adopted: &'a [crate::allowances::ProjectAllowance],
    pub(crate) narrowing: crate::effective_egress::EgressNarrowing,
}

pub(crate) struct LiveSession {
    info: SessionInfo,
    /// The live allowance controller: in memory only, owned by this session.
    allowances: Arc<crate::allowances::LiveAllowances>,
    live: Option<Arc<LiveRefusals>>,
    persister: Option<Persister>,
    /// The one hint this session ever prints (AC7). Shared by the follower and by
    /// the teardown drain: a second `Hint` would let a refusal first read at
    /// teardown — or one the follower already reported, read again by the drain —
    /// print a second line.
    hint: Arc<Hint>,
    /// The session's second line: macOS notifications are off (#501 slice 4 R6).
    /// Its own `Hint`, because the two lines are independent facts and answering a
    /// question claims only the refusal one.
    notifications_off: Arc<Hint>,
    /// The notification driver, when this launch started one (R7, S4). One slot, so
    /// `finish` and `Drop` cannot both close it.
    notifier: Mutex<Option<crate::notify::NotifierHandle>>,
    /// The opener the follower and the drain share: a `Sandbox` clone behind an
    /// `Arc<dyn Fn>`, so both can hold it.
    open: Mutex<Option<Opener>>,
    running: Mutex<Option<Running>>,
    following: Mutex<Option<Following>>,
    /// The scheduled boot-to-runtime attach task this session owns. Its
    /// cancellation is the session's abandonment flag in `allowances`; dropping
    /// the handle never waits on `op_lock`.
    attach_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    finished: AtomicBool,
    /// A test-only observer of this session's real boundary calls. Shared behind
    /// an `Arc` so a spawned attach task's submitter observes the same installed
    /// observer as the notifier/finish hooks. Absent from every production build.
    #[cfg(test)]
    observer: Arc<Mutex<Option<SessionObserver>>>,
    /// Test-only gate delaying the scheduled attach task before it takes
    /// `op_lock`, so lifecycle tests can win the lock with teardown.
    #[cfg(test)]
    attach_gate: Mutex<Option<ScheduledAttachGate>>,
}

/// What a session tells a test observer, at the moment it happens.
#[cfg(test)]
pub(crate) enum Observation<'a> {
    /// The real notifier was started with this launch and prompt mode.
    Notifier(&'a crate::notify::Launch, crate::notify::PromptMode),
    /// One controller-generated allowance warning was submitted at the shared
    /// nonblocking seam under `op_lock`.
    AllowanceNotice(&'a str),
    /// `finish` returned from the notifier's teardown, so the session is over.
    Finished,
}

/// The test-only observer type. `Send + Sync` because the session is shared.
#[cfg(test)]
pub(crate) type SessionObserver = Box<dyn Fn(Observation<'_>) + Send + Sync>;

/// Test-only gate in the production scheduled-attach spawn path.
#[cfg(test)]
pub(super) struct ScheduledAttachGate {
    pub(super) started_tx: watch::Sender<bool>,
    pub(super) release_rx: watch::Receiver<bool>,
    pub(super) completed_tx: watch::Sender<bool>,
}

/// Test handle observing and releasing [`ScheduledAttachGate`].
#[cfg(test)]
pub(crate) struct ScheduledAttachHandle {
    pub(crate) started_rx: watch::Receiver<bool>,
    pub(crate) release_tx: Option<watch::Sender<bool>>,
    pub(crate) completed_rx: watch::Receiver<bool>,
}

#[cfg(test)]
impl ScheduledAttachHandle {
    pub(crate) async fn wait_started(&mut self) {
        let _ = self.started_rx.wait_for(|started| *started).await;
    }

    pub(crate) async fn wait_completed(&mut self) {
        let _ = self.completed_rx.wait_for(|completed| *completed).await;
    }

    pub(crate) fn release(&mut self) {
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
impl Drop for ScheduledAttachHandle {
    fn drop(&mut self) {
        self.release();
    }
}

/// What a bound socket needs to be served and then closed. `socket` is the
/// movable RAII unlink owner carried from publish through the serve task.
struct Running {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    socket: SocketPath,
}

/// Outcome of the synchronous bind/publish attempt, before the read closure.
enum BindingOutcome {
    Published {
        dir: SessionsDir,
        snapshot: SessionSnapshot,
        published: PublishedSocket,
    },
    WithDir {
        dir: SessionsDir,
        info: SessionInfo,
    },
    Degraded {
        info: SessionInfo,
    },
}

/// A running follower.
struct Following {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Option<microsandbox::logs::LogCursor>>,
}

/// If `finish` is cancelled before settlement completes, cancellation signals
/// abandonment immediately without waiting on `op_lock`; abandonment is terminal
/// for new session-local mutations and updater installation. Once settlement
/// completes, its submitted notices stand and later teardown cancellation does
/// not withdraw it.
struct SettlementAbandon<'a> {
    live: &'a LiveSession,
    settled: bool,
}

impl Drop for SettlementAbandon<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.live.abandon_attachment();
        }
    }
}

impl LiveSession {
    /// Bind/publish the control socket, then run the synchronous egress read
    /// closure exactly once, then spawn the serve task if a socket exists.
    ///
    /// AC9: a published listening socket is visible before the store read. A
    /// degraded bind still reads the store and adopts recorded allowances (R6).
    /// There is no `.await` here, so the production publish-to-handoff path has no
    /// cancellation window; the armed [`SocketPath`] guard unlinks the hidden or
    /// visible name if any later step unwinds or fails. A pre-handoff unwind
    /// guarantees that unlink only, not socket-last order relative to the outer
    /// image and credential resources.
    pub(crate) fn start_with(
        session: &ProjectSession,
        ignores: crate::ignores::DeclaredIgnores,
        prepare: impl FnOnce() -> (
            Arc<crate::allowances::LiveAllowances>,
            crate::effective_egress::EgressNarrowing,
        ),
    ) -> Self {
        let path = session.sessions_dir();
        let info = SessionInfo {
            id: SessionId::generate(),
            pid: std::process::id(),
            started_ms: feed::now_ms(),
            socket: false,
        };
        let outcome = Self::bind_outcome(&path, info);
        let (allowances, narrowing) = prepare();
        match outcome {
            BindingOutcome::Published {
                dir,
                snapshot,
                published,
            } => {
                let listening = LiveRefusals::new(
                    SessionRefusals::resume(snapshot.clone()).with_ignores(ignores),
                );
                let hint_gate = listening.hint_gate();
                let persister = Persister::new(dir);
                let running = published.into_running(
                    Arc::clone(&listening),
                    Arc::clone(&allowances),
                    Arc::new(narrowing),
                );
                Self {
                    info: snapshot.info,
                    allowances,
                    live: Some(listening),
                    persister: Some(persister),
                    hint: Arc::new(Hint::new_with_gate(hint_gate)),
                    notifications_off: Arc::new(Hint::notifications_off()),
                    notifier: Mutex::new(None),
                    open: Mutex::new(None),
                    running: Mutex::new(Some(running)),
                    following: Mutex::new(None),
                    attach_task: Mutex::new(None),
                    finished: AtomicBool::new(false),
                    #[cfg(test)]
                    observer: Arc::new(Mutex::new(None)),
                    #[cfg(test)]
                    attach_gate: Mutex::new(None),
                }
            }
            BindingOutcome::WithDir { dir, info } => {
                let live =
                    LiveRefusals::new(SessionRefusals::new(info.clone()).with_ignores(ignores));
                let hint_gate = live.hint_gate();
                let persister = Persister::new(dir);
                // The session's empty record is written now, so `access --session`
                // can name a session that exists but has refused nothing yet.
                persister.post(live.snapshot());
                Self {
                    info,
                    allowances,
                    live: Some(live),
                    persister: Some(persister),
                    hint: Arc::new(Hint::new_with_gate(hint_gate)),
                    notifications_off: Arc::new(Hint::notifications_off()),
                    notifier: Mutex::new(None),
                    open: Mutex::new(None),
                    running: Mutex::new(None),
                    following: Mutex::new(None),
                    attach_task: Mutex::new(None),
                    finished: AtomicBool::new(false),
                    #[cfg(test)]
                    observer: Arc::new(Mutex::new(None)),
                    #[cfg(test)]
                    attach_gate: Mutex::new(None),
                }
            }
            BindingOutcome::Degraded { info } => Self {
                info,
                allowances,
                live: None,
                persister: None,
                hint: Arc::new(Hint::new()),
                notifications_off: Arc::new(Hint::notifications_off()),
                notifier: Mutex::new(None),
                open: Mutex::new(None),
                running: Mutex::new(None),
                following: Mutex::new(None),
                attach_task: Mutex::new(None),
                finished: AtomicBool::new(false),
                #[cfg(test)]
                observer: Arc::new(Mutex::new(None)),
                #[cfg(test)]
                attach_gate: Mutex::new(None),
            },
        }
    }

    /// Reserve a session ID, bind/publish a hidden socket, or degrade with its
    /// existing detached warning. No fallible result escapes: a launch always
    /// continues to the store read and the session.
    fn bind_outcome(path: &Path, info: SessionInfo) -> BindingOutcome {
        let dir = match SessionsDir::open_or_create(path) {
            Ok(dir) => dir,
            Err(error) => {
                notice(format!("==> Refusals are not recorded: {error}"));
                return BindingOutcome::Degraded { info };
            }
        };
        let socket = dir.socket_path(&info.id);
        // The name bound first is the hidden one, so the path budget has to be
        // checked for it: it is the longest spelling this session ever binds.
        if !crate::msb_install::unix_socket_path_fits(&Hidden::tmp_path(&dir, &info.id)) {
            notice(format!(
                "==> Refusals are recorded but not served live: {} is longer than a Unix \
                 socket path allows. Set a shorter AGENT_VM_STATE_DIR to get live refusals.",
                crate::one_line::path(&socket)
            ));
            return BindingOutcome::WithDir {
                dir,
                info: SessionInfo {
                    socket: false,
                    ..info
                },
            };
        }

        // Binding happens inside the reservation, so a name another session still
        // holds is redrawn rather than adopted. The socket is bound under a hidden
        // name and renamed into place by `publish`.
        let reserved =
            match dir.reserve(info.started_ms, info.pid, true, |id| Hidden::bind(&dir, id)) {
                Ok(Some(reserved)) => reserved,
                Ok(None) => {
                    notice(
                        "==> Refusals are not served live: another session holds this project's \
                     refusal log lock. They are still recorded once the lock is free.",
                    );
                    return BindingOutcome::WithDir {
                        dir,
                        info: SessionInfo {
                            socket: false,
                            ..info
                        },
                    };
                }
                Err(error) => {
                    notice(format!(
                        "==> Refusals are recorded but not served live: {error:#}"
                    ));
                    return BindingOutcome::WithDir {
                        dir,
                        info: SessionInfo {
                            socket: false,
                            ..info
                        },
                    };
                }
            };
        let published = reserved.bound.publish();
        match published {
            Ok(published) => BindingOutcome::Published {
                dir,
                snapshot: reserved.snapshot,
                published,
            },
            Err(error) => {
                notice(format!(
                    "==> Refusals are recorded but not served live: {error:#}"
                ));
                // The session is left with no socket, and with *its own* reserved
                // ID: writing the unreserved one would orphan the reservation.
                BindingOutcome::WithDir {
                    dir,
                    info: SessionInfo {
                        socket: false,
                        ..reserved.snapshot.info
                    },
                }
            }
        }
    }

    /// Test-only synchronous wrapper over [`Self::start_with`] with explicit
    /// setup, so existing fixtures keep one construction path.
    #[cfg(test)]
    pub(crate) fn start(session: &ProjectSession, setup: LiveSetup<'_>) -> Self {
        let LiveSetup {
            project,
            store,
            plan,
            ignores,
            adopted,
            narrowing,
        } = setup;
        Self::start_with(session, ignores, move || {
            (
                crate::allowances::LiveAllowances::new(project, store, plan, adopted),
                narrowing,
            )
        })
    }

    /// The session's own ID. Read by the teardown tests and by any caller that
    /// needs to name this session before it has refused anything.
    #[cfg(test)]
    pub(crate) fn id(&self) -> &SessionId {
        &self.info.id
    }

    /// Install the test observer. `&mut self`, so it is set before the session is
    /// shared with the runner.
    #[cfg(test)]
    pub(crate) fn observe_for_tests(&mut self, observer: SessionObserver) {
        *lock(&self.observer) = Some(observer);
    }

    /// Arm the scheduled-attach task gate for the next `follow`/scheduled attach.
    #[cfg(test)]
    pub(crate) fn arm_scheduled_attach_gate(&self) -> ScheduledAttachHandle {
        let (started_tx, started_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        let (completed_tx, completed_rx) = watch::channel(false);
        *lock(&self.attach_gate) = Some(ScheduledAttachGate {
            started_tx,
            release_rx,
            completed_tx,
        });
        ScheduledAttachHandle {
            started_rx,
            release_tx: Some(release_tx),
            completed_rx,
        }
    }

    /// The shared nonblocking allowance-warning submitter: production detaches
    /// the existing notice writer; tests also observe the submission at this seam.
    /// Batch admission is fenced once at `LiveAllowances::submit_warnings`.
    pub(crate) fn allowance_notice_submitter(&self) -> crate::allowances::AllowanceNoticeSubmitter {
        #[cfg(test)]
        let observer = Arc::clone(&self.observer);
        Arc::new(move |warning: &str| {
            notice(format!("==> {warning}"));
            #[cfg(test)]
            if let Some(observer) = lock(&observer).as_ref() {
                observer(Observation::AllowanceNotice(warning));
            }
        })
    }

    /// Abandon the scheduled attach and fence late notices without waiting on
    /// `op_lock`. A dispatched runtime swap is not promised to be undone.
    fn abandon_attachment(&self) {
        self.allowances.abandon_attachment();
    }

    /// The prompt's view of this session (#501 slice 3), or `None` when the feed is
    /// degraded: with no live refusals there is nothing to ask about, and R2's "the
    /// session has a live refusal feed" is exactly this.
    pub(crate) fn prompt_feed(&self) -> Option<crate::access_prompt::Feed> {
        Some(crate::access_prompt::Feed {
            refusals: self.live.clone()?,
            allowances: Arc::clone(&self.allowances),
            session: self.info.id.clone(),
            hint: Arc::clone(&self.hint),
            notifications_off: Arc::clone(&self.notifications_off),
            // A launch with no driver gets no sink: the relay still records its
            // signals and they are dropped at the drain.
            signals: lock(&self.notifier).as_ref().map(|n| n.signals()),
        })
    }

    /// This session's ID, for a caller that must name it before it refuses
    /// anything (the notification helper's click operand).
    pub(crate) fn session_id(&self) -> &SessionId {
        &self.info.id
    }

    /// Start this session's notification driver, or leave the slot empty when this
    /// launch must not notify (R7, S4).
    ///
    /// The driver subscribes to the same three feeds the prompt does — refusals,
    /// answers and the notifications-off line — so nothing here polls.
    pub(crate) fn start_notifier(
        &self,
        launch: crate::notify::Launch,
        mode: crate::notify::PromptMode,
        settings: &crate::notify::Settings,
    ) {
        // No live feed means no refusals to speak for: a degraded session cannot
        // post a banner, and the driver would have nothing to read.
        let Some(refusals) = self.live.clone() else {
            return;
        };
        #[cfg(test)]
        if let Some(observer) = lock(&self.observer).as_ref() {
            observer(Observation::Notifier(&launch, mode));
        }
        let handle = crate::notify::NotifierHandle::start(
            launch,
            mode,
            settings,
            refusals,
            Arc::clone(&self.allowances),
            Arc::clone(&self.notifications_off),
        );
        *lock(&self.notifier) = handle;
    }

    /// This session's live refusal feed, so a test can ingest one refusal and see
    /// it through the control socket.
    #[cfg(test)]
    pub(crate) fn refusals(&self) -> Option<Arc<LiveRefusals>> {
        self.live.clone()
    }

    /// Start following the sandbox's `network.log`.
    ///
    /// Called right after the sandbox exists: the producer is the runtime, so
    /// following before it has written anything is the only way not to lose the
    /// first refusal.
    pub(crate) fn follow(&self, sandbox: &Sandbox) {
        // `follow` schedules attachment before the early return below, without
        // waiting for it: a session whose refusal feed is degraded still launched
        // a sandbox, and `access allow` must still be able to swap its policy.
        self.attach_allowance_updater(sandbox);
        let (Some(live), Some(persister)) = (self.live.as_ref().cloned(), self.persister.as_ref())
        else {
            return;
        };
        let sandbox = sandbox.clone();
        let open: Opener = Arc::new(move |options| {
            let sandbox = sandbox.clone();
            Box::pin(async move {
                let stream = sandbox.log_stream(&options).await?;
                Ok(Box::pin(stream) as LogStream)
            })
        });
        *lock(&self.open) = Some(Arc::clone(&open));
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(feed::follow(
            open,
            Arc::clone(&live),
            persister.handle(),
            Arc::clone(&self.hint),
            receiver,
            self.info.socket,
        ));
        *lock(&self.following) = Some(Following { stop, task });
    }

    /// Stop the producer, drain what it wrote, persist, close the socket, then
    /// finish the notification driver.
    ///
    /// The order is the point (§6.4, B5): the mutation gate closes before anything is
    /// written, draining before the persist keeps the runtime's last writes, and
    /// persisting before the broadcast means a reader never sees an entry without the
    /// `ended` that follows it. Closing the socket *before* the notifier's teardown is
    /// what makes `ended` classification and grant refusal effective immediately, so
    /// no banner can offer a grant this session would refuse. Idempotent, because
    /// teardown can arrive twice.
    ///
    /// Settlement of a pending boot queue happens in `end_mutations_and_settle`
    /// under `op_lock`; the final persistence wait is bounded (`FINAL_WAIT` via
    /// `spawn_blocking`) and the finish notifier posts only when that write
    /// persisted. Only `Drop` owns the unawaited best-effort final post and never
    /// awaits `op_lock`.
    pub(crate) async fn finish(&self) {
        if self.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        // 0. Close the mutation gate first (B5, F1). It is taken under the same lock
        // a grant commits under, so a grant either finished before this line or is
        // refused after it — and the final record below can then only describe
        // acceptances the session actually made. The cost of taking the lock is
        // bounded by an in-flight runtime swap, which is the wait the operator's own
        // `access allow` already has. The synchronous live lock closes session
        // ignore mutations in the same step, before followers/drain/persist.
        if let Some(live) = &self.live {
            live.close_mutations();
        }
        let mut settlement = SettlementAbandon {
            live: self,
            settled: false,
        };
        self.allowances
            .end_mutations_and_settle(&self.allowance_notice_submitter())
            .await;
        settlement.settled = true;
        let Some(live) = self.live.clone() else {
            self.close_socket().await;
            // No feed, so `start_notifier` started nothing.
            return;
        };
        // 1–2. Stop the follower, then drain from its last cursor to end of file.
        // The slot is emptied before the awaits: a `std::sync::MutexGuard` held
        // across one would stall every other thread that wanted it.
        let following = lock(&self.following).take();
        if let Some(following) = following {
            let _ = following.stop.send(true);
            // The follower's own stop check is inside every wait it does, so this
            // join is prompt; the bound is the backstop for an `open` that cannot
            // be cancelled.
            match tokio::time::timeout(FOLLOWER_STOP_WAIT, following.task).await {
                Ok(Ok(cursor)) => self.drain(&live, cursor).await,
                // A panicked or unresponsive follower has no known position, so
                // draining from the beginning could count records twice. Saying
                // the count is unknown is the honest record (AC6).
                Ok(Err(_)) | Err(_) => live.note_gap(),
            }
        }
        // 3. The final snapshot, written before any reader is told it ended.
        // `ended_typed` freezes the typed carrier/journal before persistence while
        // the persister still receives the raw snapshot below.
        let (typed, _carrier) = live.ended_typed(feed::now_ms());
        let snapshot = typed.raw.clone();
        let mut final_status = crate::notify::FinalWriteStatus::Failed;
        if let Some(persister) = &self.persister {
            let wait = persister.post_final(snapshot.clone());
            // Off a worker thread: the wait is a `Condvar`, and blocking a
            // runtime worker for up to `FINAL_WAIT` would stall every other task
            // on it — including the connections `close_socket` is about to tell
            // the session ended.
            final_status = tokio::task::spawn_blocking(move || wait.wait(feed::FINAL_WAIT))
                .await
                .unwrap_or(crate::notify::FinalWriteStatus::Failed);
        }
        // 4–5. Tell subscribers, close, unlink — before any banner claims the
        // session's end (B5).
        self.close_socket().await;
        // 6. Reconcile the drained snapshot and, only when the final write
        // persisted, post it (R9, B5).
        self.finish_notifier(snapshot, final_status).await;
        #[cfg(test)]
        if let Some(observer) = lock(&self.observer).as_ref() {
            observer(Observation::Finished);
        }
    }

    /// Close the notification driver: a final post when the record persisted, then
    /// `quit`, bounded by the driver's own teardown budget (B5).
    ///
    /// The slot is emptied first, so a second teardown (or `Drop`) has nothing left
    /// to close and no `MutexGuard` is held across the await.
    async fn finish_notifier(
        &self,
        snapshot: crate::refusal::SessionSnapshot,
        status: crate::notify::FinalWriteStatus,
    ) {
        let notifier = lock(&self.notifier).take();
        if let Some(mut notifier) = notifier {
            notifier.finish(snapshot, status).await;
        }
    }

    /// One non-following read from `cursor` to the end of the runtime's file.
    ///
    /// Best effort: a drain that fails leaves the entries already ingested, which
    /// is the same outcome as a runtime that never flushed.
    async fn drain(&self, live: &Arc<LiveRefusals>, cursor: Option<microsandbox::logs::LogCursor>) {
        let Some(open) = lock(&self.open).clone() else {
            return;
        };
        // The deadline covers the `open` as well as the reads: an `open` that
        // never returns used to sit in front of the deadline, not inside it.
        let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
        let Ok(Ok(mut stream)) =
            tokio::time::timeout_at(deadline, open(feed::drain_options(cursor))).await
        else {
            return;
        };
        // A drain must terminate: the stream was opened without `follow`, so it
        // ends at EOF. The bound is for a runtime whose file never closes.
        let mut dirty = false;
        let mut cursor = None;
        loop {
            let next = tokio::time::timeout_at(deadline, stream.next()).await;
            match next {
                // The drain is the last chance to see these records, so the hint
                // fires here too — a refusal the operator never saw live is still
                // a refusal they should be told to look at. It is the session's
                // one `Hint`, so a refusal the follower already reported cannot
                // print a second line (AC7).
                Ok(Some(Ok(entry))) => {
                    feed::accept(entry, live, &self.hint, &mut dirty, &mut cursor)
                }
                Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
            }
        }
    }

    async fn close_socket(&self) {
        let running = lock(&self.running).take();
        if let Some(running) = running {
            let Running { stop, task, socket } = running;
            let _ = stop.send(true);
            let _ = tokio::time::timeout(CONNECTION_GRACE + EXCHANGE_TIMEOUT, task).await;
            // The guard stays alive across the join and unlinks only after it.
            drop(socket);
        }
    }
}

/// The one peer check: this process's own uid, and nothing else.
fn peer_is_allowed(peer_uid: u32, euid: u32) -> bool {
    peer_uid == euid
}

/// Owns one socket pathname and unlinks it best-effort on drop.
///
/// Armed only after our own `bind(2)` succeeds, so a colliding `AddrInUse` name
/// belonging to another process is never touched.
struct SocketPath(PathBuf);

impl SocketPath {
    fn new(path: PathBuf) -> Self {
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn set_path(&mut self, path: PathBuf) {
        self.0 = path;
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A socket bound but not yet announced: the hidden name, and the name it will
/// be renamed to.
///
/// Bound under `<sid>.sock.tmp`, listened, chmodded and *then* renamed, so the
/// visible name never exists in a not-listening state. The rename is also what
/// lets the mode be set before anything can connect. `Hidden` has no `Drop` impl
/// so its listener and movable `SocketPath` guard can move into `PublishedSocket`.
struct Hidden {
    listener: UnixListener,
    tmp: SocketPath,
    visible: PathBuf,
}

/// A published listening socket with its pathname guard, ready to be moved into
/// [`Running`].
struct PublishedSocket {
    listener: UnixListener,
    path: SocketPath,
}

impl PublishedSocket {
    fn into_running(
        self,
        live: Arc<LiveRefusals>,
        allowances: Arc<crate::allowances::LiveAllowances>,
        narrowing: Arc<crate::effective_egress::EgressNarrowing>,
    ) -> Running {
        let Self { listener, path } = self;
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(serve(listener, live, allowances, narrowing, receiver));
        Running {
            stop,
            task,
            socket: path,
        }
    }
}

/// Create the Unix stream socket with close-on-exec and nonblocking set. Linux
/// and Android use atomic creation flags; other Unix platforms fall back to
/// `fcntl` and both paths verify the final flags.
fn create_unix_stream_fd() -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::net::{AddressFamily, SocketType};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use rustix::net::{SocketFlags, socket_with};
        socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(std::io::Error::from)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        use rustix::io::{FdFlags, fcntl_setfd};
        let fd = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
            .map_err(std::io::Error::from)?;
        fcntl_setfd(&fd, FdFlags::CLOEXEC).map_err(std::io::Error::from)?;
        let flags = fcntl_getfl(&fd).map_err(std::io::Error::from)?;
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK).map_err(std::io::Error::from)?;
        Ok(fd)
    }
}

/// Fail rather than proceed with a socket missing either flag Tokio and the
/// launcher rely on.
fn verify_socket_flags(fd: impl std::os::fd::AsFd) -> std::io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl};
    use rustix::io::{FdFlags, fcntl_getfd};
    let describe = fcntl_getfd(&fd).map_err(std::io::Error::from)?;
    if !describe.contains(FdFlags::CLOEXEC) {
        return Err(std::io::Error::other(
            "session control socket is missing close-on-exec",
        ));
    }
    let status = fcntl_getfl(&fd).map_err(std::io::Error::from)?;
    if !status.contains(OFlags::NONBLOCK) {
        return Err(std::io::Error::other(
            "session control socket is missing nonblocking mode",
        ));
    }
    Ok(())
}

impl Hidden {
    /// The hidden name this session binds first.
    fn tmp_path(dir: &SessionsDir, id: &SessionId) -> PathBuf {
        dir.path().join(format!("{}.sock.tmp", id.as_str()))
    }

    /// Bind and listen under the hidden name. Nothing can dial it under this name,
    /// and nothing can dial the visible name until [`Self::publish`] runs.
    fn bind(dir: &SessionsDir, id: &SessionId) -> std::io::Result<Self> {
        Self::bind_staged(
            dir,
            id,
            #[cfg(test)]
            None,
        )
    }

    fn bind_staged(
        dir: &SessionsDir,
        id: &SessionId,
        #[cfg(test)] post_bind_fault: Option<std::io::Error>,
    ) -> std::io::Result<Self> {
        use rustix::net::{SocketAddrUnix, bind, listen};
        let tmp_path = Self::tmp_path(dir, id);
        let address = SocketAddrUnix::new(&tmp_path).map_err(std::io::Error::from)?;
        let fd = create_unix_stream_fd()?;
        verify_socket_flags(&fd)?;
        bind(&fd, &address).map_err(std::io::Error::from)?;
        // Armed immediately after our own bind succeeds: any later failure drops
        // this guard and unlinks only the hidden name this process created.
        let tmp = SocketPath::new(tmp_path);
        #[cfg(test)]
        if let Some(error) = post_bind_fault {
            return Err(error);
        }
        // Same backlog the standard library and Mio use for this platform.
        let backlog = if cfg!(any(
            target_os = "windows",
            target_os = "redox",
            target_os = "espidf",
            target_os = "horizon"
        )) {
            128
        } else if cfg!(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_vendor = "apple"
        )) {
            -1
        } else {
            libc::SOMAXCONN
        };
        listen(&fd, backlog).map_err(std::io::Error::from)?;
        let std_listener = std::os::unix::net::UnixListener::from(fd);
        verify_socket_flags(&std_listener)?;
        let listener = UnixListener::from_std(std_listener)?;
        verify_socket_flags(&listener)?;
        Ok(Self {
            listener,
            tmp,
            visible: dir.socket_path(id),
        })
    }

    /// Mode 0600, then rename into place. Both happen while the socket is already
    /// listening, so a client that sees the name can connect.
    fn publish(self) -> Result<PublishedSocket> {
        use std::os::unix::fs::PermissionsExt as _;
        let Self {
            listener,
            mut tmp,
            visible,
        } = self;
        let result = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting the mode of {}", crate::one_line::path(tmp.path())))
            .and_then(|()| {
                std::fs::rename(tmp.path(), &visible).with_context(|| {
                    format!(
                        "moving {} to {}",
                        crate::one_line::path(tmp.path()),
                        crate::one_line::path(&visible)
                    )
                })
            });
        match result {
            Ok(()) => {
                tmp.set_path(visible);
                Ok(PublishedSocket {
                    listener,
                    path: tmp,
                })
            }
            // The armed guard still owns the hidden tmp and unlinks it on drop;
            // the visible path was never created by this process.
            Err(error) => Err(error),
        }
    }
}

impl Drop for LiveSession {
    /// Nonblocking: a launch that errors before `create`, or a non-direct
    /// `live_launch_result` failure, never reaches a teardown, so the follower and
    /// the socket are released here instead. The armed `SocketPath` guard unlinks
    /// the socket; the notify task is never awaited.
    ///
    /// What is still here decides what runs, not the `finished` flag: a `finish`
    /// that was cancelled part-way has already set the flag and left the socket
    /// bound, and returning early on the flag leaked it for the rest of the
    /// process's life. The slots are taken out by `finish` as it uses them, so a
    /// completed `finish` leaves nothing for this to repeat.
    ///
    /// One thing this path deliberately cannot do: close the mutation gate or
    /// settle a pending boot queue, because that needs the operation lock and
    /// `Drop` may not await (F1). It still marks attachment abandonment terminal
    /// without taking `op_lock`, so no new session-local mutation or updater
    /// installation is admitted after the owner is gone. It is the fallback for
    /// a launch that never reached a teardown; its final refusal-log post is
    /// unawaited and best effort, unlike `finish`'s bounded awaited persistence wait.
    fn drop(&mut self) {
        self.finished.store(true, Ordering::SeqCst);
        self.abandon_attachment();
        if let Some(live) = &self.live {
            live.close_mutations();
        }
        if let (Some(live), Some(persister)) = (&self.live, &self.persister) {
            // The final record, so a launch that never reaches a teardown still
            // leaves one that says the session ended. Not waited for: `Drop` may
            // not block, and a `finish` that already wrote it makes this a no-op.
            // The job outlives this line: `Persister`'s own `Drop` keeps a
            // pending final, so the detached writer can still write it (#572).
            // Best effort, not a guarantee: the record lands only if that thread
            // exists (a failed spawn is silent), is scheduled before the process
            // exits, and its write succeeds. Nothing here waits for any of it.
            drop(persister.post_final(live.ended(feed::now_ms())));
        }
        if let Some(following) = lock(&self.following).take() {
            let _ = following.stop.send(true);
        }
        if let Some(running) = lock(&self.running).take() {
            let Running { stop, task, socket } = running;
            let _ = stop.send(true);
            // The accept loop exits when it observes the stop, but nothing here
            // can await it: the guard unlinks now, so a launch that errors early
            // leaves no socket behind for the next `access` to dial. Unlinking a
            // bound socket is safe — the listener keeps working, and a *new* dial
            // gets ENOENT, which is what a session that is gone should answer.
            drop(socket);
            drop(task);
        }
        // The driver's own `Drop` sends its non-blocking stop, in a task, because
        // nothing here may block (F3). Taking the slot first makes the close begin
        // here rather than in field drop order.
        drop(lock(&self.notifier).take());
    }
}

// -- protocol --------------------------------------------------------------

/// The lenient version probe: `{"v":n}` and nothing else examined.
///
/// Decoded **before** the strict request so a client asking for a version this
/// build does not speak — with any extra fields a later version added — is told
/// `unsupported-version` and the versions that would work, rather than
/// `bad-request` (m1).
#[derive(Debug, Deserialize)]
struct VersionProbe {
    v: u32,
}

/// One request line. Strict: an unknown field is a client this build cannot
/// answer, which is exactly what `deny_unknown_fields` says.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    v: u32,
    op: String,
    /// `grant`/`revoke`: the allowance spelling. The CLI resolves `<ID>` to this
    /// before sending, so a refusal it cannot grant never reaches the socket.
    /// A `grant` that names none is refused.
    #[serde(default)]
    destination: Option<String>,
    /// `grant`: `session` (default) or `project`. `revoke`: `session`,
    /// `project`, or `all` (default).
    #[serde(default)]
    scope: Option<String>,
}

/// One `v: 4` `ignores` request (#904 PR 1).
///
/// A private shape rather than another optional field on [`Request`]: the cursor
/// is the row's own business, and relaxing the shared decoder would let an older
/// operation carry fields this build never agreed to read.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageRequest {
    v: u32,
    op: String,
    /// The last canonical name of the previous page, exclusive.
    #[serde(default)]
    after: Option<String>,
}

/// A `v: 5` session ignore request (#916). Strict: a malformed line is
/// `bad-request` rather than a relaxed shared decode.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IgnoreRequest {
    v: u32,
    op: String,
    id: String,
    destination: String,
    record_id: String,
}

/// A `v: 5` session unignore request (#916).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnignoreRequest {
    v: u32,
    op: String,
    destination: String,
    record_id: String,
}

/// The lenient `op` peek that routes a `v: 4`/`v: 5` line before [`Request`]
/// sees it.
#[derive(Debug, Deserialize)]
struct OpProbe {
    op: String,
}

/// One reply line. `v` is on every variant so a client can refuse a newer
/// server's reply instead of guessing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "kebab-case")]
pub(crate) enum Reply {
    /// A `list` answer: the whole session, then the server closes.
    Session { v: u32, session: SessionSnapshot },
    /// The `subscribe` handoff: the snapshot the subscription starts from.
    Snapshot { v: u32, session: SessionSnapshot },
    /// One absolute change since the client's last `rev`.
    Update { v: u32, update: Update },
    /// The session ended; the server then closes.
    Ended { v: u32 },
    /// A `grant` answer (`v: 2`).
    Grant {
        v: u32,
        result: crate::allowances::GrantResult,
    },
    /// A `revoke` answer (`v: 2`).
    Revoke {
        v: u32,
        result: crate::allowances::RevokeResult,
    },
    /// An `allowances` answer (`v: 2`): this session's active allowances.
    Allowances {
        v: u32,
        allowances: crate::allowances::SessionAllowancesSnapshot,
    },
    /// An `egress` answer (`v: 3`): this session's effective egress.
    Egress {
        v: u32,
        egress: crate::effective_egress::EffectiveEgress,
    },
    /// An `ignores` answer (`v: 4` tool-only or `v: 5` with session sources).
    Ignores {
        v: u32,
        page: crate::ignores::IgnorePage,
    },
    /// A `v: 5` session ignore answer.
    Ignore {
        v: u32,
        result: crate::ignores::SessionIgnoreResult,
    },
    /// A `v: 5` session unignore answer.
    Unignore {
        v: u32,
        result: crate::ignores::SessionUnignoreResult,
    },
    /// A request this server cannot answer.
    Error {
        v: u32,
        code: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        supported: Option<Vec<u32>>,
    },
}

impl Reply {
    fn encode(&self) -> Vec<u8> {
        let mut line = serde_json::to_vec(self).unwrap_or_else(|_| b"{}".to_vec());
        line.push(b'\n');
        line
    }

    /// What this reply is, for the one message that says it was not the reply
    /// that was asked for.
    ///
    /// Never its contents: the peer chooses them, and a well-formed `allowances`
    /// answer to a `list` used to arrive as every entry it held (#649). An
    /// `error` reply's `code` is the one peer field worth reporting — it says why
    /// the request was refused — so it is bounded like serde's own message.
    fn kind(&self) -> String {
        match self {
            Reply::Session { .. } => "a session reply".to_owned(),
            Reply::Snapshot { .. } => "a snapshot reply".to_owned(),
            Reply::Update { .. } => "an update reply".to_owned(),
            Reply::Ended { .. } => "an ended reply".to_owned(),
            Reply::Grant { .. } => "a grant reply".to_owned(),
            Reply::Revoke { .. } => "a revoke reply".to_owned(),
            Reply::Allowances { .. } => "an allowances reply".to_owned(),
            Reply::Egress { .. } => "an egress reply".to_owned(),
            Reply::Ignores { .. } => "an ignores reply".to_owned(),
            Reply::Ignore { .. } => "an ignore reply".to_owned(),
            Reply::Unignore { .. } => "an unignore reply".to_owned(),
            Reply::Error { code, .. } => {
                format!("an error reply (code {})", truncated(code, MAX_CAUSE_BYTES))
            }
        }
    }
}

fn error(code: &str) -> Reply {
    Reply::Error {
        v: PROTOCOL_VERSION,
        code: code.to_owned(),
        supported: None,
    }
}

/// Serve `list` and `subscribe` until `stop` is set.
///
/// Connections run in a `JoinSet` off the accept loop, so one client that stops
/// reading cannot stop the next client from connecting.
async fn serve(
    listener: UnixListener,
    live: Arc<LiveRefusals>,
    allowances: Arc<crate::allowances::LiveAllowances>,
    narrowing: Arc<crate::effective_egress::EgressNarrowing>,
    mut stop: watch::Receiver<bool>,
) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let subscribers = Arc::new(Semaphore::new(MAX_SUBSCRIBERS));
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    // A failed accept on a listening socket is transient (EMFILE,
                    // a client that vanished). Keep serving.
                    continue;
                };
                let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                    // Every slot is busy. Refusing is what keeps a monitoring
                    // tool from starving `access`; the client sees EOF.
                    continue;
                };
                let live = Arc::clone(&live);
                let allowances = Arc::clone(&allowances);
                let narrowing = Arc::clone(&narrowing);
                let subscribers = Arc::clone(&subscribers);
                // The session's stop signal reaches the connection, so a
                // subscriber waiting in `updates.recv()` learns the session ended
                // instead of only being aborted. Nothing closes the broadcast
                // channel: `LiveState` holds the sender and every connection holds
                // an `Arc` to it, so `RecvError::Closed` can never fire.
                let stop = stop.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    handle_connection(stream, live, allowances, narrowing, subscribers, stop).await;
                });
            }
            // Reap finished connections so the set does not grow forever.
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    drop(listener);
    let deadline = tokio::time::Instant::now() + CONNECTION_GRACE;
    while !tasks.is_empty() {
        if tokio::time::timeout_at(deadline, tasks.join_next())
            .await
            .is_err()
        {
            tasks.abort_all();
            break;
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    live: Arc<LiveRefusals>,
    allowances: Arc<crate::allowances::LiveAllowances>,
    narrowing: Arc<crate::effective_egress::EgressNarrowing>,
    subscribers: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
) {
    // The peer must be this user. A socket in a 0700 directory is already
    // unreachable by another user; this is the check the kernel can make, not a
    // promise about the filesystem's mode.
    let Ok(credentials) = stream.peer_cred() else {
        return;
    };
    if !peer_is_allowed(credentials.uid(), crate::host_paths::current_euid()) {
        return;
    }
    let mut reader = BufReader::new(stream);
    let mut request = Vec::new();
    let read = tokio::time::timeout(EXCHANGE_TIMEOUT, async {
        let mut limited = (&mut reader).take(MAX_REQUEST_BYTES as u64 + 1);
        limited.read_until(b'\n', &mut request).await
    })
    .await;
    if !matches!(read, Ok(Ok(_))) {
        return;
    }
    let mut writer = reader.into_inner();
    if request.len() > MAX_REQUEST_BYTES {
        let _ = write_reply(&mut writer, &error("bad-request")).await;
        return;
    }
    // Version first, leniently: an unknown version with extra fields is still an
    // unsupported version, never a malformed request (m1, AC10).
    let Ok(probe) = serde_json::from_slice::<VersionProbe>(&request) else {
        let _ = write_reply(&mut writer, &error("bad-request")).await;
        return;
    };
    if !SUPPORTED_VERSIONS.contains(&probe.v) {
        let reply = Reply::Error {
            v: PROTOCOL_VERSION,
            code: "unsupported-version".to_owned(),
            supported: Some(SUPPORTED_VERSIONS.to_vec()),
        };
        let _ = write_reply(&mut writer, &reply).await;
        return;
    }
    let version = probe.v;
    // `ignores`, `ignore` and `unignore` have their own strict field sets and
    // are routed by a small `op` peek before the shared `Request` decoder.
    if let Ok(op_probe) = serde_json::from_slice::<OpProbe>(&request) {
        if (version == IGNORES_VERSION || version == SESSION_IGNORE_VERSION)
            && op_probe.op == "ignores"
        {
            serve_ignores(&mut writer, &live, version, &request).await;
            return;
        }
        if version == SESSION_IGNORE_VERSION && op_probe.op == "ignore" {
            serve_ignore(&mut writer, &live, &request).await;
            return;
        }
        if version == SESSION_IGNORE_VERSION && op_probe.op == "unignore" {
            serve_unignore(&mut writer, &live, &request).await;
            return;
        }
    }
    let Ok(request) = serde_json::from_slice::<Request>(&request) else {
        let _ = write_reply(&mut writer, &error("bad-request")).await;
        return;
    };
    if request.v != version {
        let _ = write_reply(&mut writer, &error("bad-request")).await;
        return;
    }
    match (version, request.op.as_str()) {
        (1..=5, "list") => {
            let reply = Reply::Session {
                v: version,
                session: live.snapshot(),
            };
            let _ = write_reply(&mut writer, &reply).await;
        }
        (1..=5, "subscribe") => {
            let Ok(_slot) = Arc::clone(&subscribers).try_acquire_owned() else {
                let _ = write_reply(&mut writer, &error("too-many-subscribers")).await;
                return;
            };
            subscribe_connection(&mut writer, &live, version, &mut stop).await;
        }
        // An operation is part of the version that introduced it and of every
        // later one, so `v: 1` cannot reach a `v: 2` operation, `v: 2` cannot
        // reach the `v: 3` one, `v: 3` cannot reach the `v: 4` one, and
        // `v: 1..=4` cannot reach the `v: 5` session-ignore operations.
        (1, "grant" | "revoke" | "allowances" | "egress")
        | (2, "egress")
        | (3, "ignores")
        | (1..=4, "ignore" | "unignore") => {
            let _ = write_reply(&mut writer, &error("bad-request")).await;
        }
        (2..=5, "grant" | "revoke" | "allowances") => {
            let reply = mutations::handle_request(version, &request, &allowances).await;
            let _ = write_reply(&mut writer, &reply).await;
        }
        (3..=5, "egress") => {
            // Computed per request from memory: session allowances are never
            // written down (ADR-0066).
            let reply = Reply::Egress {
                v: version,
                egress: allowances.effective_egress(narrowing.as_ref().clone()),
            };
            let _ = write_reply(&mut writer, &reply).await;
        }
        _ => {
            let _ = write_reply(&mut writer, &error("bad-request")).await;
        }
    }
}

/// Serve one `v: 4` `ignores` request: the page strictly after the cursor it
/// names, or `bad-request` for a cursor this build could not have returned.
async fn serve_ignores(stream: &mut UnixStream, live: &LiveRefusals, version: u32, raw: &[u8]) {
    let Ok(request) = serde_json::from_slice::<PageRequest>(raw) else {
        let _ = write_reply(stream, &error("bad-request")).await;
        return;
    };
    if request.v != version || request.op != "ignores" {
        let _ = write_reply(stream, &error("bad-request")).await;
        return;
    }
    // A cursor is either absent or the one canonical spelling of a name this
    // build could have returned; anything else names no continuation.
    let after = match request.after.as_deref() {
        None => None,
        Some(text) => match crate::ignores::IgnoredName::parse(text) {
            Ok(name) if name.as_str() == text => Some(name),
            _ => {
                let _ = write_reply(stream, &error("bad-request")).await;
                return;
            }
        },
    };
    // The page is copied under the ingest lock and encoded after it is released.
    let page = if version == SESSION_IGNORE_VERSION {
        live.ignore_page_v5(after.as_ref())
    } else {
        live.ignore_page(after.as_ref())
    };
    let _ = write_reply(stream, &Reply::Ignores { v: version, page }).await;
}

fn bad_request_v5() -> Reply {
    Reply::Error {
        v: SESSION_IGNORE_VERSION,
        code: "bad-request".to_owned(),
        supported: None,
    }
}

async fn serve_ignore(stream: &mut UnixStream, live: &LiveRefusals, raw: &[u8]) {
    let Ok(request) = serde_json::from_slice::<IgnoreRequest>(raw) else {
        let _ = write_reply(stream, &bad_request_v5()).await;
        return;
    };
    if request.v != SESSION_IGNORE_VERSION || request.op != "ignore" {
        let _ = write_reply(stream, &bad_request_v5()).await;
        return;
    }
    let Some(refusal_id) = crate::refusal::RefusalId::parse(&request.id) else {
        let _ = write_reply(stream, &bad_request_v5()).await;
        return;
    };
    let Some(record_id) = crate::ignores::RecordId::parse(&request.record_id) else {
        let _ = write_reply(stream, &bad_request_v5()).await;
        return;
    };
    let name = match crate::ignores::IgnoredName::parse(&request.destination) {
        Ok(name) if name.as_str() == request.destination => name,
        _ => {
            let _ = write_reply(stream, &bad_request_v5()).await;
            return;
        }
    };
    let result = live.apply_session_ignore(&name, &record_id, Some(refusal_id.as_str()));
    let _ = write_reply(
        stream,
        &Reply::Ignore {
            v: SESSION_IGNORE_VERSION,
            result,
        },
    )
    .await;
}

async fn serve_unignore(stream: &mut UnixStream, live: &LiveRefusals, raw: &[u8]) {
    let Ok(request) = serde_json::from_slice::<UnignoreRequest>(raw) else {
        let _ = write_reply(stream, &bad_request_v5()).await;
        return;
    };
    if request.v != SESSION_IGNORE_VERSION || request.op != "unignore" {
        let _ = write_reply(stream, &bad_request_v5()).await;
        return;
    }
    let Some(record_id) = crate::ignores::RecordId::parse(&request.record_id) else {
        let _ = write_reply(stream, &bad_request_v5()).await;
        return;
    };
    let name = match crate::ignores::IgnoredName::parse(&request.destination) {
        Ok(name) if name.as_str() == request.destination => name,
        _ => {
            let _ = write_reply(stream, &bad_request_v5()).await;
            return;
        }
    };
    let result = live.remove_session_ignore(&name, &record_id);
    let _ = write_reply(
        stream,
        &Reply::Unignore {
            v: SESSION_IGNORE_VERSION,
            result,
        },
    )
    .await;
}

async fn write_reply(stream: &mut UnixStream, reply: &Reply) -> std::io::Result<()> {
    let bytes = reply.encode();
    match tokio::time::timeout(EXCHANGE_TIMEOUT, async {
        stream.write_all(&bytes).await?;
        stream.flush().await
    })
    .await
    {
        Ok(result) => result,
        // A full socket buffer means the client stopped reading. Dropping the
        // connection is the only way a slow subscriber cannot slow the feed.
        Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

async fn subscribe_connection(
    stream: &mut UnixStream,
    live: &LiveRefusals,
    version: u32,
    stop: &mut watch::Receiver<bool>,
) {
    // The handoff: snapshot and subscription under one lock, so the client
    // receives everything after the snapshot exactly once.
    let (snapshot, mut updates) = live.subscribe();
    let ended = snapshot.ended_ms.is_some();
    if write_reply(
        stream,
        &Reply::Snapshot {
            v: version,
            session: snapshot,
        },
    )
    .await
    .is_err()
    {
        return;
    }
    if ended {
        let _ = write_reply(stream, &Reply::Ended { v: version }).await;
        return;
    }
    loop {
        // The ended reply is the point of subscribing: a client that waits for it
        // must be told, and a broadcast channel that is never closed cannot tell
        // it. The stop is the one signal the server owns.
        let received = tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    None
                } else {
                    continue;
                }
            }
            update = updates.recv() => Some(update),
        };
        let Some(received) = received else {
            let _ = write_reply(stream, &Reply::Ended { v: version }).await;
            return;
        };
        match received {
            Ok(update) => {
                let reply = Reply::Update { v: version, update };
                if write_reply(stream, &reply).await.is_err() {
                    return;
                }
            }
            // The subscriber fell behind the ring buffer. A fresh snapshot is the
            // only correct answer: it carries every counter, so nothing the client
            // missed stays wrong.
            Err(broadcast::error::RecvError::Lagged(_)) => {
                let (snapshot, fresh) = live.subscribe();
                updates = fresh;
                let ended = snapshot.ended_ms.is_some();
                if write_reply(
                    stream,
                    &Reply::Snapshot {
                        v: version,
                        session: snapshot,
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
                if ended {
                    let _ = write_reply(stream, &Reply::Ended { v: version }).await;
                    return;
                }
            }
            Err(broadcast::error::RecvError::Closed) => {
                let _ = write_reply(stream, &Reply::Ended { v: version }).await;
                return;
            }
        }
    }
}

// -- client ----------------------------------------------------------------

/// Subscribe to one session.
///
/// `agent-vm access` lists, it does not stream, so nothing in this release calls
/// this: it is the interface agent-vm#301's GUI is for, and the protocol tests
/// drive it so it cannot rot.
#[allow(dead_code)]
pub(crate) async fn subscribe(path: &Path) -> Result<impl futures::Stream<Item = Result<Reply>>> {
    let stream = UnixStream::connect(path)
        .await
        .with_context(|| format!("connecting to {}", crate::one_line::path(path)))?;
    let mut writer = stream;
    writer
        .write_all(format!("{{\"v\":{CLIENT_READ_VERSION},\"op\":\"subscribe\"}}\n").as_bytes())
        .await
        .context("sending the subscribe request")?;
    writer
        .flush()
        .await
        .context("sending the subscribe request")?;
    let lines = BufReader::new(writer);
    let path = path.to_path_buf();
    // `Some` while the stream can still be read, `None` after a framing error:
    // the reader keeps the bytes of a rejected line that it did not consume, so
    // a caller that continued could be handed a *suffix* of that line as if it
    // were the next reply — stream state no launcher ever sent. Ending here is
    // also why the rejected line is not discarded: discarding would read to the
    // next newline, and a hostile peer could stream forever.
    Ok(futures::stream::unfold(
        Some((path, lines)),
        |state| async move {
            let (path, mut lines) = state?;
            match read_reply_line(&path, &mut lines).await {
                Ok(Some(line)) => Some((parse_reply(&path, &line), Some((path, lines)))),
                Ok(None) => None,
                Err(error) => Some((Err(error), None)),
            }
        },
    ))
}

/// Read one `\n`-terminated reply line, stopping at [`MAX_REPLY_BYTES`].
///
/// `read_line` grows its buffer to whatever the peer sends; this reads the same
/// line through `fill_buf`, which cannot. `Read::take` is the other bound, but a
/// `Take` around the socket counts across every reply of a subscription rather
/// than one, so the bound lives here instead: a line that would grow past it is
/// refused, and the bytes it did not take stay in the reader, so a subscription's
/// next reply is still its next reply. `Ok(None)` is the peer closing without a
/// reply; an `Err` is a line this build will not finish reading, and the caller
/// must not read past it (see [`subscribe`]).
async fn read_reply_line(
    path: &Path,
    reader: &mut (impl AsyncBufRead + Unpin),
) -> Result<Option<String>> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .with_context(|| format!("reading {}'s answer", crate::one_line::path(path)))?;
        if available.is_empty() {
            break;
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let end = newline.map_or(available.len(), |index| index + 1);
        if line.len() + end > MAX_REPLY_BYTES {
            return Err(anyhow::anyhow!(
                "{} answered with a reply larger than {MAX_REPLY_BYTES} bytes, which this agent-vm does not read; its content is not shown",
                crate::one_line::path(path)
            ));
        }
        line.extend_from_slice(&available[..end]);
        reader.consume(end);
        if newline.is_some() {
            break;
        }
    }
    if line.is_empty() {
        return Ok(None);
    }
    String::from_utf8(line)
        .map(Some)
        .with_context(|| format!("reading {}'s answer", crate::one_line::path(path)))
}

/// The reply, or why this build cannot read one.
///
/// The line itself is **not** quoted: `access` prints this as one line. What is
/// left of it is serde's own message, and that message is quoted **bounded** —
/// serde echoes the offending token verbatim (an unknown `reply` tag arrives as
/// `unknown variant \`<tag>\``), so a peer chooses how long the cause is. The
/// terminal escape expands every non-ASCII byte fourfold on top of that, which
/// is how a reply just under [`MAX_REPLY_BYTES`] once became megabytes of
/// stderr.
fn parse_reply(path: &Path, line: &str) -> Result<Reply> {
    serde_json::from_str(line).map_err(|error| {
        anyhow::anyhow!(
            "{} its launcher answered in a form this agent-vm cannot read ({})",
            crate::one_line::path(path),
            truncated(&error.to_string(), MAX_CAUSE_BYTES)
        )
    })
}

/// The most bytes of a cause this build echoes.
///
/// A peer's own bytes reach the terminal in two places, and this is the whole
/// budget for each: serde's message from [`parse_reply`], and an `error` reply's
/// `code` in [`Reply::kind`]. At most 203 bytes (200 plus `...`) leave here, and
/// the terminal escape's fourfold expansion makes that 812 at the sink.
const MAX_CAUSE_BYTES: usize = 200;

/// The first `budget` bytes of `text`, cut on a char boundary and marked with
/// `...` when anything was dropped.
fn truncated(text: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_owned();
    }
    let mut end = budget;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// One reply, read under `timeout`.
async fn read_answer(
    path: &Path,
    reader: &mut (impl AsyncBufRead + Unpin),
    timeout: Duration,
) -> Result<String> {
    let reply = tokio::time::timeout(timeout, read_reply_line(path, reader))
        .await
        .map_err(|_| anyhow::anyhow!("{} did not answer in time", crate::one_line::path(path)))??;
    reply.ok_or_else(|| anyhow::anyhow!("{} closed without answering", crate::one_line::path(path)))
}

/// Ask one session for its snapshot, keeping the reply's version.
///
/// `discover`'s strict mode needs the version: a `v: 1` `list` answer is the only
/// shape it accepts, and a peer that answers at another version has not described
/// the socket it is listening on. The legacy [`list`] still discards it, because
/// every client that predates `ignores` did.
async fn list_reply(path: &Path) -> Result<(u32, SessionSnapshot)> {
    let stream = tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path))
        .await
        .map_err(|_| {
            anyhow::anyhow!("connecting to {} timed out", crate::one_line::path(path))
        })??;
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(format!("{{\"v\":{CLIENT_READ_VERSION},\"op\":\"list\"}}\n").as_bytes())
        .await
        .context("sending the list request")?;
    let line = read_answer(path, &mut reader, EXCHANGE_TIMEOUT).await?;
    match parse_reply(path, &line)? {
        Reply::Session { v, session } => Ok((v, session)),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of a session",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// Ask one session for its snapshot.
async fn list(path: &Path) -> Result<SessionSnapshot> {
    list_reply(path).await.map(|(_, session)| session)
}

/// Send one request and read its one reply.
///
/// The deadline is [`MUTATION_TIMEOUT`] for a mutation and [`EXCHANGE_TIMEOUT`]
/// for a read: a mutation that times out on the client while the runtime is still
/// going to commit would leave the CLI's story and the sandbox's policy disagreeing
/// (Ruling 4, M3).
async fn exchange(path: &Path, request: serde_json::Value, timeout: Duration) -> Result<Reply> {
    let stream = tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path))
        .await
        .map_err(|_| {
            anyhow::anyhow!("connecting to {} timed out", crate::one_line::path(path))
        })??;
    let mut line = serde_json::to_vec(&request).context("encoding the request")?;
    line.push(b'\n');
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(&line)
        .await
        .context("sending the request")?;
    let answer = read_answer(path, &mut reader, timeout).await?;
    parse_reply(path, &answer)
}

/// What a session answered to `egress`.
pub(crate) enum EgressAnswer {
    Egress(crate::effective_egress::EffectiveEgress),
    /// The launcher speaks no `v: 3`: it predates `access egress`.
    PredatesEgress,
    /// The launcher speaks no `v: 3`, and the highest version it does speak is
    /// above [`EGRESS_VERSION`]: it is newer than this agent-vm (#640).
    NewerLauncher,
}

/// Whether an `unsupported-version` reply's `supported` list peaks above this
/// build's [`EGRESS_VERSION`].
///
/// The rule is the maximum alone: `supported.iter().max() > EGRESS_VERSION`. A
/// list like `[1, 4]` is newer by that rule, because this build cannot speak the
/// v4 the launcher is offering. A missing or empty list is the pre-v3 shape — a
/// launcher that answered before it sent `supported` — so neither is read as
/// newer.
fn speaks_past_egress_version(supported: Option<&[u32]>) -> bool {
    supported
        .and_then(|versions| versions.iter().copied().max())
        .is_some_and(|highest| highest > EGRESS_VERSION)
}

/// Ask one session for its effective egress, one line, without interpreting it.
///
/// Factored so `access ignores` can require an exact `v: 3` answer without
/// changing what `access egress` accepts: the older client keeps its own
/// compatibility rules, and this function makes no promise about them.
async fn egress_reply(path: &Path) -> Result<Reply> {
    let request = serde_json::json!({"v": EGRESS_VERSION, "op": "egress"});
    exchange(path, request, EXCHANGE_TIMEOUT).await
}

/// Ask one session for its effective egress.
pub(crate) async fn egress(path: &Path) -> Result<EgressAnswer> {
    match egress_reply(path).await? {
        Reply::Egress { egress, .. } => Ok(EgressAnswer::Egress(egress)),
        Reply::Error {
            code, supported, ..
        } if code == "unsupported-version" => {
            Ok(if speaks_past_egress_version(supported.as_deref()) {
                EgressAnswer::NewerLauncher
            } else {
                EgressAnswer::PredatesEgress
            })
        }
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of its effective egress",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// The coverage half of `access ignores`: an **exact** `v: 3` answer, or nothing
/// at all. A failure here loses coverage only — the adopted rows still stand.
pub(crate) async fn ignore_coverage(
    path: &Path,
) -> Result<crate::effective_egress::EffectiveEgress> {
    match egress_reply(path).await? {
        Reply::Egress { v, egress } if v == EGRESS_VERSION => Ok(egress),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of its effective egress",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// What a session answered to `ignores`.
#[derive(Debug)]
pub(crate) enum IgnoresAnswer {
    /// This build's page set, validated and complete.
    Adopted(Vec<crate::ignores::AdoptedIgnore>),
    /// The launcher speaks no `v: 4`: it predates `access ignores`.
    Older,
    /// Its highest version is above `v: 4`: it is newer than this agent-vm.
    Newer,
    /// It refused `v: 4` and did not say what it speaks: this build cannot tell
    /// which side is old, so it guesses neither.
    Unsupported,
}

/// The most pages one session may cost.
///
/// 256 × 512 names is an explicit **read budget** for a peer that always answers
/// `more`: exceeding it is an unavailable listing, never a truncated success. It
/// is not a launch limit — `MAX_IGNORES` bounds a declaration and nothing bounds
/// a fold.
const MAX_IGNORE_PAGES: usize = 256;

/// The whole read, continuation pages included, under one deadline.
const IGNORES_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Read every adopted ignore page of one session (#904 PR 1).
///
/// The rows are buffered until the set is complete, so a partial read never looks
/// like a shorter listing. A generation change discards the buffer and restarts
/// once inside the same budget; a second change, a repeated or out-of-order page
/// and an empty continuation all fail rather than return what happened to arrive.
pub(crate) async fn ignores(path: &Path, expected: &SessionId) -> Result<IgnoresAnswer> {
    let read = tokio::time::timeout(IGNORES_READ_TIMEOUT, ignores_pages(path, expected)).await;
    match read {
        Ok(answer) => answer,
        Err(_) => bail!(
            "{} did not finish its ignores listing in time",
            crate::one_line::path(path)
        ),
    }
}

async fn ignores_pages(path: &Path, expected: &SessionId) -> Result<IgnoresAnswer> {
    // One budget for the whole session, counted across a restart as well: a
    // generation change buys a reread of the same set, not a second allowance.
    let mut version = SESSION_IGNORE_VERSION;
    let mut pages = 0usize;
    let mut restarted = false;
    'attempt: loop {
        let mut rows: Vec<crate::ignores::AdoptedIgnore> = Vec::new();
        let mut after: Option<crate::ignores::IgnoredName> = None;
        let mut generation: Option<u64> = None;
        let mut capabilities: Option<Vec<String>> = None;
        loop {
            if pages == MAX_IGNORE_PAGES {
                bail!(
                    "{} returned more ignore pages than this agent-vm reads",
                    crate::one_line::path(path)
                );
            }
            pages += 1;
            // The cursor is the last canonical name of the previous page, and it
            // is the server's only instruction for where to continue.
            let mut request = serde_json::json!({"v": version, "op": "ignores"});
            if let Some(cursor) = &after {
                request["after"] = serde_json::Value::String(cursor.as_str().to_owned());
            }
            let reply = exchange(path, request, EXCHANGE_TIMEOUT).await?;
            let page = match reply {
                Reply::Ignores { v, page } if v == version => page,
                Reply::Error {
                    code, supported, ..
                } if code == "unsupported-version" => {
                    let answer = unsupported_answer(supported.as_deref(), version);
                    if matches!(answer, IgnoresAnswer::Older) && version == SESSION_IGNORE_VERSION {
                        version = IGNORES_VERSION;
                        pages = 0;
                        restarted = false;
                        continue 'attempt;
                    }
                    return Ok(answer);
                }
                other => {
                    return Err(anyhow::anyhow!(
                        "{} answered {} instead of its ignored destinations",
                        crate::one_line::path(path),
                        other.kind()
                    ));
                }
            };
            // Every page must describe the same immutable set. A change discards
            // what was buffered and reads again from the start; it never splices
            // two generations together.
            match (generation, capabilities.as_ref()) {
                (None, None) => {
                    generation = Some(page.generation);
                    capabilities = Some(page.capabilities.clone());
                }
                (Some(seen), Some(seen_capabilities))
                    if seen == page.generation && seen_capabilities == &page.capabilities => {}
                _ => {
                    if restarted {
                        bail!(
                            "{} kept changing its ignores while they were read",
                            crate::one_line::path(path)
                        );
                    }
                    if pages == MAX_IGNORE_PAGES {
                        // The change arrived on the last page this build reads,
                        // so the budget, not indifference, is what stops the
                        // reread. Saying "too many pages" here would name the
                        // wrong cause.
                        bail!(
                            "{} changed its ignores on the last page this agent-vm reads",
                            crate::one_line::path(path)
                        );
                    }
                    restarted = true;
                    continue 'attempt;
                }
            }
            let (mut page_rows, more) = page.checked(expected, after.as_ref(), version)?;
            if page_rows.is_empty() && after.is_some() {
                bail!(
                    "{} returned an empty ignores continuation",
                    crate::one_line::path(path)
                );
            }
            if let Some(last) = page_rows.last() {
                after = Some(last.name().clone());
            }
            rows.append(&mut page_rows);
            if !more {
                return Ok(IgnoresAnswer::Adopted(rows));
            }
        }
    }
}

/// Classify an `unsupported-version` answer by the versions it advertised.
///
/// A maximum below `v: 4` is an older launcher; above, a newer one. A missing or
/// empty list says nothing, and a list that **contains** `v: 4` while refusing it
/// contradicts itself: that launcher is neither older nor newer, and telling the
/// reader to upgrade or relaunch would be a guess. So the contradiction is checked
/// first, by membership, not by maximum — `[1, 2, 3, 4, 5]` answers
/// `unsupported-version` too.
fn unsupported_answer(supported: Option<&[u32]>, target: u32) -> IgnoresAnswer {
    let Some(versions) = supported else {
        return IgnoresAnswer::Unsupported;
    };
    if versions.contains(&target) {
        return IgnoresAnswer::Unsupported;
    }
    match versions.iter().copied().max() {
        Some(highest) if highest < target => IgnoresAnswer::Older,
        Some(highest) if highest > target => IgnoresAnswer::Newer,
        _ => IgnoresAnswer::Unsupported,
    }
}

/// Client classification for one v5 session ignore mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MutationAnswer<T> {
    Reached(T),
    Older,
    Newer,
    Unsupported,
    Unreachable,
    Unknown,
}

pub(crate) type SessionIgnoreAnswer = MutationAnswer<crate::ignores::SessionIgnoreResult>;
pub(crate) type SessionUnignoreAnswer = MutationAnswer<crate::ignores::SessionUnignoreResult>;

enum MutationExchangeFailure {
    Connect,
    AfterWrite,
}

/// One mutation line: connect failure before any write is `Connect`; anything
/// after the connect (write, EOF, timeout, malformed/wrong reply) is
/// `AfterWrite`. Only a well-formed pre-apply error reply is definitive.
async fn mutation_exchange(
    path: &Path,
    request: serde_json::Value,
) -> Result<std::result::Result<Reply, MutationExchangeFailure>> {
    let stream = match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) | Err(_) => return Ok(Err(MutationExchangeFailure::Connect)),
    };
    let mut line = serde_json::to_vec(&request).context("encoding the request")?;
    line.push(b'\n');
    let mut reader = BufReader::new(stream);
    let outcome =
        tokio::time::timeout(MUTATION_TIMEOUT, async {
            reader.get_mut().write_all(&line).await.with_context(|| {
                format!("sending the request to {}", crate::one_line::path(path))
            })?;
            reader.get_mut().flush().await.with_context(|| {
                format!("sending the request to {}", crate::one_line::path(path))
            })?;
            read_reply_line(path, &mut reader).await
        })
        .await;
    let line = match outcome {
        Ok(Ok(Some(line))) => line,
        _ => return Ok(Err(MutationExchangeFailure::AfterWrite)),
    };
    match parse_reply(path, &line) {
        Ok(reply) => Ok(Ok(reply)),
        Err(_) => Ok(Err(MutationExchangeFailure::AfterWrite)),
    }
}

/// An `unsupported-version` reply carries the answering launcher's own
/// protocol version in `v`, so it is classified from `supported` regardless of
/// `v`. A `bad-request` is the v5 operation's rejection and needs `v: 5`.
fn classify_pre_apply_error(
    v: u32,
    code: &str,
    supported: Option<&[u32]>,
) -> Option<PreApplyClassification> {
    if code == "bad-request" {
        return (v == SESSION_IGNORE_VERSION).then_some(PreApplyClassification::Unsupported);
    }
    if code != "unsupported-version" {
        return None;
    }
    Some(
        match unsupported_answer(supported, SESSION_IGNORE_VERSION) {
            IgnoresAnswer::Older => PreApplyClassification::Older,
            IgnoresAnswer::Newer => PreApplyClassification::Newer,
            _ => PreApplyClassification::Unsupported,
        },
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreApplyClassification {
    Older,
    Newer,
    Unsupported,
}

async fn mutation_answer<T>(
    path: &Path,
    request: serde_json::Value,
    reached: impl FnOnce(Reply) -> Option<T>,
) -> Result<MutationAnswer<T>> {
    let reply = match mutation_exchange(path, request).await? {
        Ok(reply) => reply,
        Err(MutationExchangeFailure::Connect) => return Ok(MutationAnswer::Unreachable),
        Err(MutationExchangeFailure::AfterWrite) => return Ok(MutationAnswer::Unknown),
    };
    Ok(match reply {
        Reply::Error {
            v, code, supported, ..
        } => match classify_pre_apply_error(v, &code, supported.as_deref()) {
            Some(PreApplyClassification::Older) => MutationAnswer::Older,
            Some(PreApplyClassification::Newer) => MutationAnswer::Newer,
            Some(PreApplyClassification::Unsupported) => MutationAnswer::Unsupported,
            None => MutationAnswer::Unknown,
        },
        other => match reached(other) {
            Some(result) => MutationAnswer::Reached(result),
            None => MutationAnswer::Unknown,
        },
    })
}

pub(crate) async fn ignore_destination(
    path: &Path,
    row_id: &crate::refusal::RefusalId,
    name: &crate::ignores::IgnoredName,
    record_id: &crate::ignores::RecordId,
) -> Result<SessionIgnoreAnswer> {
    let request = serde_json::json!({
        "v": SESSION_IGNORE_VERSION,
        "op": "ignore",
        "id": row_id.as_str(),
        "destination": name.as_str(),
        "record_id": record_id.as_str(),
    });
    mutation_answer(path, request, |reply| match reply {
        Reply::Ignore { v, result } if v == SESSION_IGNORE_VERSION => Some(result),
        _ => None,
    })
    .await
}

pub(crate) async fn unignore_destination(
    path: &Path,
    name: &crate::ignores::IgnoredName,
    record_id: &crate::ignores::RecordId,
) -> Result<SessionUnignoreAnswer> {
    let request = serde_json::json!({
        "v": SESSION_IGNORE_VERSION,
        "op": "unignore",
        "destination": name.as_str(),
        "record_id": record_id.as_str(),
    });
    mutation_answer(path, request, |reply| match reply {
        Reply::Unignore { v, result } if v == SESSION_IGNORE_VERSION => Some(result),
        _ => None,
    })
    .await
}

// -- discovery -------------------------------------------------------------

/// What one observation said about the sessions **directory**.
///
/// Separate from the socket probes because the two fail independently: a
/// directory that vanished after it was opened is not an empty project, and a
/// project with no directory at all is not an incomplete scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectoryObservation {
    /// `SessionsDir::open` said the directory does not exist. Nothing was scanned.
    InitiallyAbsent,
    /// The whole listing was read.
    Enumerated,
    /// The listing could not be read at all.
    ReadFailed,
    /// At least one entry could not be read; the good ones were kept.
    Partial,
}

/// What one observation said about the refusal **log**.
///
/// `Vanished` is the case F1 names: something said the record was there and the
/// open found it gone. It is not initial absence, and it must never be reported as
/// a healthy empty log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogObservation {
    /// There is no sessions directory, so there is no log to read.
    NoDirectory,
    /// Both the stat and the open found nothing: this project has never written one.
    InitiallyAbsent,
    /// Read as the file it is.
    Readable,
    /// Observed and then lost during discovery.
    Vanished,
    /// Written by a newer build: read as far as this build can, never replaced.
    Newer,
    /// Not a log this build can use. Reported, never repaired.
    Damaged,
    /// A transient failure to open or read it.
    Unreadable,
}

/// Why one owned socket did not answer with a usable `v: 1` snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeIssue {
    /// The socket exists and nothing accepts on it: a session that ended without
    /// cleaning up, or one that is starting. Never treated as absence.
    Refused,
    /// It answered at a `list` version this build does not accept for discovery.
    WrongVersion,
    /// Its snapshot named a session other than the socket's own filename.
    WrongSession,
    /// Any other transport, framing or decode failure.
    Unavailable,
}

impl ProbeIssue {
    /// The one sentence `access ignores` prints, bounded and peer-independent.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Refused => "control socket refused connection",
            Self::WrongVersion => "wrong list reply version",
            Self::WrongSession => "list reply session does not match socket",
            Self::Unavailable => "control socket unavailable",
        }
    }
}

/// Everything `agent-vm access` can see: the sessions that answered, the ones the
/// log remembers, the ones that did not answer, and what went wrong on the way.
pub(crate) struct Discovery {
    pub(crate) live: Vec<SessionSnapshot>,
    pub(crate) logged: Vec<SessionSnapshot>,
    pub(crate) unresponsive: Vec<SessionId>,
    /// Each live session's active allowances, for the `access allowances` union.
    /// A session that cannot answer is in `unresponsive`, not here.
    pub(crate) live_allowances: Vec<(SessionId, crate::allowances::SessionAllowancesSnapshot)>,
    /// Every session the log has had to evict, ever. Read once, here, so a caller
    /// prints one number instead of re-reading the log it just read.
    pub(crate) evicted_sessions: u64,
    pub(crate) warnings: Vec<String>,
    /// What the directory scan saw. `Enumerated` outside `access ignores`, which
    /// is the only command that reads it.
    pub(crate) directory: DirectoryObservation,
    /// What the log read saw. `Readable` outside `access ignores`.
    pub(crate) log: LogObservation,
    /// Every owned socket that did not answer usably, per filename, in `access
    /// ignores`. Per-invocation only: nothing here is written anywhere. It stays
    /// empty for every other command, which keeps their `unresponsive` meaning
    /// unchanged.
    pub(crate) unresolved: Vec<(SessionId, ProbeIssue)>,
    /// An enumeration cause `run_in` has no warning for: a post-open
    /// disappearance or the first skipped entry. Escaped and bounded. `None` in
    /// the healthy case.
    pub(crate) directory_notice: Option<String>,
}

impl Discovery {
    /// A discovery of a project whose sessions directory is absent.
    pub(crate) fn absent() -> Self {
        Self {
            live: Vec::new(),
            logged: Vec::new(),
            unresponsive: Vec::new(),
            live_allowances: Vec::new(),
            evicted_sessions: 0,
            warnings: Vec::new(),
            directory: DirectoryObservation::InitiallyAbsent,
            log: LogObservation::NoDirectory,
            unresolved: Vec::new(),
            directory_notice: None,
        }
    }

    /// Whether anything observed could hide a running session.
    ///
    /// True for a partial or failed scan, a log that vanished, was written by a
    /// newer build, was damaged or could not be read, and for any socket that did
    /// not answer usably. A healthy directory and log is **not** a registry:
    /// [`Self::uncertain`] being false means only that this build saw nothing
    /// missing, never that every launcher is listed.
    pub(crate) fn uncertain(&self) -> bool {
        !matches!(
            self.directory,
            DirectoryObservation::Enumerated | DirectoryObservation::InitiallyAbsent
        ) || !matches!(
            self.log,
            LogObservation::Readable
                | LogObservation::InitiallyAbsent
                | LogObservation::NoDirectory
        ) || !self.unresolved.is_empty()
    }
}

/// Which discovery this call is doing.
///
/// `Legacy` preserves every wire call, acceptance rule, cleanup and output the
/// existing commands have. `Ignores` is the stricter observation `access ignores`
/// needs: a refused socket is never unlinked, a `v: 1` reply is validated against
/// its own filename before deduplication, and a log that vanished after it was
/// stat'ed is not a healthy empty one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiscoveryMode {
    Legacy,
    Ignores,
}

/// List the directory and ask every session that is still listening.
///
/// The directory listing is the whole discovery mechanism — no msb database, no
/// `pid_alive` (which always returns false on macOS). A socket that refuses a
/// connection is a session that ended without cleaning up, so it is removed and
/// reported as ended from the log.
///
/// Cost: two round trips per live session — the `v: 1` `list` and, for v2
/// sessions, the `allowances` answer — each bounded by `EXCHANGE_TIMEOUT`, and
/// the pairs run concurrently. A session that answers `list` and then stops
/// answering costs at most one more `EXCHANGE_TIMEOUT` on this command, and
/// nothing at all if it refuses the connection.
pub(crate) async fn discover(dir: &SessionsDir, now_ms: i64) -> Discovery {
    discover_with(dir, now_ms, DiscoveryMode::Legacy).await
}

/// The same observation, strict enough for `access ignores` (#904 F1, R1–R3).
///
/// Not a second scan: the one directory listing, the one `list` request per owned
/// socket and the one log read stay in [`discover_with`], so the two commands
/// cannot disagree about what exists.
pub(crate) async fn discover_ignores(dir: &SessionsDir, now_ms: i64) -> Discovery {
    discover_with(dir, now_ms, DiscoveryMode::Ignores).await
}

async fn discover_with(dir: &SessionsDir, _now_ms: i64, mode: DiscoveryMode) -> Discovery {
    let strict = mode == DiscoveryMode::Ignores;
    let mut warnings = Vec::new();
    let mut candidates: Vec<(PathBuf, SessionId)> = Vec::new();
    let mut directory = DirectoryObservation::Enumerated;
    let mut directory_notice: Option<String> = None;
    // Seen before the `.sock` filter: an entry that names the record is an
    // observation, and R3's second window is exactly "it was there a moment ago".
    let mut saw_record = false;
    match std::fs::read_dir(dir.path()) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        if strict {
                            // The good peers already collected are still used.
                            directory = DirectoryObservation::Partial;
                            directory_notice.get_or_insert_with(|| {
                                format!(
                                    "could not read an entry of {}: {error}",
                                    crate::one_line::path(dir.path())
                                )
                            });
                        }
                        // The legacy path skipped the same entries silently.
                        continue;
                    }
                };
                if entry.path() == dir.record() {
                    saw_record = true;
                }
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Some(stem) = name.strip_suffix(".sock") else {
                    continue;
                };
                let Some(id) = SessionId::parse(stem) else {
                    continue;
                };
                // Only a socket this user owns is even considered: a symlink or
                // another user's entry is never connected to and never removed.
                let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
                    if strict {
                        // A plausible socket that vanished between the listing and
                        // the stat. Not absence: the peer list may be short.
                        directory = DirectoryObservation::Partial;
                        directory_notice.get_or_insert_with(|| {
                            format!(
                                "could not examine an entry of {}",
                                crate::one_line::path(dir.path())
                            )
                        });
                    }
                    continue;
                };
                use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
                if !metadata.file_type().is_socket()
                    || metadata.uid() != crate::host_paths::current_euid()
                {
                    continue;
                }
                candidates.push((entry.path(), id));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // `SessionsDir::open` already said the directory existed, so this is a
            // post-open disappearance. Only the legacy path keeps treating it as
            // nothing to do.
            if strict {
                directory = DirectoryObservation::ReadFailed;
                directory_notice = Some(format!(
                    "could not read {}: {error}",
                    crate::one_line::path(dir.path())
                ));
            }
        }
        Err(error) => {
            if strict {
                directory = DirectoryObservation::ReadFailed;
                directory_notice = Some(format!(
                    "could not read {}: {error}",
                    crate::one_line::path(dir.path())
                ));
            } else {
                warnings.push(format!(
                    "could not read {}: {error}",
                    crate::one_line::path(dir.path())
                ));
            }
        }
    }
    // R3's second window, and the only seam that opens it without a sleep: the
    // record is removed here, after the listing has seen it and before the log is
    // stat'ed.
    #[cfg(test)]
    dir.run_before_record_stat();

    let mut live = Vec::new();
    let mut unresponsive = Vec::new();
    let mut live_allowances = Vec::new();
    let mut unresolved: Vec<(SessionId, ProbeIssue)> = Vec::new();
    if strict {
        // Concurrently, because one hung session must not delay the others by its
        // whole deadline. R2: the reply is validated against **its own socket's**
        // filename before it can join `live`, so `A` answering with `B`'s snapshot
        // can neither establish A nor establish B.
        let asked = candidates
            .iter()
            .map(|(path, id)| {
                let path = path.clone();
                let id = id.clone();
                async move {
                    let result = list_reply(&path).await;
                    (path, id, result)
                }
            })
            .collect::<Vec<_>>();
        for (_path, id, result) in futures::future::join_all(asked).await {
            match result {
                Ok((version, session)) => {
                    if version != CLIENT_READ_VERSION {
                        unresolved.push((id, ProbeIssue::WrongVersion));
                    } else if session.info.id != id {
                        // Discarded completely: never keyed by the claimed SID,
                        // never used as a reason to skip its own probe.
                        unresolved.push((id, ProbeIssue::WrongSession));
                    } else {
                        live.push(session);
                    }
                }
                Err(error) => {
                    // R1: a refused socket is retained as unresolved, never
                    // unlinked and never reinterpreted as absence.
                    unresolved.push((
                        id,
                        if is_refused(&error) {
                            ProbeIssue::Refused
                        } else {
                            ProbeIssue::Unavailable
                        },
                    ));
                }
            }
        }
        // Every unresolved filename SID, including the R2 failures, is a session
        // this build must not claim to have listed.
        unresponsive = resolved_unresponsive(&candidates, &unresolved);
    } else {
        // Concurrently, because one hung session must not delay the others by its
        // whole deadline.
        let asked = candidates
            .iter()
            .map(|(path, id)| {
                let path = path.clone();
                let id = id.clone();
                async move {
                    let result = list(&path).await;
                    (path, id, result)
                }
            })
            .collect::<Vec<_>>();
        for (path, id, result) in futures::future::join_all(asked).await {
            match result {
                Ok(session) => {
                    // A session that predates `v: 2` answers `unsupported-version`;
                    // that is not a failure to report, it just has no live view.
                    if let Ok(snapshot) = allowances(&path).await {
                        live_allowances.push((id.clone(), snapshot));
                    }
                    live.push(session);
                }
                Err(error) => {
                    // A refused connection is a stale socket: unlink it, and let
                    // the log speak for that session. A timeout is a session that
                    // is alive but busy; it is reported, not removed.
                    if is_refused(&error) {
                        let _ = std::fs::remove_file(&path);
                    } else {
                        unresponsive.push(id);
                    }
                }
            }
        }
    }

    // Every logged session is kept, including one whose socket was just stale:
    // that is exactly the `ended (unclean)` case, and dropping it here would hide
    // the record that says the session ran at all.
    //
    // A record this build cannot use is reported, not silently replaced: it is
    // the reader's only chance to tell "nothing was refused" from "the records are
    // gone", and the reading itself repairs nothing (ADR-0064).
    let mut log_observation = LogObservation::Readable;
    let (logged, evicted_sessions) = if strict {
        match dir.read_for_ignores() {
            Ok(ObservedLog::MissingAtStat) if !saw_record => {
                log_observation = LogObservation::InitiallyAbsent;
                (Vec::new(), 0)
            }
            Ok(ObservedLog::MissingAtStat) | Ok(ObservedLog::Vanished) => {
                log_observation = LogObservation::Vanished;
                warnings.push(format!(
                    "refusal log {} disappeared during discovery; socketless sessions may be \
                     missing",
                    crate::one_line::path(&dir.record())
                ));
                (Vec::new(), 0)
            }
            Ok(ObservedLog::Present(log)) => {
                if log.written_by_a_newer_version() {
                    log_observation = LogObservation::Newer;
                    warnings.push(newer_log_warning(dir));
                }
                if let Some(damage) = &log.damaged {
                    log_observation = LogObservation::Damaged;
                    warnings.push(damaged_log_warning(dir, damage));
                }
                (log.sessions, log.evicted_sessions)
            }
            Err(error) => {
                log_observation = LogObservation::Unreadable;
                warnings.push(format!("could not read the refusal log: {error:#}"));
                (Vec::new(), 0)
            }
        }
    } else {
        match dir.read() {
            Ok(log) => {
                // A newer build's log is read, and never replaced.
                if log.written_by_a_newer_version() {
                    warnings.push(newer_log_warning(dir));
                }
                if let Some(damage) = &log.damaged {
                    warnings.push(damaged_log_warning(dir, damage));
                }
                (log.sessions, log.evicted_sessions)
            }
            Err(error) => {
                warnings.push(format!("could not read the refusal log: {error:#}"));
                (Vec::new(), 0)
            }
        }
    };
    Discovery {
        live,
        logged,
        unresponsive,
        live_allowances,
        evicted_sessions,
        warnings,
        directory,
        log: log_observation,
        unresolved,
        directory_notice,
    }
}

/// The filename SIDs that must read as `not responding`, in listing order.
fn resolved_unresponsive(
    candidates: &[(PathBuf, SessionId)],
    unresolved: &[(SessionId, ProbeIssue)],
) -> Vec<SessionId> {
    candidates
        .iter()
        .map(|(_, id)| id)
        .filter(|id| {
            unresolved
                .iter()
                .any(|(unresolved_id, _)| &unresolved_id == id)
        })
        .cloned()
        .collect()
}

fn newer_log_warning(dir: &SessionsDir) -> String {
    format!(
        "the refusal log {} was written by a newer agent-vm; it is read but never replaced, so a \
         record this version cannot decode is not shown",
        crate::one_line::path(&dir.record())
    )
}

fn damaged_log_warning(dir: &SessionsDir, damage: &crate::refusal::log::Damage) -> String {
    format!(
        "the refusal log {} could not be used ({damage}); the sessions it held are not listed \
         here. It is moved to refusals.json.damaged and replaced by the next session that writes",
        crate::one_line::path(&dir.record())
    )
}

fn is_refused(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|error| error.kind() == std::io::ErrorKind::ConnectionRefused)
}

/// The launcher's teardown hook: everything `Sandbox` does, plus the feed and the
/// memory monitor.
///
/// The monitor is owned here rather than by the launch body so that no teardown exit can
/// reach the sandbox without first cancelling and joining it: the ordinary end, the forced
/// end (#401) and the failure path all run through
/// [`crate::teardown::cleanup_exec_sandbox_failures`]. Every lifecycle operation stops the
/// monitor first, not only `before_remove`, because cleanup stops or kills before that hook
/// runs — stopping only there would let the monitor resize a VM that is already stopping.
pub(crate) struct LaunchTeardown<'a, S: crate::teardown::ExecTeardown = Sandbox> {
    sandbox: &'a S,
    live: &'a LiveSession,
    resources: crate::resources::ResourceMonitor,
}

impl<'a, S: crate::teardown::ExecTeardown> LaunchTeardown<'a, S> {
    pub(crate) fn new(
        sandbox: &'a S,
        live: &'a LiveSession,
        resources: crate::resources::ResourceMonitor,
    ) -> Self {
        Self {
            sandbox,
            live,
            resources,
        }
    }

    /// The legacy missing-project end, as one lifecycle operation: stop the guest
    /// without removing it, then finish the feed.
    ///
    /// One operation because one owner: the join, the stop and the feed's finish
    /// are the same schedule every other exit runs, minus the removal — the
    /// sandbox deliberately outlives the command there. The monitor is joined
    /// first for the same reason every teardown hook does it: it must not resize a
    /// stopping VM.
    ///
    /// The stop's failure is discarded, as it always has been on this branch: the
    /// end reports the one error it has (the project path that never appeared),
    /// with its own wording and its own log suffix, and the sandbox outlives the
    /// command either way, so a stop failure changes neither the status nor the
    /// text.
    pub(crate) async fn stop_in_place(&self) {
        self.stop_resources().await;
        let _ = crate::teardown::ExecTeardown::stop_only(self.sandbox).await;
        self.live.finish().await;
    }

    /// Idempotent, so an early exit may call it before a teardown hook calls it again.
    ///
    /// Bounded by [`crate::resources::MONITOR_JOIN_TIMEOUT`], which is well below every
    /// teardown step's own budget. The callers put this *inside* their budgets (the stop,
    /// kill, reap and remove deadlines), so an unbounded join would let a slow one consume
    /// the operation's deadline and leave the sandbox behind — the #258 class this schedule
    /// exists to prevent. When the bound expires the task is already aborted and its handle
    /// is still retained, so the next hook finishes the join; removal is not delayed by a
    /// task that cannot issue anything new.
    pub(crate) async fn stop_resources(&self) {
        let joined = tokio::time::timeout(
            crate::resources::MONITOR_JOIN_TIMEOUT,
            self.resources.stop(),
        )
        .await;
        if joined.is_err() {
            tracing::debug!(
                target: "agent_vm::resources",
                event = "monitor_join_error",
                reason = "the monitor task did not finish within the teardown join bound",
                timeout_ms = crate::resources::MONITOR_JOIN_TIMEOUT.as_millis() as u64,
                "leaving the aborted monitor handle for the next teardown hook"
            );
        }
    }
}

impl<S: crate::teardown::ExecTeardown> crate::teardown::ExecTeardown for LaunchTeardown<'_, S> {
    async fn stop_and_wait(&self) -> Result<()> {
        self.stop_resources().await;
        crate::teardown::ExecTeardown::stop_and_wait(self.sandbox).await
    }
    async fn stop_only(&self) -> Result<()> {
        self.stop_resources().await;
        crate::teardown::ExecTeardown::stop_only(self.sandbox).await
    }
    async fn kill_with_timeout(&self, timeout: Duration) -> Result<()> {
        self.stop_resources().await;
        crate::teardown::ExecTeardown::kill_with_timeout(self.sandbox, timeout).await
    }
    async fn wait(&self) -> Result<()> {
        self.stop_resources().await;
        crate::teardown::ExecTeardown::wait(self.sandbox).await
    }
    async fn remove(&self) -> Result<()> {
        // Repeated on purpose: a cancelled or timed-out earlier hook must not leave a
        // running task behind while the sandbox is being removed.
        self.stop_resources().await;
        crate::teardown::ExecTeardown::remove(self.sandbox).await
    }
    /// Producer stopped → drain → persist → remove.
    async fn before_remove(&self) {
        self.stop_resources().await;
        self.live.finish().await;
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::{project, socket_of, stage_drain, start_live};
