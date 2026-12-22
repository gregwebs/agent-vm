//! The in-process execution adapter: a `Created` sandbox and an `Execution`
//! projection the runner can drive without a booted VM.
//!
//! It records what the production adapter would have done — the follow, the
//! monitor hand-off, the config read, the request fields and the lifecycle
//! operations — so a case asserts behaviour through `SessionRunner` instead of
//! restating its decisions. No fake method is given the expected mode: a request
//! is recorded as it arrives, and the fixture that answers it is scripted by the
//! case.
//!
//! Shared items live here rather than in one test file because both the stream
//! cases and the runner cases drive them: `RecordingControl` and `StubSink` are
//! the same stubs the Step 2 stream tests use.

use super::*;
use crate::session_runner::exec::AttachRequest;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// One ordered lane of observations. A case asserts a lane's exact contents; it
/// never relies on two lanes' relative timing.
pub(super) type Lane = Arc<Mutex<Vec<&'static str>>>;

/// Record into a lane.
pub(super) fn note(lane: &Lane, what: &'static str) {
    lane.lock().expect("the observation lane").push(what);
}

/// What a case observed in one lane, in order.
pub(super) fn observed(lane: &Lane) -> Vec<&'static str> {
    lane.lock().expect("the observation lane").clone()
}

/// The pending "the terminal's first resize" acknowledgment.
pub(super) type ResizeReceipt = Arc<Mutex<Option<tokio::sync::oneshot::Sender<(u16, u16)>>>>;

/// One exec or attach request, recorded by value before the fake answers it.
///
/// `stdio` is the stdin/terminal policy the runner resolved for a streamed exec:
/// `None` for an attach, whose request type carries no such knob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Request {
    pub(super) method: &'static str,
    pub(super) stdio: Option<ExecStdio>,
    pub(super) command: &'static str,
    pub(super) args: Vec<String>,
    pub(super) cwd: String,
    pub(super) user: String,
    pub(super) path: String,
}

impl Request {
    /// The streamed exec request the runner really built, rebuilt from the record
    /// so a case can apply the production adapter to it rather than to a
    /// hand-written request.
    pub(super) fn replay_exec(&self) -> ExecRequest<'_> {
        ExecRequest {
            stdio: self.stdio.expect("an exec request carries its stdio"),
            command: self.command,
            args: self.args.clone(),
            cwd: &self.cwd,
            user: &self.user,
            path: &self.path,
        }
    }

    /// The legacy attach request the runner really built, rebuilt from the record.
    pub(super) fn replay_attach(&self) -> AttachRequest<'_> {
        AttachRequest {
            command: self.command,
            args: self.args.clone(),
            cwd: &self.cwd,
            user: &self.user,
            path: &self.path,
        }
    }
}

/// How the case wants a streamed exec to end. Nothing here is chosen from the
/// request's mode: a scripted fault applies to whichever mode arrives.
pub(super) enum ExecScript {
    /// Give the runner a handle whose event channel the case drives.
    Events,
    /// Fail the exec call with this SDK error.
    Fail(microsandbox::MicrosandboxError),
}

/// The guest's signal transport, recorded. A stub source hands this out as its
/// [`GuestExec::Control`], so a test can drive a forwarded signal through the
/// production loop and observe what the guest was told. Ownership is shared
/// because the session takes the control by value, exactly as the SDK's
/// `ExecControl` is cloneable.
#[derive(Clone, Default)]
pub(super) struct RecordingControl {
    signals: Arc<Mutex<Vec<i32>>>,
    resizes: Arc<Mutex<Vec<(u16, u16)>>>,
    forwarded: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    first_resize: ResizeReceipt,
}

impl RecordingControl {
    /// What the guest has been sent, in order.
    pub(super) fn signals(&self) -> Vec<i32> {
        self.signals.lock().expect("the signal record").clone()
    }

    /// Announce the first resize, so a case can wait for the real send instead of
    /// polling the record.
    pub(super) fn arm_resize_receipt(&self) -> tokio::sync::oneshot::Receiver<(u16, u16)> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        *self.first_resize.lock().expect("the resize receipt") = Some(sender);
        receiver
    }

    /// Announce the first forwarded signal, so a case can act on the real send
    /// instead of waiting for it.
    pub(super) fn arm_receipt(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        *self.forwarded.lock().expect("the forward receipt") = Some(sender);
        receiver
    }
}

impl crate::host_signals::GuestControl for RecordingControl {
    async fn forward(&self, signal: crate::host_signals::HostSignal) -> Result<()> {
        self.signals
            .lock()
            .expect("the signal record")
            .push(signal.number());
        if let Some(acknowledge) = self.forwarded.lock().expect("the forward receipt").take() {
            let _ = acknowledge.send(());
        }
        Ok(())
    }
}

impl crate::direct_pty::GuestTerminal for RecordingControl {
    async fn resize(&self, rows: u16, cols: u16) -> anyhow::Result<()> {
        self.resizes
            .lock()
            .expect("the resize record")
            .push((rows, cols));
        if let Some(receipt) = self.first_resize.lock().expect("the resize receipt").take() {
            let _ = receipt.send((rows, cols));
        }
        Ok(())
    }
}

/// A sink whose write and flush can each fail, with a per-poll **write
/// schedule**: `Ok(n)` accepts one short write (a real partial write, which
/// `write_all` retries) and `Err(kind)` is a later poll failing. An empty
/// schedule accepts everything.
#[derive(Default)]
pub(super) struct StubSink {
    pub(super) accepted: Vec<u8>,
    pub(super) flushes: usize,
    pub(super) write_steps: Vec<Result<usize, std::io::ErrorKind>>,
    pub(super) flush_error: Option<std::io::ErrorKind>,
    /// The consumer has stopped reading: every write stays pending, the way a
    /// full pipe with nobody draining it does.
    pub(super) blocked: bool,
    /// Taken and signalled by the first *blocked* write, so a test can prove a
    /// frame is inside the sink instead of waiting for time to pass.
    pub(super) pending_write: Option<tokio::sync::oneshot::Sender<()>>,
}

impl StubSink {
    /// The schedule a real `write_all` partial-write-then-error produces: the
    /// first poll accepts `bytes` and a later poll fails.
    pub(super) fn partial_then_error(bytes: usize, kind: std::io::ErrorKind) -> Self {
        Self {
            write_steps: vec![Ok(bytes), Err(kind)],
            ..Self::default()
        }
    }

    /// The bytes this sink accepted.
    pub(super) fn bytes(&self) -> &[u8] {
        &self.accepted
    }
}

impl tokio::io::AsyncWrite for StubSink {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.blocked {
            // The receipt is sent before the first `Pending`, so the test's
            // proof is a frame already inside the sink.
            if let Some(entered) = self.pending_write.take() {
                let _ = entered.send(());
            }
            return std::task::Poll::Pending;
        }
        let step = if self.write_steps.is_empty() {
            Ok(buffer.len())
        } else {
            self.write_steps.remove(0)
        };
        match step {
            Ok(written) => {
                let written = written.min(buffer.len());
                self.accepted.extend_from_slice(&buffer[..written]);
                std::task::Poll::Ready(Ok(written))
            }
            Err(kind) => std::task::Poll::Ready(Err(std::io::Error::new(kind, "stub write"))),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(kind) = self.flush_error {
            return std::task::Poll::Ready(Err(std::io::Error::new(kind, "stub flush")));
        }
        self.flushes += 1;
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Everything a case scripts and observes across the fake's three faces.
pub(super) struct FakeState {
    /// The launch lane: follow, monitor, logs, config, execution, requests.
    pub(super) launch: Lane,
    /// The lifecycle lane: the monitor's join, the teardown stages, the feed's
    /// producer stop/drain and the session's `Finished`, in causal order. Nothing
    /// else writes here, so a case can assert the projection exactly.
    pub(super) lifecycle: Lane,
    /// The guest lane: handle-side observations that are not lifecycle steps
    /// (stdin takes, the handle's drop, the supplied wait's first poll).
    pub(super) guest: Lane,
    /// What the fake was asked to exec or attach, in arrival order.
    pub(super) requests: Mutex<Vec<Request>>,
    /// The config `start` reads the exec PATH from.
    pub(super) config: microsandbox::sandbox::SandboxConfig,
    /// When set, the created-config inspection fails.
    pub(super) config_fails: AtomicBool,
    /// The answer to the non-ASCII project-path probe.
    pub(super) path_exists: AtomicBool,
    /// The one attach answer: a code, or the SDK error to fail with.
    pub(super) attach: Mutex<Option<Result<i32, microsandbox::MicrosandboxError>>>,
    /// The one streamed-exec answer.
    pub(super) exec: Mutex<Option<ExecScript>>,
    /// The live session this fake must be handed, for the identity check.
    pub(super) live: Arc<LiveSession>,
    /// The ceiling this fake must be handed, for the identity check. Shared by
    /// `Arc`, so the case compares the address the runner really used.
    pub(super) ceiling: Arc<ResourceCeiling>,
    /// The one monitor the case built, handed over by `monitor`.
    pub(super) monitor: Mutex<Option<crate::resources::ResourceMonitor>>,
    /// Set by the monitor task's destructor.
    pub(super) monitor_joined: Arc<AtomicBool>,
    /// The case installed supervision, so every lifecycle step must find it alive.
    pub(super) expect_guard: AtomicBool,
    /// The installed guard's liveness, shared with the case's own guard.
    pub(super) guard_active: Arc<AtomicBool>,
    /// The guest stdin sink the case built (if the mode takes one).
    pub(super) stdin: Mutex<Option<crate::direct_input::test_support::GatedGuestStdin>>,
    /// The channel the case drives exec events on.
    pub(super) events:
        Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<microsandbox::sandbox::exec::ExecEvent>>>,
    /// Held by the fake so a silent guest's channel stays open.
    pub(super) event_sender:
        Mutex<Option<tokio::sync::mpsc::UnboundedSender<microsandbox::sandbox::exec::ExecEvent>>>,
    /// What the SDK accessor reports as the guest's terminating signal.
    pub(super) reported_signal: Mutex<Option<i32>>,
    /// The supplied runtime wait's answer; the case sends it when it chooses.
    pub(super) wait: Mutex<
        Option<
            tokio::sync::oneshot::Sender<
                microsandbox::MicrosandboxResult<std::process::ExitStatus>,
            >,
        >,
    >,
    pub(super) wait_receiver: Mutex<
        Option<
            tokio::sync::oneshot::Receiver<
                microsandbox::MicrosandboxResult<std::process::ExitStatus>,
            >,
        >,
    >,
    /// Set by the first poll of the supplied wait.
    pub(super) wait_polled: Arc<AtomicBool>,
    /// Signalled by that first poll, so a case waits for the real poll instead of
    /// spinning on the flag.
    pub(super) polled: Arc<tokio::sync::Notify>,
    /// The control a forwarded signal is sent on.
    pub(super) control: RecordingControl,
    /// Injected per-stage teardown failures, in the order `stage` checks them.
    pub(super) failures: Mutex<Vec<(&'static str, &'static str)>>,
    /// The path `remove` reads the persisted record from.
    pub(super) sessions_dir: std::path::PathBuf,
    /// The session id `remove` expects exactly one record for.
    pub(super) session_id: String,
    /// Whether the fixture's socket must be absent at `remove`.
    pub(super) socket: std::path::PathBuf,
}

impl FakeState {
    /// A state for a fixture with no persistence to check: the lifecycle lane is
    /// still the one the teardown stages record into.
    pub(super) fn new(
        config: microsandbox::sandbox::SandboxConfig,
        live: Arc<LiveSession>,
        ceiling: Arc<ResourceCeiling>,
        lifecycle: Lane,
        sessions_dir: std::path::PathBuf,
        socket: std::path::PathBuf,
    ) -> Arc<Self> {
        let session_id = live.session_id().as_str().to_owned();
        Arc::new(Self {
            launch: Lane::default(),
            lifecycle,
            guest: Lane::default(),
            requests: Mutex::new(Vec::new()),
            config,
            config_fails: AtomicBool::new(false),
            path_exists: AtomicBool::new(true),
            attach: Mutex::new(None),
            exec: Mutex::new(None),
            live,
            ceiling,
            monitor: Mutex::new(None),
            monitor_joined: Arc::new(AtomicBool::new(false)),
            expect_guard: AtomicBool::new(false),
            guard_active: Arc::new(AtomicBool::new(false)),
            stdin: Mutex::new(None),
            events: Mutex::new(None),
            event_sender: Mutex::new(None),
            reported_signal: Mutex::new(None),
            wait: Mutex::new(None),
            wait_receiver: Mutex::new(None),
            wait_polled: Arc::new(AtomicBool::new(false)),
            polled: Arc::new(tokio::sync::Notify::new()),
            control: RecordingControl::default(),
            failures: Mutex::new(Vec::new()),
            sessions_dir,
            session_id,
            socket,
        })
    }

    /// A teardown step must never find the host-signal disposition restored: a
    /// disposition restored mid-cleanup lets the next interrupt kill the launcher
    /// with the sandbox still running (#401). Only cases that install supervision
    /// ask for this check.
    pub(super) fn guard_alive(&self) {
        if self.expect_guard.load(Ordering::SeqCst) {
            assert!(
                self.guard_active.load(Ordering::SeqCst),
                "the host-signal guard was dropped before a lifecycle step"
            );
        }
    }

    /// Inject one failing stage.
    pub(super) fn fail(&self, stage: &'static str, detail: &'static str) {
        self.failures
            .lock()
            .expect("the failure list")
            .push((stage, detail));
    }

    /// Send one exec event to the runner's handle.
    pub(super) fn send(&self, event: microsandbox::sandbox::exec::ExecEvent) {
        self.event_sender
            .lock()
            .expect("the event sender")
            .as_ref()
            .expect("a streamed exec is running")
            .send(event)
            .expect("the runner's event channel");
    }

    /// Answer the supplied runtime wait.
    pub(super) fn finish_wait(
        &self,
        result: microsandbox::MicrosandboxResult<std::process::ExitStatus>,
    ) {
        self.wait
            .lock()
            .expect("the wait sender")
            .take()
            .expect("the runner took the supplied wait")
            .send(result)
            .expect("the runner's wait receiver");
    }

    /// Create the event channel and the supplied wait this state expects a mode
    /// to use, and keep both endpoints where the fake can reach them.
    pub(super) fn arm(&self) {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        *self.events.lock().expect("the event slot") = Some(receiver);
        *self.event_sender.lock().expect("the event slot") = Some(sender);
        let (wait, wait_receiver) = tokio::sync::oneshot::channel();
        *self.wait.lock().expect("the wait slot") = Some(wait);
        *self.wait_receiver.lock().expect("the wait slot") = Some(wait_receiver);
    }

    /// Wait until the runner has polled the supplied runtime wait.
    ///
    /// Bounded: a wait the runner never polls is a defect, and a case that hung on
    /// the receipt would report it as a timeout instead of a failed assertion.
    pub(super) async fn wait_first_poll(&self) {
        let signalled = self.polled.notified();
        if self.wait_polled.load(Ordering::SeqCst) {
            return;
        }
        if tokio::time::timeout(std::time::Duration::from_secs(15), signalled)
            .await
            .is_err()
        {
            panic!("the supplied runtime wait was never polled");
        }
    }

    /// The requests the fake answered.
    pub(super) fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("the request record").clone()
    }
}

/// The created sandbox: `Created` + the SDK teardown leaves, and nothing else.
pub(super) struct FakeCreated {
    state: Arc<FakeState>,
}

impl FakeCreated {
    pub(super) fn new(state: Arc<FakeState>) -> Self {
        Self { state }
    }

    /// Require the monitor to have been joined before the next lifecycle step.
    fn joined(&self) {
        assert!(
            self.state.monitor_joined.load(Ordering::SeqCst),
            "a lifecycle operation ran before the monitor task was joined"
        );
    }

    fn failure(&self, stage: &'static str) -> Option<&'static str> {
        self.state
            .failures
            .lock()
            .expect("the failure list")
            .iter()
            .find(|(name, _)| *name == stage)
            .map(|(_, detail)| *detail)
    }

    fn stage(&self, stage: &'static str) -> anyhow::Result<()> {
        self.joined();
        self.state.guard_alive();
        note(&self.state.lifecycle, stage);
        match self.failure(stage) {
            Some(detail) => anyhow::bail!("{detail}"),
            None => Ok(()),
        }
    }
}

impl crate::teardown::ExecTeardown for FakeCreated {
    async fn stop_and_wait(&self) -> anyhow::Result<()> {
        self.stage("stop")
    }

    async fn kill_with_timeout(&self, _timeout: std::time::Duration) -> anyhow::Result<()> {
        self.stage("kill")
    }

    async fn wait(&self) -> anyhow::Result<()> {
        self.stage("reap")
    }

    async fn stop_only(&self) -> anyhow::Result<()> {
        // The legacy end's stop-without-removing is a lifecycle operation of its
        // teardown value, not of the execution projection.
        self.stage("stop-in-place")
    }

    async fn remove(&self) -> anyhow::Result<()> {
        // The drain has already persisted this session's record: `remove` is where
        // a case proves it, because removal is the last lifecycle operation.
        let sessions = crate::refusal::log::SessionsDir::open(&self.state.sessions_dir)
            .expect("the session directory")
            .expect("a real session directory");
        let log = sessions.read().expect("a readable session record");
        assert!(
            !self.state.socket.exists(),
            "the socket must be unlinked before the sandbox is removed"
        );
        assert!(log.damaged.is_none(), "the record must not be damaged");
        assert_eq!(
            log.sessions.len(),
            1,
            "exactly this session's record must be persisted at remove"
        );
        let record = &log.sessions[0];
        assert_eq!(record.info.id.as_str(), self.state.session_id);
        assert!(record.ended_ms.is_some(), "the record must be ended");
        assert!(!record.gap, "the drain must not have left a gap");
        let landed: Vec<_> = record
            .entries
            .iter()
            .filter(|entry| {
                matches!(
                    &entry.key.destination,
                    crate::refusal::Destination::Address {
                        port: Some(8443),
                        ..
                    }
                )
            })
            .collect();
        assert_eq!(
            landed.len(),
            1,
            "the refusal the drain accepted must be in the record at remove"
        );
        assert_eq!(landed[0].count, 1);
        note(&self.state.lifecycle, "persisted-at-remove");
        self.stage("remove")
    }
}

impl Created for FakeCreated {
    type Ops<'b>
        = FakeOps
    where
        Self: 'b;

    fn follow(&self, live: &LiveSession) {
        assert!(
            std::ptr::eq(live, Arc::as_ptr(&self.state.live)),
            "the runner followed a different session"
        );
        note(&self.state.launch, "follow");
    }

    fn config_env(
        &self,
    ) -> impl std::future::Future<Output = anyhow::Result<Option<Vec<(String, String)>>>> + Send
    {
        let state = Arc::clone(&self.state);
        async move {
            note(&state.launch, "config");
            if state.config_fails.load(Ordering::SeqCst) {
                anyhow::bail!("injected created-config inspection failure");
            }
            Ok(Some(
                state
                    .config
                    .spec
                    .env
                    .iter()
                    .map(|entry| (entry.key.clone(), entry.value.clone()))
                    .collect(),
            ))
        }
    }

    fn monitor(&self, ceiling: &ResourceCeiling) -> crate::resources::ResourceMonitor {
        assert!(
            std::ptr::eq(ceiling, Arc::as_ptr(&self.state.ceiling)),
            "the runner monitored against a different ceiling"
        );
        note(&self.state.launch, "monitor");
        self.state
            .monitor
            .lock()
            .expect("the monitor slot")
            .take()
            .expect("one monitor")
    }

    fn execution(&self) -> FakeOps {
        note(&self.state.launch, "execution");
        FakeOps {
            state: Arc::clone(&self.state),
        }
    }
}

/// The execution projection: exec, attach and the probes, no lifecycle.
pub(super) struct FakeOps {
    state: Arc<FakeState>,
}

impl Execution for FakeOps {
    type Exec = FakeExec;

    async fn guest_path_exists(&self, path: &str) -> bool {
        note(&self.state.launch, "lookup");
        let _ = path;
        // Yield once so a caller that polls the run future a single time observes
        // the lookup in flight rather than a completed decision.
        tokio::task::yield_now().await;
        self.state.path_exists.load(Ordering::SeqCst)
    }

    async fn chrome_mcp_enabled(&self, label: &str, opted_out: bool) -> bool {
        note(&self.state.launch, "chrome");
        let _ = (label, opted_out);
        true
    }

    fn start_event_reporting(&self, plan: &crate::network::Plan) -> std::io::Result<()> {
        let _ = plan;
        note(&self.state.launch, "reporting");
        match self.failure("reporting") {
            Some(detail) => Err(std::io::Error::other(detail)),
            None => Ok(()),
        }
    }

    async fn exec_stream(
        &self,
        request: ExecRequest<'_>,
    ) -> microsandbox::MicrosandboxResult<FakeExec> {
        self.record("exec", &request);
        match self
            .state
            .exec
            .lock()
            .expect("the exec script")
            .take()
            .expect("one scripted exec")
        {
            ExecScript::Fail(error) => Err(error),
            ExecScript::Events => Ok(FakeExec {
                state: Arc::clone(&self.state),
                events: self
                    .state
                    .events
                    .lock()
                    .expect("the event slot")
                    .take()
                    .expect("an armed event channel"),
                stdin: self.state.stdin.lock().expect("the stdin slot").take(),
                reported_signal: *self.state.reported_signal.lock().expect("the report slot"),
            }),
        }
    }

    async fn attach(&self, request: AttachRequest<'_>) -> microsandbox::MicrosandboxResult<i32> {
        self.record_attach(&request);
        self.state
            .attach
            .lock()
            .expect("the attach script")
            .take()
            .expect("one scripted attach")
    }

    fn runtime_exit(&self) -> RuntimeExit<'_> {
        let receiver = self
            .state
            .wait_receiver
            .lock()
            .expect("the wait slot")
            .take()
            .expect("one supplied wait");
        let polled = Arc::clone(&self.state.wait_polled);
        let signalled = Arc::clone(&self.state.polled);
        let lane = Arc::clone(&self.state.guest);
        Box::pin(async move {
            // The first poll is itself evidence: a case waits for it before it
            // releases anything, so "the wait was raced" is never a timing claim.
            if !polled.swap(true, Ordering::SeqCst) {
                note(&lane, "wait-polled");
                signalled.notify_waiters();
            }
            match receiver.await {
                Ok(result) => result,
                Err(_) => Err(microsandbox::MicrosandboxError::Runtime(
                    "the test dropped the supplied wait".into(),
                )),
            }
        })
    }
}

impl FakeOps {
    fn failure(&self, stage: &'static str) -> Option<&'static str> {
        self.state
            .failures
            .lock()
            .expect("the failure list")
            .iter()
            .find(|(name, _)| *name == stage)
            .map(|(_, detail)| *detail)
    }

    fn record(&self, method: &'static str, request: &ExecRequest<'_>) {
        self.state.guard_alive();
        self.state
            .requests
            .lock()
            .expect("the request record")
            .push(Request {
                method,
                stdio: Some(request.stdio),
                command: request.command,
                args: request.args.clone(),
                cwd: request.cwd.to_owned(),
                user: request.user.to_owned(),
                path: request.path.to_owned(),
            });
        note(&self.state.launch, "request");
    }

    fn record_attach(&self, request: &AttachRequest<'_>) {
        self.state.guard_alive();
        self.state
            .requests
            .lock()
            .expect("the request record")
            .push(Request {
                method: "attach",
                stdio: None,
                command: request.command,
                args: request.args.clone(),
                cwd: request.cwd.to_owned(),
                user: request.user.to_owned(),
                path: request.path.to_owned(),
            });
        note(&self.state.launch, "request");
    }
}

/// The guest handle one in-process exec hands the runner.
pub(super) struct FakeExec {
    state: Arc<FakeState>,
    events: tokio::sync::mpsc::UnboundedReceiver<microsandbox::sandbox::exec::ExecEvent>,
    stdin: Option<crate::direct_input::test_support::GatedGuestStdin>,
    reported_signal: Option<i32>,
}

impl GuestEvents for FakeExec {
    async fn recv(&mut self) -> Option<microsandbox::sandbox::exec::ExecEvent> {
        self.events.recv().await
    }

    fn termination_signal(&self) -> Option<i32> {
        // The guest's own identity is a read, not a field: a case that drops it
        // (and reports the raw `-1`) must be visible here.
        note(&self.state.guest, "report-read");
        self.reported_signal
    }
}

impl GuestExec for FakeExec {
    type Stdin = crate::direct_input::test_support::GatedGuestStdin;
    type Control = RecordingControl;

    fn take_stdin(&mut self) -> Option<Self::Stdin> {
        note(&self.state.guest, "take-stdin");
        self.stdin.take()
    }

    fn control(&self) -> Self::Control {
        self.state.control.clone()
    }
}

impl Drop for FakeExec {
    fn drop(&mut self) {
        note(&self.state.guest, "handle-dropped");
    }
}

/// A notice sink that records every attempted line and can fail one write.
#[derive(Clone, Default)]
pub(super) struct NoticeRecorder {
    inner: Arc<Mutex<NoticeLog>>,
}

#[derive(Default)]
struct NoticeLog {
    attempted: Vec<String>,
    accepted: Vec<u8>,
    fail_on: Option<String>,
}

impl NoticeRecorder {
    /// Fail the write whose line contains `needle`.
    pub(super) fn failing_on(needle: &str) -> Self {
        let recorder = Self::default();
        recorder.inner.lock().expect("the notice log").fail_on = Some(needle.to_owned());
        recorder
    }

    /// Every line the production code attempted, in order.
    pub(super) fn attempted(&self) -> Vec<String> {
        self.inner.lock().expect("the notice log").attempted.clone()
    }
}

impl std::io::Write for NoticeRecorder {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8(buffer.to_vec()).expect("notice bytes are utf-8");
        let mut log = self.inner.lock().expect("the notice log");
        log.attempted.push(line.clone());
        if log
            .fail_on
            .as_deref()
            .is_some_and(|needle| line.contains(needle))
        {
            return Err(std::io::Error::other("notice fault"));
        }
        log.accepted.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl NoticeSink for NoticeRecorder {
    fn reopened(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// The host-signal guard a test case hands `HostIo`: it records its own lifetime
/// so a case can assert the disposition outlived the teardown.
pub(super) struct TestGuard {
    lane: Lane,
    active: Arc<AtomicBool>,
}

impl TestGuard {
    pub(super) fn install(lane: &Lane, active: Arc<AtomicBool>) -> Self {
        active.store(true, Ordering::SeqCst);
        note(lane, "guard-installed");
        Self {
            lane: Arc::clone(lane),
            active,
        }
    }
}

impl Drop for TestGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
        note(&self.lane, "guard-dropped");
    }
}
