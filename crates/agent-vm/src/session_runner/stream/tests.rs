//! The streamed lifecycle's cases: the loop, the pump, the grace and the release
//! sequence, driven through the production entry points with injected failures.

use super::super::{
    ExecutionMode, after_session, cleanup_after_exit, forced_after_session, live_launch_result,
};
use super::*;
use crate::direct_input::test_support::{
    GatedGuestStdin, GatedReader, ReaderStep, Receipt, Receipts, SinkStep,
};
use crate::session_runner::fake::{RecordingControl, StubSink};
use crate::teardown::{
    EXEC_STOP_TIMEOUT, TeardownMode, cleanup_exec_sandbox, cleanup_exec_sandbox_failures,
};
use std::time::Duration;

/// Stub [`GuestEvents`] backed by an mpsc channel: `send` pushes an
/// event, holding the paired `Sender` alive keeps `recv()` pending
/// (simulates an exec stream that's still open), and dropping it makes
/// `recv()` return `None` (simulates the stream ending).
struct StubEvents(
    tokio::sync::mpsc::Receiver<microsandbox::sandbox::exec::ExecEvent>,
    /// What the SDK's accessor reports for this source. `None` models a
    /// legacy runtime or an ordinary exit; a case that asserts guest signal
    /// identity supplies it here rather than inventing an event field.
    Option<i32>,
);

impl StubEvents {
    /// A source that never reports a guest signal.
    fn without_signal(
        events: tokio::sync::mpsc::Receiver<microsandbox::sandbox::exec::ExecEvent>,
    ) -> Self {
        Self(events, None)
    }
}

impl GuestEvents for StubEvents {
    async fn recv(&mut self) -> Option<microsandbox::sandbox::exec::ExecEvent> {
        self.0.recv().await
    }

    fn termination_signal(&self) -> Option<i32> {
        self.1
    }
}

/// A `RuntimeExit` future that never resolves — models a sandbox process
/// that is still running.
fn runtime_never_exits<'a>() -> RuntimeExit<'a> {
    Box::pin(std::future::pending())
}

/// A `RuntimeExit` future that resolves immediately with a real
/// `ExitStatus` — models the VMM child having already exited. Spawns a
/// trivial OS process rather than fabricating an `ExitStatus`, since the
/// type has no public constructor.
fn runtime_exited_now<'a>(code: i32) -> RuntimeExit<'a> {
    Box::pin(async move {
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("exit {code}"))
            .status()
            .expect("spawn stub exit process");
        Ok(status)
    })
}

#[tokio::test]
async fn next_exec_step_returns_the_event_when_the_stream_has_one_and_runtime_is_still_alive() {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tx.send(microsandbox::sandbox::exec::ExecEvent::Exited { code: 0 })
        .await
        .unwrap();
    let mut events = StubEvents::without_signal(rx);
    let mut runtime_exit = runtime_never_exits();

    let step = next_exec_step(
        &mut events,
        &mut runtime_exit,
        std::time::Duration::from_millis(50),
        true,
    )
    .await;

    assert!(matches!(
        step,
        ExecStep::Event(microsandbox::sandbox::exec::ExecEvent::Exited { code: 0 })
    ));
}

/// The stream closes and the sandbox process is (per `runtime_never_exits`)
/// genuinely still alive — i.e. not the issue #41 VMM-kill shape. This
/// must still fall back to `StreamEnded` once the bounded grace window
/// elapses, rather than hanging on a `runtime_exit` that will never
/// resolve.
#[tokio::test]
async fn next_exec_step_reports_stream_ended_when_the_channel_closes() {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    drop(tx);
    let mut events = StubEvents::without_signal(rx);
    let mut runtime_exit = runtime_never_exits();

    let step = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        next_exec_step(
            &mut events,
            &mut runtime_exit,
            std::time::Duration::from_millis(50),
            true,
        ),
    )
    .await
    .expect("next_exec_step hung instead of falling back to StreamEnded after the grace window");

    assert!(matches!(step, ExecStep::StreamEnded));
}

/// Regression test for the follow-up fix to issue #41: on a real VMM
/// kill, the exec stream's EOF (relay socket closing) is observed
/// *before* `sandbox.wait()` gets a chance to complete and classify the
/// exit — confirmed live against a real sandbox (verifications.md item
/// 3: `events.recv() -> None` won this race 2/2 times against an actual
/// `kill -KILL` of the VMM). `next_exec_step` must not report
/// `StreamEnded` in that shape: it must give the already-in-flight
/// `runtime_exit` future a bounded chance to finish so `sandbox.wait()`'s
/// classification (and its `msb-exit.log` write) still happens, and
/// report `RuntimeExited` instead.
#[tokio::test]
async fn next_exec_step_awaits_runtime_exit_when_stream_closes_first() {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    // The stream is already closed by the time next_exec_step is
    // called — models the relay EOF having already been observed.
    drop(tx);
    let mut events = StubEvents::without_signal(rx);
    // `runtime_exit` is still in flight and resolves a little *after*
    // the stream close is observed — models `sandbox.wait()` completing
    // its reap/classification slightly behind the relay EOF, which is
    // exactly the ordering that was silently dropped before this fix.
    let mut runtime_exit: RuntimeExit = Box::pin(async {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("exit 1")
            .status()
            .expect("spawn stub exit process");
        Ok(status)
    });

    let step = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        next_exec_step(
            &mut events,
            &mut runtime_exit,
            std::time::Duration::from_millis(500),
            true,
        ),
    )
    .await
    .expect("next_exec_step hung waiting on the racing runtime exit");

    match step {
        ExecStep::RuntimeExited(detail) => {
            assert!(
                detail.contains("exit status"),
                "detail should name the exit status: {detail}"
            );
        }
        other => panic!(
            "expected RuntimeExited (runtime_exit should win once given its bounded grace \
                 window past the stream close), got {other:?} instead"
        ),
    }
}

/// The AC this seam exists for (issue #41): if the sandbox process exits
/// while the exec stream is still open and never produces another
/// event, `next_exec_step` must resolve with a diagnostic —  not hang
/// forever waiting on `recv()`, and not silently report a `0` exit.
#[tokio::test]
async fn next_exec_step_surfaces_runtime_exit_instead_of_hanging_on_a_silent_stream() {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let mut events = StubEvents::without_signal(rx);
    let mut runtime_exit = runtime_exited_now(17);

    let step = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        next_exec_step(
            &mut events,
            &mut runtime_exit,
            std::time::Duration::from_millis(500),
            true,
        ),
    )
    .await
    .expect("next_exec_step hung instead of observing the runtime exit");

    match step {
        ExecStep::RuntimeExited(detail) => {
            assert!(
                detail.contains("exit status"),
                "detail should name the exit status: {detail}"
            );
        }
        other => panic!("expected RuntimeExited, got a stream event/close instead: {other:?}"),
    }
    // Keep the sender alive for the whole test so a hang would show up
    // as a real timeout rather than an incidental `StreamEnded`.
    drop(tx);
}

/// Dropping the pending `runtime_exit` releases the child-handle lock it
/// took on its first poll. The streaming branch relies on this ordering
/// (drop before stop/wait) for **every** exit, including a `Failed` event —
/// the old inner-`bail!` shape left the future alive and deadlocked teardown.
/// Synthetic: it illustrates ownership, not SDK teardown.
#[tokio::test]
async fn dropping_the_pending_runtime_exit_releases_the_child_handle_lock() {
    use microsandbox::protocol::exec::{ExecFailed, ExecFailureKind};
    use microsandbox::sandbox::exec::ExecEvent;

    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let mut events = StubEvents::without_signal(rx);

    let handle_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    let lock_for_future = handle_lock.clone();
    let mut runtime_exit: RuntimeExit = Box::pin(async move {
        // The first poll takes the lock, exactly as `sandbox.wait()` takes
        // the child-handle mutex once polled.
        let _guard = lock_for_future.lock().await;
        std::future::pending().await
    });

    // Force the first poll with no event available, so the lock is really
    // held (the select would otherwise be free to return the event without
    // ever polling the runtime future).
    let waited = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        next_exec_step(
            &mut events,
            &mut runtime_exit,
            std::time::Duration::from_millis(10),
            true,
        ),
    )
    .await;
    assert!(waited.is_err(), "nothing is ready, so the step must wait");

    tx.send(ExecEvent::Failed(ExecFailed {
        kind: ExecFailureKind::NotFound,
        errno: None,
        errno_name: None,
        message: "no bash".to_string(),
        stage: None,
    }))
    .await
    .unwrap();
    let step = next_exec_step(
        &mut events,
        &mut runtime_exit,
        std::time::Duration::from_millis(50),
        true,
    )
    .await;
    assert!(matches!(step, ExecStep::Event(ExecEvent::Failed(_))));

    // Drop unconditionally, as the launch branch does before teardown.
    drop(runtime_exit);
    let _released = tokio::time::timeout(std::time::Duration::from_secs(1), handle_lock.lock())
        .await
        .expect("the child-handle lock must be released once runtime_exit is dropped");
}

// ── The production stream/failed-exec lifecycle, with injected failures ──

/// Exec events plus a drop receipt: teardown must not run while this is
/// alive, because dropping it releases the child-handle mutex. It also owns
/// the guest stdin sink, so the lifecycle (not the test) is what takes it.
struct TrackingEvents {
    events: tokio::sync::mpsc::Receiver<microsandbox::sandbox::exec::ExecEvent>,
    stdin: Option<crate::direct_input::test_support::GatedGuestStdin>,
    stdin_takes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    drop_log: crate::direct_input::test_support::DropLog,
    /// The transport a forwarded host signal is sent on.
    signalled: RecordingControl,
    /// What the SDK's accessor reports once this source delivered `Exited`.
    /// `None` models an ordinary exit or a legacy runtime.
    termination_signal: Option<i32>,
}

impl GuestEvents for TrackingEvents {
    async fn recv(&mut self) -> Option<microsandbox::sandbox::exec::ExecEvent> {
        self.events.recv().await
    }

    fn termination_signal(&self) -> Option<i32> {
        self.termination_signal
    }
}

impl GuestExec for TrackingEvents {
    type Stdin = crate::direct_input::test_support::GatedGuestStdin;
    type Control = RecordingControl;

    fn take_stdin(&mut self) -> Option<Self::Stdin> {
        self.stdin_takes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.stdin.take()
    }

    fn control(&self) -> Self::Control {
        self.signalled.clone()
    }
}

impl Drop for TrackingEvents {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        crate::direct_input::test_support::log_drop(&self.drop_log, "handle");
    }
}

/// A teardown that records its operations, injects one failure per stage and
/// can hold a stage pending so the cleanup deadline (not an immediate error)
/// cancels it.
struct StubTeardown {
    log: std::sync::Mutex<Vec<String>>,
    failures: Vec<(&'static str, &'static str)>,
    pending: Vec<&'static str>,
    handle_dropped: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    runtime_dropped: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    sink_dropped: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The lock the run's wait future holds while it is alive. A stage asserts
    /// it is free, which is the same "the wait was released" claim the flag
    /// makes, measured by the mutex the real wait would hold (#258).
    runtime_lock: Option<std::sync::Arc<tokio::sync::Mutex<()>>>,
    /// One ordered sequence of drops and teardown stages, shared with the
    /// run's stubs, so a test asserts the release order itself.
    drop_log: crate::direct_input::test_support::DropLog,
}

impl StubTeardown {
    fn new() -> Self {
        Self {
            log: std::sync::Mutex::new(Vec::new()),
            failures: Vec::new(),
            pending: Vec::new(),
            handle_dropped: None,
            runtime_dropped: None,
            sink_dropped: None,
            runtime_lock: None,
            drop_log: crate::direct_input::test_support::drop_log(),
        }
    }

    fn drop_log(&self) -> crate::direct_input::test_support::DropLog {
        std::sync::Arc::clone(&self.drop_log)
    }

    /// Require the guest stdin sink to be released before the first teardown
    /// stage. Only runs that created a sink may ask for this.
    fn tracking_sink(
        mut self,
        sink_dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.sink_dropped = Some(sink_dropped);
        self
    }

    /// The drop/stage sequence observed so far.
    fn drops(&self) -> Vec<&'static str> {
        self.drop_log.lock().unwrap().clone()
    }

    /// Hold `stage` pending until its outer deadline cancels it.
    fn pending_at(mut self, stage: &'static str) -> Self {
        self.pending.push(stage);
        self
    }

    /// Await forever for a scheduled-pending stage.
    async fn hold(&self, stage: &'static str) {
        if self.pending.contains(&stage) {
            std::future::pending::<()>().await
        }
    }

    fn failing(stage: &'static str, detail: &'static str) -> Self {
        Self {
            failures: vec![(stage, detail)],
            ..Self::new()
        }
    }

    fn failing_at(mut self, stage: &'static str, detail: &'static str) -> Self {
        self.failures.push((stage, detail));
        self
    }

    fn tracking_handle(
        mut self,
        handle_dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.handle_dropped = Some(handle_dropped);
        self
    }

    fn tracking_runtime(
        mut self,
        runtime_dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.runtime_dropped = Some(runtime_dropped);
        self
    }

    /// Share the wait future's own lock: every stage then proves the guard was
    /// released, not only that a flag was set.
    fn tracking_runtime_lock(mut self, lock: std::sync::Arc<tokio::sync::Mutex<()>>) -> Self {
        self.runtime_lock = Some(lock);
        self
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn stage(&self, stage: &'static str) -> Result<()> {
        // Both must already be released: teardown takes the child-handle
        // mutex a still-live wait future (or the handle it belongs to)
        // would hold.
        if let Some(dropped) = &self.handle_dropped {
            assert!(
                dropped.load(std::sync::atomic::Ordering::SeqCst),
                "{stage} ran before the exec handle was dropped"
            );
        }
        if let Some(dropped) = &self.runtime_dropped {
            assert!(
                dropped.load(std::sync::atomic::Ordering::SeqCst),
                "{stage} ran before the polled runtime wait future was dropped"
            );
        }
        if let Some(dropped) = &self.sink_dropped {
            assert!(
                dropped.load(std::sync::atomic::Ordering::SeqCst),
                "{stage} ran before the guest stdin sink was dropped"
            );
        }
        if let Some(lock) = &self.runtime_lock {
            assert!(
                lock.try_lock().is_ok(),
                "{stage} ran while the polled runtime wait future still held the lock"
            );
        }
        self.log.lock().unwrap().push(stage.to_string());
        crate::direct_input::test_support::log_drop(&self.drop_log, stage);
        match self.failures.iter().find(|(name, _)| *name == stage) {
            Some((_, detail)) => Err(anyhow::anyhow!("{detail}")),
            None => Ok(()),
        }
    }
}

impl ExecTeardown for StubTeardown {
    async fn stop_and_wait(&self) -> Result<()> {
        self.stage("stop")?;
        self.hold("stop").await;
        Ok(())
    }
    async fn stop_only(&self) -> Result<()> {
        self.stage("stop-only")?;
        self.hold("stop-only").await;
        Ok(())
    }
    async fn kill_with_timeout(&self, _timeout: Duration) -> Result<()> {
        self.stage("kill")?;
        self.hold("kill").await;
        Ok(())
    }
    async fn wait(&self) -> Result<()> {
        self.stage("reap")?;
        self.hold("reap").await;
        Ok(())
    }
    async fn remove(&self) -> Result<()> {
        self.stage("remove")?;
        self.hold("remove").await;
        Ok(())
    }
}

fn stub_context(operation: StreamOperation) -> ExecContext<'static> {
    // The operation is the single policy these cases drive: a tool stream keeps
    // its code-only, best-effort contract; a direct one reports guest identity
    // and checks its sinks.
    ExecContext {
        image: "stub-image",
        log_dir: "/logs/stub-sandbox",
        operation,
    }
}

/// The two guest sinks of one stream run, named so they cannot be swapped.
struct StreamSinks<'a, O = StubSink, E = StubSink> {
    stdout: &'a mut O,
    stderr: &'a mut E,
}

/// The caller-owned drop receipts a teardown asserts against.
struct StreamReceipts {
    handle: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl StreamReceipts {
    fn none() -> Self {
        Self { handle: None }
    }
}

/// How a stubbed exec was launched, and what the SDK reports for it.
///
/// One named value for the two facts every assertion reads together: the
/// policy the session runs under (which decides stdin ownership, sink checks
/// and whether a guest report is read at all) and what the accessor returns.
///
/// The rows are the two streamed operations only: these cases drive
/// [`stream_exec_with_cleanup`], and the attach and PTY modes never reach it.
#[derive(Clone, Copy)]
struct StreamLaunch {
    /// The one policy for this stream.
    operation: StreamOperation,
    /// What the SDK publishes for this exec, exactly as the accessor returns
    /// it, so a hostile number can be driven through the same path.
    termination_signal: Option<i32>,
}

impl StreamLaunch {
    /// A catalog/legacy stream: never a reported identity.
    fn catalog() -> Self {
        Self {
            operation: StreamOperation::Tool,
            termination_signal: None,
        }
    }

    /// A direct stream with the guest report the SDK accessor returns.
    fn direct(termination_signal: Option<i32>) -> Self {
        Self {
            operation: StreamOperation::Direct,
            termination_signal,
        }
    }
}

/// Drive the production wrapper with a queued event list.
async fn run_stream(
    teardown: &StubTeardown,
    events: Vec<microsandbox::sandbox::exec::ExecEvent>,
    sinks: StreamSinks<'_>,
    launch: StreamLaunch,
) -> Result<i32> {
    let mut supervision = Supervision::legacy();
    run_stream_full(
        teardown,
        events,
        sinks,
        StreamReceipts::none(),
        &mut supervision,
        RecordingControl::default(),
        launch,
    )
    .await
}

/// [`run_stream`] with caller-owned drop receipts for the event handle and
/// the polled runtime wait future, so a teardown can assert both were
/// released before it ran.
async fn run_stream_with_receipt(
    teardown: &StubTeardown,
    events: Vec<microsandbox::sandbox::exec::ExecEvent>,
    sinks: StreamSinks<'_>,
    launch: StreamLaunch,
    receipts: StreamReceipts,
) -> Result<i32> {
    let mut supervision = Supervision::legacy();
    run_stream_full(
        teardown,
        events,
        sinks,
        receipts,
        &mut supervision,
        RecordingControl::default(),
        launch,
    )
    .await
}

/// The whole production wrapper with every seam a test drives: the event
/// handle's control transport and the session's supervision.
///
/// Every argument is a separate seam (teardown, events, sinks, drop receipts,
/// supervision, signal transport, launch policy and identity), so the count is
/// the coverage. The facts about *what* was launched are one value,
/// [`StreamLaunch`].
#[allow(clippy::too_many_arguments)]
async fn run_stream_full(
    teardown: &StubTeardown,
    events: Vec<microsandbox::sandbox::exec::ExecEvent>,
    sinks: StreamSinks<'_>,
    receipts: StreamReceipts,
    supervision: &mut Supervision,
    signalled: RecordingControl,
    launch: StreamLaunch,
) -> Result<i32> {
    let StreamLaunch {
        operation,
        termination_signal,
    } = launch;
    let (sender, receiver) = tokio::sync::mpsc::channel(events.len().max(1) + 1);
    for event in events {
        sender.send(event).await.unwrap();
    }
    drop(sender);
    // An operation that forwards input gets a real sink, so the take and the pump
    // are exercised; a tool launch gets none, exactly as the SDK provides none
    // for an exec that never asked for a pipe.
    let stdin = operation.forwards_input().then(|| {
        let (send, _receipts) = Receipts::channel();
        GatedGuestStdin::auto_accept(send)
    });
    let handle = TrackingEvents {
        events: receiver,
        stdin,
        stdin_takes: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        dropped: receipts
            .handle
            .unwrap_or_else(|| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))),
        drop_log: teardown.drop_log(),
        signalled,
        termination_signal,
    };
    let runtime_exit: RuntimeExit<'_> = runtime_never_exits();
    let StreamSinks { stdout, stderr } = sinks;
    // These tests assert the *status* a session reports, so they need only the
    // guest-end half of the table. A forced end never reaches the SDK accessor
    // at all: it is `SessionEnd::Forced`, built from the supervision decision,
    // and the subprocess harness in `main.rs` is what asserts that end.
    stream_exec_with_cleanup(
        teardown,
        handle,
        runtime_exit,
        || InputSource::new(std::io::empty()),
        ExecOutput { stdout, stderr },
        stub_context(operation),
        supervision,
    )
    .await
    .map(SessionEnd::exit_status)
}

/// A real `ExitStatus` for a fake runtime exit; the SDK type has no public
/// constructor.
fn exit_status(code: i32) -> std::process::ExitStatus {
    std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("exit {code}"))
        .status()
        .expect("spawn stub exit process")
}

/// A `RuntimeExit` the test releases through a channel, and that records
/// every poll and its own drop — so a test proves the *polled* wait future
/// was cancelled, not merely that the handle was.
///
/// It can also model the child-handle mutex the real wait holds: given a
/// `gate` lock it acquires that lock on its first poll, announces the
/// acquisition once, and keeps the guard until it is dropped. A teardown that
/// shares the lock then proves the release order by the lock being free, not
/// by a flag someone remembered to set.
struct ControlledRuntimeExit {
    receiver: Option<
        tokio::sync::oneshot::Receiver<microsandbox::MicrosandboxResult<std::process::ExitStatus>>,
    >,
    polled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    drop_log: crate::direct_input::test_support::DropLog,
    gate: Option<RuntimeGate>,
    acquired: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// The lock a wait future and its teardown both need, plus the one-shot that
/// reports real acquisition to the driver.
struct RuntimeGate {
    lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    acquired: Option<tokio::sync::oneshot::Sender<()>>,
    /// The caller's own drop receipt, so its teardown can assert the release.
    dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl std::future::Future for ControlledRuntimeExit {
    type Output = microsandbox::MicrosandboxResult<std::process::ExitStatus>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.polled.store(true, std::sync::atomic::Ordering::SeqCst);
        if self.acquired.is_none()
            && let Some(gate) = self.gate.take()
        {
            match std::sync::Arc::clone(&gate.lock).try_lock_owned() {
                Ok(guard) => {
                    self.acquired = Some(guard);
                    // Announced only now, with the guard in hand: this is the
                    // driver's proof that the wait really is armed.
                    if let Some(acquired) = gate.acquired {
                        let _ = acquired.send(());
                    }
                }
                // Someone else holds it: put the gate back and stay pending.
                // This case only re-polls when something else in the `select!`
                // wakes the task, which is enough for the release-order case
                // that uses it.
                Err(_) => {
                    self.gate = Some(gate);
                    return std::task::Poll::Pending;
                }
            }
        }
        let Some(receiver) = self.receiver.as_mut() else {
            return std::task::Poll::Pending;
        };
        match std::pin::Pin::new(receiver).poll(context) {
            std::task::Poll::Ready(Ok(status)) => std::task::Poll::Ready(status),
            // The test dropped the sender: the sandbox never exits.
            std::task::Poll::Ready(Err(_)) => {
                self.receiver = None;
                std::task::Poll::Pending
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl Drop for ControlledRuntimeExit {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        crate::direct_input::test_support::log_drop(&self.drop_log, "runtime");
    }
}

/// An output sink that records bytes and announces every flush, so a test
/// can require that guest output reached the host *before* it released the
/// next event — the temporal oracle a buffer-until-exit implementation
/// cannot pass.
struct ReceiptSink {
    stream: GuestStream,
    bytes: Vec<u8>,
    fail_write: Option<std::io::ErrorKind>,
    receipts: tokio::sync::mpsc::UnboundedSender<crate::direct_input::test_support::Receipt>,
}

impl ReceiptSink {
    fn new(
        stream: GuestStream,
        receipts: tokio::sync::mpsc::UnboundedSender<crate::direct_input::test_support::Receipt>,
    ) -> Self {
        Self {
            stream,
            bytes: Vec::new(),
            fail_write: None,
            receipts,
        }
    }

    fn failing_write(
        stream: GuestStream,
        kind: std::io::ErrorKind,
        receipts: tokio::sync::mpsc::UnboundedSender<crate::direct_input::test_support::Receipt>,
    ) -> Self {
        Self {
            fail_write: Some(kind),
            ..Self::new(stream, receipts)
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl tokio::io::AsyncWrite for ReceiptSink {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if let Some(kind) = self.fail_write {
            return std::task::Poll::Ready(Err(std::io::Error::new(kind, "stub write")));
        }
        self.bytes.extend_from_slice(buffer);
        std::task::Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let _ = self
            .receipts
            .send(crate::direct_input::test_support::Receipt::Flushed {
                stream: self.stream.name(),
                total: self.bytes.len(),
            });
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// The test's handle on a live stream run: every resource it releases and
/// every receipt it waits for.
struct LiveControls {
    events: tokio::sync::mpsc::Sender<microsandbox::sandbox::exec::ExecEvent>,
    runtime: Option<
        tokio::sync::oneshot::Sender<microsandbox::MicrosandboxResult<std::process::ExitStatus>>,
    >,
    steps: Option<tokio::sync::mpsc::UnboundedSender<crate::direct_input::test_support::SinkStep>>,
    receipts: crate::direct_input::test_support::Receipts,
    stdin_takes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    runtime_polled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl LiveControls {
    /// Queue one exec event, waiting for room.
    async fn send(&mut self, event: microsandbox::sandbox::exec::ExecEvent) {
        self.events
            .send(event)
            .await
            .expect("the lifecycle is alive");
    }

    /// Release the guest's exit, only when the test has already seen the
    /// receipt proving the state it claims to exercise.
    async fn exit(&mut self, code: i32) {
        self.send(microsandbox::sandbox::exec::ExecEvent::Exited { code })
            .await
    }

    /// Resolve the runtime wait future.
    fn runtime_exit(&mut self, code: i32) {
        self.runtime
            .take()
            .expect("the runtime exit is released once")
            .send(Ok(exit_status(code)))
            .expect("the lifecycle is alive");
    }

    fn release(&self, step: crate::direct_input::test_support::SinkStep) {
        self.steps
            .as_ref()
            .expect("this run has a guest stdin sink")
            .send(step)
            .expect("the sink outlives its steps");
    }

    async fn expect(
        &mut self,
        label: &str,
        matches: impl Fn(&crate::direct_input::test_support::Receipt) -> bool,
    ) {
        self.receipts.expect(label, matches).await;
    }

    fn history(&mut self) -> &[crate::direct_input::test_support::Receipt] {
        self.receipts.history()
    }
}

/// Start a live stream run: the lifecycle future plus the controls that
/// release exec events, the runtime exit and the sink's steps.
///
/// Nothing is prequeued: an event (including `Exited`) may only be released
/// after the test has received proof that the state it exercises exists.
fn live_stream<'a, R, O, E>(
    teardown: &'a StubTeardown,
    sinks: StreamSinks<'a, O, E>,
    operation: StreamOperation,
    input: InputSource<R>,
    stdin: Option<crate::direct_input::test_support::GatedGuestStdin>,
    receipts: crate::direct_input::test_support::Receipts,
) -> (
    LiveControls,
    impl std::future::Future<Output = Result<i32>> + 'a,
)
where
    R: std::io::Read + Send + 'static,
    O: tokio::io::AsyncWrite + Unpin,
    E: tokio::io::AsyncWrite + Unpin,
{
    live_stream_gated(
        teardown, sinks, operation, input, stdin, receipts, None, None,
    )
}

/// [`live_stream`] whose wait future first acquires a lock the teardown shares,
/// announcing the real acquisition once — the release-order case, where "the
/// wait was dropped" is the lock being free rather than a flag.
///
/// `handle_dropped` is the caller's own handle-release receipt, for a test whose
/// teardown asserts it at every stage.
#[allow(clippy::too_many_arguments)]
fn live_stream_gated<'a, R, O, E>(
    teardown: &'a StubTeardown,
    sinks: StreamSinks<'a, O, E>,
    operation: StreamOperation,
    input: InputSource<R>,
    stdin: Option<crate::direct_input::test_support::GatedGuestStdin>,
    receipts: crate::direct_input::test_support::Receipts,
    gate: Option<RuntimeGate>,
    handle_dropped: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> (
    LiveControls,
    impl std::future::Future<Output = Result<i32>> + 'a,
)
where
    R: std::io::Read + Send + 'static,
    O: tokio::io::AsyncWrite + Unpin,
    E: tokio::io::AsyncWrite + Unpin,
{
    let (events, events_receiver) = tokio::sync::mpsc::channel(8);
    let (runtime, runtime_receiver) = tokio::sync::oneshot::channel();
    let stdin = stdin.map(|sink| sink.logging_drops(teardown.drop_log()));
    let steps = stdin
        .as_ref()
        .map(crate::direct_input::test_support::GatedGuestStdin::steps);
    let stdin_takes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let runtime_polled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handle = TrackingEvents {
        events: events_receiver,
        stdin,
        stdin_takes: std::sync::Arc::clone(&stdin_takes),
        dropped: handle_dropped
            .unwrap_or_else(|| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))),
        drop_log: teardown.drop_log(),
        signalled: RecordingControl::default(),
        termination_signal: None,
    };
    let dropped = gate
        .as_ref()
        .map(|gate| std::sync::Arc::clone(&gate.dropped))
        .unwrap_or_else(|| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let runtime_exit: RuntimeExit<'_> = Box::pin(ControlledRuntimeExit {
        receiver: Some(runtime_receiver),
        polled: std::sync::Arc::clone(&runtime_polled),
        dropped,
        drop_log: teardown.drop_log(),
        gate,
        acquired: None,
    });
    let StreamSinks { stdout, stderr } = sinks;
    let output = ExecOutput { stdout, stderr };
    let controls = LiveControls {
        events,
        runtime: Some(runtime),
        steps,
        receipts,
        stdin_takes,
        runtime_polled,
    };
    // No handlers and no arrivals: these tests drive the loop through its
    // events, input and sink steps. Supervision arrives in its own harness.
    let lifecycle = async move {
        let mut supervision = Supervision::legacy();
        stream_exec_with_cleanup(
            teardown,
            handle,
            runtime_exit,
            // The reader is created only when the lifecycle asks for it; a tool
            // operation never does.
            move || input,
            output,
            stub_context(operation),
            &mut supervision,
        )
        .await
        .map(SessionEnd::exit_status)
    };
    (controls, lifecycle)
}

#[tokio::test]
async fn a_direct_sink_failure_is_a_launcher_failure_and_never_a_guest_success() {
    use microsandbox::sandbox::exec::ExecEvent;
    for (stream, then_flush, expected) in [
        ("stdout", false, "writing guest stdout failed"),
        ("stdout", true, "flushing guest stdout failed"),
        ("stderr", false, "writing guest stderr failed"),
        ("stderr", true, "flushing guest stderr failed"),
    ] {
        let teardown = StubTeardown::new();
        let mut stdout = StubSink::default();
        let mut stderr = StubSink::default();
        let bytes = b"secret-payload".to_vec().into();
        let sink = match stream {
            "stdout" => &mut stdout,
            _ => &mut stderr,
        };
        if then_flush {
            sink.flush_error = Some(std::io::ErrorKind::BrokenPipe);
        } else {
            // A real `write_all` partial-write schedule: the first poll
            // accepts three bytes and a later poll fails.
            *sink = StubSink::partial_then_error(3, std::io::ErrorKind::BrokenPipe);
        }
        let event = match stream {
            "stdout" => ExecEvent::Stdout(bytes),
            _ => ExecEvent::Stderr(bytes),
        };
        let result = run_stream(
            &teardown,
            vec![event, ExecEvent::Exited { code: 0 }],
            StreamSinks {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            StreamLaunch::direct(None),
        )
        .await;
        // A checked sink failure is an error; a queued Exited(0) never
        // overwrites it.
        assert!(result.is_err(), "{stream}");
        let message = format!("{:#}", result.unwrap_err());
        assert!(message.contains(expected), "{stream}: {message}");
        // No guest payload bytes appear in the diagnostic…
        assert!(!message.contains("secret-payload"), "{stream}: {message}");
        // …the write failure followed a real partial write, not a
        // zero-byte refusal…
        let accepted = match stream {
            "stdout" => &stdout.accepted,
            _ => &stderr.accepted,
        };
        let expected_accepted: &[u8] = if then_flush {
            b"secret-payload"
        } else {
            b"sec"
        };
        assert_eq!(accepted, expected_accepted, "{stream}");
        // …and the real teardown ran, in order.
        assert_eq!(teardown.log(), ["stop", "remove"], "{stream}");
    }
}

#[tokio::test]
async fn the_legacy_sink_policy_keeps_a_guest_status_and_still_tries_flush() {
    use microsandbox::sandbox::exec::ExecEvent;
    let teardown = StubTeardown::new();
    let mut stdout = StubSink {
        write_steps: vec![Err(std::io::ErrorKind::BrokenPipe)],
        ..StubSink::default()
    };
    let mut stderr = StubSink {
        flush_error: Some(std::io::ErrorKind::BrokenPipe),
        ..StubSink::default()
    };
    let result = run_stream(
        &teardown,
        vec![
            ExecEvent::Stdout(b"out".to_vec().into()),
            ExecEvent::Stderr(b"err".to_vec().into()),
            ExecEvent::Exited { code: 7 },
        ],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamLaunch::catalog(),
    )
    .await;
    assert_eq!(result.unwrap(), 7);
    // Flush is still attempted after the failed write, exactly as before.
    assert_eq!(stdout.flushes, 1);
    assert_eq!(stderr.flushes, 0);
    assert_eq!(stderr.accepted, b"err");
}

#[tokio::test]
async fn a_stream_that_ends_without_exited_is_a_bounded_primary_failure() {
    use microsandbox::sandbox::exec::ExecEvent;
    let teardown = StubTeardown::new();
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let result = run_stream(
        &teardown,
        vec![ExecEvent::Stdout(b"partial".to_vec().into())],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamLaunch::direct(None),
    )
    .await;
    let message = format!("{:#}", result.unwrap_err());
    assert!(
        message.contains("event stream ended without Exited"),
        "{message}"
    );
    assert!(message.contains("/logs/stub-sandbox"), "{message}");
    assert_eq!(teardown.log(), ["stop", "remove"]);
}

/// A post-boot failure between "a sandbox exists" and the exec error path
/// must not escape with the VM still running: a direct launch tears it down
/// and reports the failure, a legacy launch returns it unchanged.
#[tokio::test]
async fn a_post_boot_failure_tears_a_direct_launch_down_and_never_a_legacy_one() {
    // Direct: a failed notice runs the existing teardown and reports the
    // notice's own failure first. Both direct modes, because the guard reads the
    // mode and not a separate flag.
    for mode in [ExecutionMode::DirectPty, ExecutionMode::DirectStream] {
        let teardown = StubTeardown::new();
        let error = live_launch_result::<()>(
            Err(anyhow::anyhow!("writing the launch notice")),
            mode,
            &teardown,
            "/logs/stub-sandbox",
        )
        .await
        .expect_err("a failed notice is a failure");
        let text = format!("{error:#}");
        assert!(
            text.starts_with("writing the launch notice"),
            "{mode:?}: {text}"
        );
        assert!(text.contains("/logs/stub-sandbox"), "{mode:?}: {text}");
        assert_eq!(
            teardown.log(),
            ["stop", "remove"],
            "{mode:?}: a direct failure runs the one existing teardown"
        );

        // Direct: a teardown that also fails keeps the notice first and appends
        // the cleanup failure, exactly as a failed exec does.
        let teardown = StubTeardown::new().failing_at("stop", "stop refused");
        let error = live_launch_result::<()>(
            Err(anyhow::anyhow!("writing the launch notice")),
            mode,
            &teardown,
            "/logs/stub-sandbox",
        )
        .await
        .expect_err("a failed notice is a failure");
        let text = format!("{error:#}");
        assert!(
            text.starts_with("writing the launch notice"),
            "{mode:?}: {text}"
        );
        assert!(
            text.contains("cleanup failed: stop: stop refused"),
            "{mode:?}: {text}"
        );
    }

    // Legacy: untouched — no teardown here, because its cleanup belongs to
    // its own (unchanged) paths. Both legacy modes.
    for mode in [ExecutionMode::ToolAttach, ExecutionMode::ToolStream] {
        let teardown = StubTeardown::new();
        let error = live_launch_result::<()>(
            Err(anyhow::anyhow!("writing the launch notice")),
            mode,
            &teardown,
            "/logs/stub-sandbox",
        )
        .await
        .expect_err("a failed notice is a failure");
        assert_eq!(format!("{error:#}"), "writing the launch notice");
        assert!(teardown.log().is_empty(), "{mode:?}: {:?}", teardown.log());
    }

    // Successes pass through unchanged for all four routes.
    for mode in [
        ExecutionMode::ToolAttach,
        ExecutionMode::ToolStream,
        ExecutionMode::DirectPty,
        ExecutionMode::DirectStream,
    ] {
        let teardown = StubTeardown::new();
        assert_eq!(
            live_launch_result(Ok(7), mode, &teardown, "/logs/stub-sandbox")
                .await
                .unwrap(),
            7
        );
        assert!(teardown.log().is_empty(), "{mode:?}");
    }
}

#[tokio::test]
async fn a_known_guest_status_survives_cleanup_and_a_cleanup_failure_does_not() {
    use microsandbox::sandbox::exec::ExecEvent;
    // Clean cleanup: the guest status is the result and the shared
    // after-exit cleanup accepts it.
    let teardown = StubTeardown::new();
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let exit = run_stream(
        &teardown,
        vec![ExecEvent::Exited { code: 7 }],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamLaunch::direct(None),
    )
    .await
    .unwrap();
    assert_eq!(exit, 7);
    let cleanup = cleanup_exec_sandbox(&teardown).await;
    assert!(cleanup.is_ok());
    assert!(cleanup_after_exit("probe", exit, cleanup).is_ok());

    // A stop failure escalates to kill+reap, is reported, and makes the
    // known guest status a launcher failure.
    let failing = StubTeardown::failing("stop", "stop went wrong");
    let exit = run_stream(
        &failing,
        vec![ExecEvent::Exited { code: 0 }],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamLaunch::direct(None),
    )
    .await
    .unwrap();
    assert_eq!(exit, 0);
    let cleanup = cleanup_exec_sandbox(&failing).await;
    let error = format!(
        "{:#}",
        cleanup_after_exit("probe", exit, cleanup).unwrap_err()
    );
    assert!(error.contains("guest command `probe` exited 0"), "{error}");
    assert!(error.contains("stop: stop went wrong"), "{error}");
    assert_eq!(failing.log(), ["stop", "kill", "reap", "remove"]);
}

/// The forced mode is the same owner with the graceful stop skipped: a
/// guest the launcher has already decided to kill must not get
/// `EXEC_STOP_TIMEOUT` worth of asking, and that skipped stop must not be
/// recorded as a cleanup failure the shutdown caused itself.
#[tokio::test]
async fn a_forced_teardown_kills_reaps_and_removes_without_a_graceful_stop() {
    let teardown = StubTeardown::new();
    let failures = cleanup_exec_sandbox_failures(&teardown, TeardownMode::Forced).await;
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(teardown.log(), ["kill", "reap", "remove"]);

    // The ordinary path is unchanged, and its failed stop is still recorded:
    // that is a genuine failure a later successful kill must not erase.
    let ordinary = StubTeardown::failing("stop", "stop went wrong");
    let failures = cleanup_exec_sandbox_failures(&ordinary, TeardownMode::Ordinary).await;
    assert_eq!(failures, ["stop: stop went wrong".to_string()]);
    assert_eq!(ordinary.log(), ["stop", "kill", "reap", "remove"]);
}

fn forced(signal: i32) -> crate::host_signals::ForcedShutdown {
    crate::host_signals::ForcedShutdown::for_test(crate::host_signals::HostSignal::for_test(signal))
}

/// A forwarded host signal reaches the guest through the **production** loop,
/// driven by a stub control rather than by a booted sandbox.
///
/// The stub is the point: the transport used to be an `Option` whose only `None`
/// was a test stub, so forwarding through the streaming loop was a path no test
/// could take. The guest still ends with its own status, which is the row the
/// status table keeps for a handled signal.
#[tokio::test]
async fn a_forwarded_host_signal_reaches_the_guest_through_the_streaming_loop() {
    use microsandbox::sandbox::exec::ExecEvent;
    let teardown = StubTeardown::new();
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let signalled = RecordingControl::default();
    let (arrivals, arrival_queue) = tokio::sync::mpsc::unbounded_channel();
    arrivals
        .send(crate::host_signals::HostSignal::for_test(libc::SIGINT))
        .expect("queue the arrival");
    let mut supervision = Supervision::for_test(arrival_queue, std::time::Duration::from_secs(30));
    let exit = run_stream_full(
        &teardown,
        vec![ExecEvent::Exited { code: 42 }],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamReceipts::none(),
        &mut supervision,
        signalled.clone(),
        StreamLaunch::direct(None),
    )
    .await
    .expect("a handled signal leaves the guest's own status");
    assert_eq!(exit, 42, "the guest's own status is reported, not 130");
    assert_eq!(
        signalled.signals(),
        [libc::SIGINT],
        "the guest must have been told, once, with the signal's own number"
    );
}

/// The shared streaming lifecycle must not change a catalog launch.
///
/// The same guest report — raw code `-1`, signal `15` — is delivered twice:
/// a direct launch reports the guest's own `128 + 15`, a legacy one keeps the
/// raw code, so `-1` stays `-1` (`exit(-1)`, status 255).
#[tokio::test]
async fn only_a_direct_streaming_launch_reports_a_guest_signal() {
    use microsandbox::sandbox::exec::ExecEvent;

    let teardown = StubTeardown::new();
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let direct = run_stream_full(
        &teardown,
        vec![ExecEvent::Exited { code: -1 }],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamReceipts::none(),
        &mut Supervision::legacy(),
        RecordingControl::default(),
        StreamLaunch::direct(Some(libc::SIGTERM)),
    )
    .await
    .expect("a guest-reported signal is an ordinary guest end");
    assert_eq!(direct, 143, "a direct launch reports 128 + guest signal");

    let teardown = StubTeardown::new();
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let legacy = run_stream_full(
        &teardown,
        vec![ExecEvent::Exited { code: -1 }],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamReceipts::none(),
        &mut Supervision::legacy(),
        RecordingControl::default(),
        StreamLaunch {
            operation: StreamOperation::Tool,
            termination_signal: Some(libc::SIGTERM),
        },
    )
    .await
    .expect("a legacy launch reports the code it always did");
    assert_eq!(
        legacy, -1,
        "a catalog launch keeps the raw code even when the runtime reports identity"
    );
}

/// A guest-supplied signal number is validated where it enters the launcher.
///
/// The number crosses the runtime boundary as an `i32` the guest controls, and
/// `128 + N` used to be arithmetic on it directly: `-128` reported success and
/// `i32::MAX` panicked in a debug build. Every out-of-range value must be read
/// as "no identity" so the raw code still passes through.
#[tokio::test]
async fn only_a_valid_reported_signal_becomes_a_status_on_a_direct_stream() {
    use microsandbox::sandbox::exec::ExecEvent;

    for reported in [0, -1, -128, 128, 200, i32::MAX, i32::MIN] {
        let teardown = StubTeardown::new();
        let mut stdout = StubSink::default();
        let mut stderr = StubSink::default();
        let status = run_stream_full(
            &teardown,
            vec![ExecEvent::Exited { code: -1 }],
            StreamSinks {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            StreamReceipts::none(),
            &mut Supervision::legacy(),
            RecordingControl::default(),
            StreamLaunch::direct(Some(reported)),
        )
        .await
        .expect("a guest end is a status, whatever the metadata says");
        assert_eq!(
            status, -1,
            "a reported signal of {reported} is not an identity: the guest's own \
                 code must pass through, not `128 + N`"
        );
    }

    // The valid control: the same path does report a real signal.
    let teardown = StubTeardown::new();
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let status = run_stream_full(
        &teardown,
        vec![ExecEvent::Exited { code: -1 }],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamReceipts::none(),
        &mut Supervision::legacy(),
        RecordingControl::default(),
        StreamLaunch::direct(Some(libc::SIGTERM)),
    )
    .await
    .expect("a valid reported signal is an ordinary guest end");
    assert_eq!(status, 143, "128 + the guest's own SIGTERM");
}

/// A signalled guest whose teardown fails is still a failure (125): the
/// cleanup failure outranks the `128 + N` the status would otherwise earn.
#[tokio::test]
async fn a_signalled_guest_with_a_failed_cleanup_is_a_failure() {
    let failing = StubTeardown::failing("remove", "remove failed");
    let error = after_session(
        &failing,
        SessionEnd::Guest {
            code: -1,
            signal: GuestSignal::reported(Some(libc::SIGTERM)),
        },
        "probe",
    )
    .await
    .expect_err("a cleanup failure is not a status");
    assert!(
        error.to_string().contains("exited 143"),
        "the diagnostic names the status the table assigns: {error:#}"
    );
    assert!(
        error.to_string().contains("could not be cleaned up"),
        "the cleanup failure must be the reported cause: {error:#}"
    );

    let teardown = StubTeardown::new();
    let exit = after_session(
        &teardown,
        SessionEnd::Guest {
            code: -1,
            signal: GuestSignal::reported(Some(libc::SIGTERM)),
        },
        "probe",
    )
    .await
    .expect("a clean teardown is a status");
    assert_eq!(exit, 143);
    assert_eq!(
        teardown.log(),
        ["stop", "remove"],
        "a signalled guest is an ordinary guest end, not a forced one"
    );
}

/// `128 + N` when the teardown worked, `125` (an `Err`) when it genuinely
/// failed — a cleanup failure outranks the signal convention, and an
/// *expected* escalation never counts as one.
#[tokio::test]
async fn a_forced_shutdown_reports_its_signal_unless_the_teardown_failed() {
    let teardown = StubTeardown::new();
    let exit = forced_after_session(&teardown, forced(libc::SIGTERM), "probe")
        .await
        .expect("a clean forced teardown is a status, not a failure");
    assert_eq!(exit, 143);
    assert_eq!(teardown.log(), ["kill", "reap", "remove"]);

    let failing = StubTeardown::failing("kill", "kill failed");
    let error = forced_after_session(&failing, forced(libc::SIGINT), "probe")
        .await
        .expect_err("a genuine teardown failure is 125");
    let text = format!("{error:#}");
    assert!(text.contains("interrupted by signal 2"), "{text}");
    assert!(text.contains("exit 130"), "{text}");
    assert!(text.contains("kill: kill failed"), "{text}");
    // The failure names what failed and still removed the sandbox.
    assert_eq!(failing.log(), ["kill", "reap", "remove"]);
}

#[tokio::test]
async fn every_cleanup_step_is_attempted_and_each_failure_is_reported_in_order() {
    let teardown = StubTeardown::new()
        .failing_at("stop", "stop failed")
        .failing_at("kill", "kill failed")
        .failing_at("reap", "reap failed")
        .failing_at("remove", "remove failed");
    let cleanup = cleanup_exec_sandbox(&teardown).await;
    let message = format!("{:#}", cleanup.unwrap_err());
    assert_eq!(teardown.log(), ["stop", "kill", "reap", "remove"]);
    for expected in [
        "stop: stop failed",
        "kill: kill failed",
        "reap: reap failed",
        "remove: remove failed",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    // A removal failure after a mostly-successful stop is still an error.
    let removal = StubTeardown::failing("remove", "removal failed");
    let message = format!("{:#}", cleanup_exec_sandbox(&removal).await.unwrap_err());
    assert!(message.contains("remove: removal failed"), "{message}");
    assert_eq!(removal.log(), ["stop", "remove"]);
}

#[tokio::test]
async fn a_primary_sink_failure_and_a_cleanup_failure_keep_both_diagnostics() {
    use microsandbox::sandbox::exec::ExecEvent;
    let teardown = StubTeardown::failing("remove", "removal failed");
    let mut stdout = StubSink {
        write_steps: vec![Err(std::io::ErrorKind::BrokenPipe)],
        ..StubSink::default()
    };
    let mut stderr = StubSink::default();
    let result = run_stream(
        &teardown,
        vec![
            ExecEvent::Stdout(b"x".to_vec().into()),
            ExecEvent::Exited { code: 0 },
        ],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamLaunch::direct(None),
    )
    .await;
    let message = format!("{:#}", result.unwrap_err());
    let primary = message.find("writing guest stdout failed").unwrap();
    let cleanup = message.find("cleanup failed").unwrap();
    assert!(primary < cleanup, "{message}");
    assert!(message.contains("remove: removal failed"), "{message}");
    assert!(
        message.contains("full logs: /logs/stub-sandbox"),
        "{message}"
    );
}

#[tokio::test]
async fn the_exec_handle_is_dropped_before_any_teardown_step() {
    use microsandbox::sandbox::exec::ExecEvent;
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let teardown = StubTeardown::new()
        .tracking_handle(dropped.clone())
        .failing_at("remove", "removal failed");
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let result = run_stream_with_receipt(
        &teardown,
        vec![
            ExecEvent::Stdout(b"x".to_vec().into()),
            ExecEvent::Exited { code: 3 },
        ],
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamLaunch::catalog(),
        StreamReceipts {
            handle: Some(dropped.clone()),
        },
    )
    .await;
    assert_eq!(result.unwrap(), 3);
    // The known guest status hands teardown to the shared cleanup path; the
    // teardown's own stage assertion requires the handle to be gone first.
    let cleanup = cleanup_exec_sandbox(&teardown).await;
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(teardown.log(), ["stop", "remove"]);
    assert!(cleanup.is_err(), "the injected removal failure is reported");
}

/// A teardown step left pending is cancelled by its bounded deadline, every
/// later step still runs, and both exec handles the lifecycle owns — the
/// event handle **and** the polled runtime wait future — are released before
/// any teardown step begins. Paused time makes the real 10 s deadline
/// deterministic instead of a slow sleep.
///
/// The wait future's release is measured by the **lock it acquires**, which the
/// teardown shares: each stage asserts the lock is free, so a completed join
/// cannot be confused with a flag someone set early. The events are queued by
/// the driver only after the wait has really acquired the lock.
#[tokio::test(start_paused = true)]
async fn a_pending_teardown_step_hits_its_deadline_after_both_exec_handles_are_dropped() {
    use microsandbox::sandbox::exec::ExecEvent;
    let handle_dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let runtime_dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let runtime_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    let (acquired, wait_acquired) = tokio::sync::oneshot::channel();
    let teardown = StubTeardown::new()
        .tracking_handle(handle_dropped.clone())
        .tracking_runtime(runtime_dropped.clone())
        .tracking_runtime_lock(std::sync::Arc::clone(&runtime_lock))
        .pending_at("stop")
        .failing_at("remove", "removal failed");
    let mut stdout = StubSink::default();
    let mut stderr = StubSink {
        flush_error: Some(std::io::ErrorKind::BrokenPipe),
        ..StubSink::default()
    };
    let (send, receipts) = Receipts::channel();
    let (sink, _) = GatedGuestStdin::new(send);
    let (mut live, lifecycle) = live_stream_gated(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(std::io::empty()),
        Some(sink),
        receipts,
        Some(RuntimeGate {
            lock: std::sync::Arc::clone(&runtime_lock),
            acquired: Some(acquired),
            dropped: std::sync::Arc::clone(&runtime_dropped),
        }),
        Some(std::sync::Arc::clone(&handle_dropped)),
    );
    let driver = async {
        wait_acquired
            .await
            .expect("the wait future acquired the teardown's lock");
        live.send(ExecEvent::Stderr(b"err".to_vec().into())).await;
        live.exit(0).await;
    };
    let (outcome, ()) = join_bounded("pending-teardown", lifecycle, driver).await;
    let message = format!(
        "{:#}",
        outcome.expect_err("a failed flush outranks the guest's own status")
    );
    // The primary failure stays first, the deadline and the later removal
    // failure follow in operation order.
    assert!(
        message.contains("flushing guest stderr failed"),
        "{message}"
    );
    assert!(
        message.contains(&format!("stop: timed out after {EXEC_STOP_TIMEOUT:?}")),
        "{message}"
    );
    assert!(message.contains("remove: removal failed"), "{message}");
    assert_eq!(teardown.log(), ["stop", "kill", "reap", "remove"]);
    assert_eq!(
        teardown.drops(),
        [
            "sink", "runtime", "handle", "stop", "kill", "reap", "remove"
        ]
    );
    // Both receipts were observed by the teardown's own stage assertion; the
    // reads here keep the requirement visible in this test too.
    assert!(handle_dropped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(runtime_dropped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(runtime_lock.try_lock().is_ok());
}
// ── Direct streamed input: the lifecycle owns the pump (#399) ──────────
//
// Every test releases exec events, the runtime exit and the sink's steps
// only after it has received the receipt proving the state it exercises.
// Nothing is prequeued, and no test synchronises with a sleep.

/// How long one lifecycle may take before its join counts as a teardown
/// hang. Every release in these tests is receipt-driven, so nothing here is
/// "slow work": without the deadline one wedged run stalls the suite.
const LIFECYCLE_DEADLINE: Duration = Duration::from_secs(30);

/// [`tokio::join`] the lifecycle with its driver under an outer deadline,
/// so a teardown that never returns fails the test instead of hanging it.
async fn join_bounded<L, D>(label: &str, lifecycle: L, driver: D) -> (Result<i32>, D::Output)
where
    L: std::future::Future<Output = Result<i32>>,
    D: std::future::Future,
{
    match tokio::time::timeout(LIFECYCLE_DEADLINE, async move {
        tokio::join!(lifecycle, driver)
    })
    .await
    {
        Ok(joined) => joined,
        Err(_) => panic!(
            "{label}: the lifecycle and its driver did not finish within \
                 {LIFECYCLE_DEADLINE:?} (teardown hang)"
        ),
    }
}

/// Release a test's reader thread and observe it exit, bounded. Every
/// helper thread a test starts is released *and* observed (plan §6), so a
/// reader that never exits fails here instead of leaking past the test.
async fn release_reader(
    receipts: &mut crate::direct_input::test_support::Receipts,
    steps: std::sync::mpsc::Sender<ReaderStep>,
) {
    drop(steps);
    receipts
        .expect("the reader thread to exit", |receipt| {
            *receipt == Receipt::ReaderDropped
        })
        .await;
}

/// Wait for a flag a stub sets, bounded; never a sleep.
async fn await_flag(flag: &std::sync::Arc<std::sync::atomic::AtomicBool>, label: &str) {
    let deadline =
        tokio::time::Instant::now() + crate::direct_input::test_support::RECEIPT_DEADLINE;
    while !flag.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: flag never set"
        );
        tokio::task::yield_now().await;
    }
}

fn stdin_error(
    errno: Option<i32>,
    name: Option<&str>,
    message: &str,
) -> microsandbox::sandbox::exec::ExecEvent {
    microsandbox::sandbox::exec::ExecEvent::StdinError(
        microsandbox::protocol::exec::ExecStdinError {
            errno,
            errno_name: name.map(str::to_string),
            message: message.to_string(),
        },
    )
}

/// One chunk read by the gated reader, as a step the test releases.
fn one_chunk() -> ReaderStep {
    ReaderStep::Bytes(b"abc".to_vec())
}

#[tokio::test]
async fn l1_exited_while_a_guest_write_is_pending_is_the_guest_status() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        // The guest exits while its stdin write is still pending, and no
        // input failure has happened: that is the guest's status.
        live.exit(0).await;
    };
    let (outcome, ()) = join_bounded("L1", lifecycle, driver).await;

    assert_eq!(outcome.expect("the guest status"), 0);
    assert_eq!(teardown.drops(), ["sink", "runtime", "handle"]);
    assert!(
        live.runtime_polled
            .load(std::sync::atomic::Ordering::SeqCst)
    );
    assert!(
        !live.history().contains(&Receipt::CloseEntered),
        "an unfinished input must not be reported as EOF"
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l2_exited_while_the_host_read_is_blocked_is_the_guest_status() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        live.expect("a host read in progress", |receipt| {
            matches!(receipt, Receipt::ReaderEntered { call: 1 })
        })
        .await;
        live.exit(7).await;
    };
    let (outcome, ()) = join_bounded("L2", lifecycle, driver).await;

    assert_eq!(outcome.expect("the guest status"), 7);
    assert_eq!(teardown.drops(), ["sink", "runtime", "handle"]);
    assert!(
        !live
            .receipts
            .saw(|receipt| *receipt == Receipt::ReaderDropped),
        "the parked reader is not joined by the launcher"
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l3_a_guest_that_closes_stdin_keeps_its_status_and_gets_no_warning() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        live.send(stdin_error(Some(32), Some("EPIPE"), "broken pipe"))
            .await;
        // The loop stopped the pump: that is the proof the EPIPE was
        // classified as the guest closing its read end.
        live.expect("the pump to stop", |receipt| {
            *receipt == Receipt::SinkDropped
        })
        .await;
        live.send(microsandbox::sandbox::exec::ExecEvent::Stdout(
            b"x".to_vec().into(),
        ))
        .await;
        live.expect("flushed stdout", |receipt| {
            matches!(
                receipt,
                Receipt::Flushed {
                    stream: "stdout",
                    total: 1
                }
            )
        })
        .await;
        live.exit(0).await;
    };
    let (outcome, ()) = join_bounded("L3", lifecycle, driver).await;

    assert_eq!(outcome.expect("a closed stdin is not a failure"), 0);
    assert_eq!(stdout.bytes(), b"x");
    assert!(stderr.bytes().is_empty(), "no broken-pipe warning");
    assert_eq!(teardown.drops(), ["sink", "runtime", "handle"]);
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l4_a_genuine_guest_write_failure_is_a_launcher_failure() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        live.send(stdin_error(Some(5), Some("EIO"), "input/output error"))
            .await;
        live.exit(0).await;
    };
    let (outcome, ()) = join_bounded("L4", lifecycle, driver).await;

    let message = format!("{:#}", outcome.expect_err("EIO is a forwarding failure"));
    assert!(
        message.contains("forwarding stdin to the guest failed: EIO"),
        "{message}"
    );
    assert_eq!(
        teardown.drops(),
        ["sink", "runtime", "handle", "stop", "remove"]
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l5_a_host_read_error_is_reported_without_waiting_for_the_guest() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        live.expect("a host read in progress", |receipt| {
            matches!(receipt, Receipt::ReaderEntered { call: 1 })
        })
        .await;
        // The events and the runtime exit stay silent, so the runtime wait
        // future must have been polled before the failure is reported.
        await_flag(&live.runtime_polled, "the runtime wait future").await;
        reader_steps
            .send(ReaderStep::Error(std::io::ErrorKind::Other))
            .unwrap();
    };
    let (outcome, ()) = join_bounded("L5", lifecycle, driver).await;

    let message = format!("{:#}", outcome.expect_err("a host read error is fatal"));
    assert!(message.contains("reading host stdin failed"), "{message}");
    assert_eq!(
        teardown.drops(),
        ["sink", "runtime", "handle", "stop", "remove"]
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn stdin_credit_closure_is_reconciled_with_epipe_exit_or_eio() {
    for terminal in ["EPIPE", "Exited", "EIO"] {
        let (send, receipts) = Receipts::channel();
        let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
        let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
        let (reader, reader_steps) = GatedReader::new(send.clone());
        let (sink, _) = GatedGuestStdin::new(send);
        let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
        let (mut live, lifecycle) = live_stream(
            &teardown,
            StreamSinks {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            StreamOperation::Direct,
            InputSource::new(reader),
            Some(sink),
            receipts,
        );
        let driver = async {
            reader_steps.send(one_chunk()).unwrap();
            live.expect("a write blocked on credit", |receipt| {
                matches!(receipt, Receipt::WriteEntered { .. })
            })
            .await;
            live.release(SinkStep::StdinClosed);
            live.expect("the SDK window-close failure before its event", |receipt| {
                *receipt == Receipt::SinkDropped
            })
            .await;
            if terminal == "EPIPE" {
                live.send(stdin_error(Some(32), Some("EPIPE"), "broken pipe"))
                    .await;
                // EPIPE confirms closure even if Exited arrives after the
                // local-failure grace. No credit is returned to the write.
                tokio::time::sleep(STREAM_END_RUNTIME_EXIT_GRACE * 2).await;
            } else if terminal == "EIO" {
                live.send(stdin_error(Some(5), Some("EIO"), "input/output error"))
                    .await;
            }
            live.exit(7).await;
        };
        let (outcome, ()) = join_bounded("stdin credit closure", lifecycle, driver).await;
        if terminal == "EIO" {
            let error = format!("{:#}", outcome.expect_err("EIO stays fatal"));
            assert!(error.contains("EIO"), "{error}");
        } else {
            assert_eq!(outcome.expect("guest status survives local closure"), 7);
            assert!(stderr.bytes().is_empty());
        }
        release_reader(&mut live.receipts, reader_steps).await;
    }
}

#[tokio::test]
async fn l6_a_transport_failure_that_already_happened_beats_the_guest_status() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        live.release(SinkStep::Fail("transport down"));
        live.expect("the failed write", |receipt| {
            matches!(receipt, Receipt::WriteReturned { ok: false })
        })
        .await;
        live.expect("the pump to finish", |receipt| {
            *receipt == Receipt::SinkDropped
        })
        .await;
        // Both outcomes are now certain: the pump failed, and the guest
        // exits successfully. Stream loss is not a success.
        live.exit(0).await;
    };
    let (outcome, ()) = join_bounded("L6", lifecycle, driver).await;

    let message = format!("{:#}", outcome.expect_err("stream loss is not a success"));
    assert!(
        message.contains("forwarding stdin to the guest failed"),
        "{message}"
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

/// The `biased;` order is a correctness property, not style: a pump outcome
/// that is already ready must beat an `Exited` that is also ready, so a
/// failure is never hidden behind the guest's status.
///
/// Mutation recorded: moving the pump arm below the exec arm makes this
/// fail deterministically (verified once locally).
#[tokio::test]
async fn l6a_both_ready_precedence_takes_the_input_outcome_first() {
    let (send, mut receipts) = Receipts::channel();
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, sink_steps) = GatedGuestStdin::new(send);
    let pump = InputSource::new(reader)
        .start(sink)
        .expect("the reader starts");
    reader_steps.send(one_chunk()).unwrap();
    sink_steps.send(SinkStep::Fail("transport down")).unwrap();

    let deadline =
        tokio::time::Instant::now() + crate::direct_input::test_support::RECEIPT_DEADLINE;
    while !pump.has_completed() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the pump never finished"
        );
        tokio::task::yield_now().await;
    }
    let (events, events_rx) = tokio::sync::mpsc::channel(4);
    events
        .try_send(microsandbox::sandbox::exec::ExecEvent::Exited { code: 0 })
        .expect("the event is ready too");
    let mut events = StubEvents::without_signal(events_rx);
    let mut runtime_exit = runtime_never_exits();
    let mut pump = Some(pump);
    let mut pending = None;

    let first = test_step(&mut pump, &mut pending, &mut events, &mut runtime_exit).await;
    match first {
        LoopStep::Input(Err(InputFailure::Transport(_))) => {}
        other => panic!(
            "the input outcome must win: {other:?}",
            other = match other {
                LoopStep::Exec(step) => format!("Exec({step:?})"),
                LoopStep::Input(_) => "Input(non-transport)".to_string(),
                LoopStep::InputGraceExpired(_) => "InputGraceExpired".to_string(),
                LoopStep::Forwarded(_) => "Forwarded".to_string(),
                LoopStep::Signalled(_) => "Signalled".to_string(),
                LoopStep::Supervision(_) => "Supervision".to_string(),
            }
        ),
    }
    // The event was still there, which is what makes the precedence real.
    let second = test_step(&mut pump, &mut pending, &mut events, &mut runtime_exit).await;
    assert!(matches!(
        second,
        LoopStep::Exec(ExecStep::Event(
            microsandbox::sandbox::exec::ExecEvent::Exited { code: 0 }
        ))
    ));
    release_reader(&mut receipts, reader_steps).await;
}

/// Review B3's regression, at the loop's own seam: while the host has stopped
/// reading guest output, the write used to be awaited in the loop body, which
/// suspended everything else — the runtime's own end included. The frame is a
/// held branch now, so a stalled consumer costs the session nothing but the
/// output it cannot deliver.
///
/// A write awaited in the loop body instead of polled as a branch suspends
/// the session here until the harness deadline: that is the defect this case
/// exists for, and the reason the frame is a branch.
#[tokio::test]
async fn a_blocked_host_sink_cannot_hide_a_lost_runtime() {
    use microsandbox::sandbox::exec::ExecEvent;
    let (send, receipts) = Receipts::channel();
    let (pending_write, entered_write) = tokio::sync::oneshot::channel();
    let mut stdout = StubSink {
        blocked: true,
        pending_write: Some(pending_write),
        ..StubSink::default()
    };
    let mut stderr = StubSink::default();
    // A host write is held awaiting credit, exactly as L12 holds one: the pump
    // has entered the guest write and nothing is reading on.
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        // The wait future is armed before the frame is queued, so the loss the
        // frame is supposed to stay observable through is already in flight.
        await_flag(&live.runtime_polled, "the runtime wait future").await;
        live.send(ExecEvent::Stdout(b"stuck".to_vec().into())).await;
        entered_write
            .await
            .expect("the guest frame reached the blocked sink");
        // From here the frame is inside the sink and the consumer has stopped:
        // only a held branch keeps the runtime's own end observable.
        live.runtime_exit(9);
    };
    let (outcome, ()) = join_bounded("blocked-sink", lifecycle, driver).await;

    let message = format!(
        "{:#}",
        outcome.expect_err("a lost runtime is a failure, blocked sink or not")
    );
    assert!(
        message.contains("sandbox process exited unexpectedly"),
        "{message}"
    );
    assert!(
        !message.contains("writing guest stdout failed"),
        "a blocked sink is not a sink failure: {message}"
    );
    assert_eq!(
        teardown.drops(),
        ["sink", "runtime", "handle", "stop", "remove"]
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l7_a_transport_failure_returns_within_the_grace_when_the_session_stays_silent() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        live.release(SinkStep::Fail("transport down"));
        // No std-thread receipt is awaited after this point: the virtual
        // clock takes over.
        live.expect("the pump to finish", |receipt| {
            *receipt == Receipt::SinkDropped
        })
        .await;
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        (started, ())
    };
    let (outcome, (started, ())) = join_bounded("L7", lifecycle, driver).await;

    let elapsed = tokio::time::Instant::now() - started;
    assert!(
        elapsed >= STREAM_END_RUNTIME_EXIT_GRACE,
        "the bounded wait must last the grace, was {elapsed:?}"
    );
    let message = format!(
        "{:#}",
        outcome.expect_err("the grace expires into a failure")
    );
    assert!(
        message.contains("forwarding stdin to the guest failed"),
        "{message}"
    );
    // The driver paused the clock; a paused clock fires every tokio deadline
    // as soon as the runtime idles, so the helper thread is observed in
    // real time.
    tokio::time::resume();
    release_reader(&mut live.receipts, reader_steps).await;
}

/// A source whose `recv` is **always** ready: with an mpsc channel a stream
/// goes Pending on every drain, which lets a wrongly ordered arm still see
/// the grace. Only a source that never idles can starve another arm.
struct AlwaysReadyEvents {
    remaining: usize,
}

impl GuestEvents for AlwaysReadyEvents {
    async fn recv(&mut self) -> Option<microsandbox::sandbox::exec::ExecEvent> {
        assert!(self.remaining > 0, "the test's event budget is exhausted");
        self.remaining -= 1;
        Some(microsandbox::sandbox::exec::ExecEvent::Stdout(
            vec![b'x'; 8].into(),
        ))
    }

    fn termination_signal(&self) -> Option<i32> {
        // This source only ever yields output, never a terminal exit.
        None
    }
}

/// One `next_loop_step` with an idle session's supervision and output state:
/// no handlers installed, no frame in flight. What these ordering tests
/// assert is the arm order between the pump, the input grace and the event
/// stream, and an idle session is exactly the state they describe.
async fn test_step(
    pump: &mut Option<InputPump>,
    pending: &mut Option<PendingInputFailure>,
    handle: &mut impl GuestEvents,
    runtime_exit: &mut RuntimeExit<'_>,
) -> LoopStep {
    let mut supervision = Supervision::legacy();
    let mut in_flight = InFlight::default();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut output = ExecOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    next_loop_step(
        pump,
        pending,
        handle,
        runtime_exit,
        &mut supervision,
        &mut in_flight,
        &mut output,
        StreamOperation::Direct,
    )
    .await
}

/// The regression for the arm order (review R2-B2): once the transport
/// failure's grace has expired, the very next step must be that failure —
/// even while the exec stream never stops being ready. A ready stdout
/// stream must not be able to hold the bounded failure return open.
///
/// Mutation recorded: moving the grace arm **below** `next_exec_step` makes
/// this fail with "drained a ready exec event", because `biased;` then
/// always prefers the ready event.
#[tokio::test]
async fn l7b_an_expired_grace_is_not_starved_by_an_always_ready_event_stream() {
    let (send, mut receipts) = Receipts::channel();
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, sink_steps) = GatedGuestStdin::new(send);
    let pump = InputSource::new(reader)
        .start(sink)
        .expect("the reader starts");
    reader_steps.send(one_chunk()).unwrap();
    sink_steps.send(SinkStep::Fail("transport down")).unwrap();
    let deadline =
        tokio::time::Instant::now() + crate::direct_input::test_support::RECEIPT_DEADLINE;
    while !pump.has_completed() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the pump never finished"
        );
        tokio::task::yield_now().await;
    }
    let mut pump = Some(pump);
    let mut pending = None;
    let mut events = AlwaysReadyEvents { remaining: 10_000 };
    let mut runtime_exit = runtime_never_exits();

    let failure = match test_step(&mut pump, &mut pending, &mut events, &mut runtime_exit).await {
        LoopStep::Input(Err(failure)) => failure,
        _ => panic!("the pump outcome must win over a ready event"),
    };
    assert!(failure.awaits_session_end(), "a transport failure waits");
    // The loop's own arm, mirrored here: a transport failure arms the
    // bounded grace and keeps looping.
    pending = Some(PendingInputFailure {
        failure,
        deadline: Box::pin(tokio::time::sleep(STREAM_END_RUNTIME_EXIT_GRACE)),
    });

    tokio::time::pause();
    tokio::time::advance(STREAM_END_RUNTIME_EXIT_GRACE * 2).await;
    let remaining_before = events.remaining;
    let step = test_step(&mut pump, &mut pending, &mut events, &mut runtime_exit).await;
    let consumed = remaining_before - events.remaining;
    match step {
        LoopStep::InputGraceExpired(error) => {
            assert!(
                format!("{error:#}").contains("forwarding stdin to the guest failed"),
                "{error:#}"
            );
        }
        LoopStep::Exec(_) => {
            panic!("drained a ready exec event instead of returning at the expired grace")
        }
        LoopStep::Input(_) => panic!("the pump already reported its outcome"),
        LoopStep::Forwarded(_) | LoopStep::Signalled(_) | LoopStep::Supervision(_) => {
            panic!("nothing is in flight and no signal is installed")
        }
    }
    assert_eq!(consumed, 0, "no exec event may be consumed after expiry");
    // Real time again for the helper thread: a paused clock makes the
    // receipt deadline expire as soon as the runtime idles.
    tokio::time::resume();
    release_reader(&mut receipts, reader_steps).await;
}

#[tokio::test]
async fn l8_a_runtime_exit_after_a_transport_failure_keeps_both_facts() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        live.release(SinkStep::Fail("transport down"));
        live.expect("the pump to finish", |receipt| {
            *receipt == Receipt::SinkDropped
        })
        .await;
        live.runtime_exit(3);
    };
    let (outcome, ()) = join_bounded("L8", lifecycle, driver).await;

    let message = format!("{:#}", outcome.expect_err("a dead VMM is not a success"));
    assert!(
        message.contains("sandbox process exited unexpectedly"),
        "{message}"
    );
    assert!(
        message.contains("forwarding stdin also failed"),
        "the transport failure must survive the race: {message}"
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l9_a_legacy_launch_never_takes_a_stdin_pipe_and_ignores_stdin_errors() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    // A sink exists on the handle, but the legacy route must not ask for it.
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Tool,
        InputSource::new(std::io::empty()),
        Some(sink),
        receipts,
    );
    let driver = async {
        live.send(stdin_error(Some(5), Some("EIO"), "input/output error"))
            .await;
        live.exit(3).await;
    };
    let (outcome, ()) = join_bounded("L9", lifecycle, driver).await;

    assert_eq!(outcome.expect("the legacy contract is unchanged"), 3);
    assert_eq!(
        live.stdin_takes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a legacy launch must not take the sink"
    );
    assert!(
        !live
            .history()
            .iter()
            .any(|receipt| matches!(receipt, Receipt::WriteEntered { .. })),
        "nothing may be forwarded on a legacy launch"
    );
}

#[tokio::test]
async fn l10_output_streams_stay_separate_while_input_is_pending() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        live.send(microsandbox::sandbox::exec::ExecEvent::Stdout(
            b"o".to_vec().into(),
        ))
        .await;
        live.expect("flushed stdout", |receipt| {
            matches!(
                receipt,
                Receipt::Flushed {
                    stream: "stdout",
                    total: 1
                }
            )
        })
        .await;
        live.send(microsandbox::sandbox::exec::ExecEvent::Stderr(
            b"e".to_vec().into(),
        ))
        .await;
        live.expect("flushed stderr", |receipt| {
            matches!(
                receipt,
                Receipt::Flushed {
                    stream: "stderr",
                    total: 1
                }
            )
        })
        .await;
        live.exit(0).await;
    };
    let (outcome, ()) = join_bounded("L10", lifecycle, driver).await;

    assert_eq!(outcome.expect("the guest status"), 0);
    assert_eq!(stdout.bytes(), b"o");
    assert_eq!(stderr.bytes(), b"e");
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l11_host_eof_closes_guest_stdin_exactly_once() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let sink = GatedGuestStdin::auto_accept(send);
    let accepted = sink.accepted();
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps
            .send(ReaderStep::Bytes(b"hello".to_vec()))
            .unwrap();
        reader_steps.send(ReaderStep::Eof).unwrap();
        live.expect("a close", |receipt| *receipt == Receipt::CloseEntered)
            .await;
        live.exit(0).await;
    };
    let (outcome, ()) = join_bounded("L11", lifecycle, driver).await;

    assert_eq!(outcome.expect("the guest status"), 0);
    assert_eq!(accepted.lock().unwrap().as_slice(), b"hello");
    assert_eq!(
        live.history()
            .iter()
            .filter(|receipt| **receipt == Receipt::CloseEntered)
            .count(),
        1
    );
    // EOF makes termination likely, but this observes it: a reader that
    // exited is proven, not assumed (#399 NB5).
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l12_a_checked_output_failure_stops_the_pump_before_teardown() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::failing_write(
        GuestStream::Stdout,
        std::io::ErrorKind::BrokenPipe,
        send.clone(),
    );
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        Some(sink),
        receipts,
    );
    let driver = async {
        reader_steps.send(one_chunk()).unwrap();
        live.expect("a pending guest write", |receipt| {
            matches!(receipt, Receipt::WriteEntered { .. })
        })
        .await;
        live.send(microsandbox::sandbox::exec::ExecEvent::Stdout(
            b"o".to_vec().into(),
        ))
        .await;
    };
    let (outcome, ()) = join_bounded("L12", lifecycle, driver).await;

    let message = format!("{:#}", outcome.expect_err("a lost stdout is a failure"));
    assert!(message.contains("writing guest stdout failed"), "{message}");
    assert_eq!(
        teardown.drops(),
        ["sink", "runtime", "handle", "stop", "remove"]
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l13_a_missing_stdin_pipe_is_a_start_failure_with_the_full_release_order() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send);
    let teardown = StubTeardown::new();
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::new(reader),
        // The runtime did not hand out a sink despite `stdin_pipe()`.
        None,
        receipts,
    );
    let driver = async {
        let _ = &mut live;
    };
    let (outcome, ()) = join_bounded("L13", lifecycle, driver).await;

    let message = format!("{:#}", outcome.expect_err("F8 is a launcher failure"));
    assert!(
        message.contains("did not provide a stdin pipe"),
        "{message}"
    );
    // No sink existed; the handle is released before the first stage.
    assert_eq!(teardown.drops(), ["runtime", "handle", "stop", "remove"]);
    assert!(
        !live
            .receipts
            .saw(|receipt| matches!(receipt, Receipt::ReaderEntered { .. })),
        "a start failure must not read host stdin"
    );
    live.receipts
        .expect("the source to be dropped", |receipt| {
            *receipt == Receipt::ReaderDropped
        })
        .await;
    release_reader(&mut live.receipts, reader_steps).await;
}

#[tokio::test]
async fn l14_a_reader_spawn_failure_is_a_start_failure_with_the_full_release_order() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::with_spawner(reader, crate::direct_input::test_support::failing_spawner),
        Some(sink),
        receipts,
    );
    let driver = async {
        let _ = &mut live;
    };
    let (outcome, ()) = join_bounded("L14", lifecycle, driver).await;

    let message = format!("{:#}", outcome.expect_err("F9 is a launcher failure"));
    assert!(
        message.contains("starting the host stdin reader failed: injected"),
        "{message}"
    );
    assert_eq!(
        teardown.drops(),
        ["sink", "runtime", "handle", "stop", "remove"]
    );
    assert!(
        !live
            .receipts
            .saw(|receipt| matches!(receipt, Receipt::ReaderEntered { .. })),
        "a failed spawn must not read host stdin"
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

/// Negative control for L13/L14 (review B2): "a start failure must not read
/// host stdin" is only meaningful if that observation can see a read. A
/// spawner that runs the reader body and *then* reports failure is the
/// shape production never produces; the receipt shows the assertion would
/// catch it instead of passing on an empty history.
#[tokio::test]
async fn l14_negative_control_a_read_before_a_start_failure_is_visible() {
    let (send, receipts) = Receipts::channel();
    let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
    let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
    let (reader, reader_steps) = GatedReader::new(send.clone());
    // The body runs on this thread, so its read must not block.
    reader_steps.send(ReaderStep::Eof).unwrap();
    let (sink, _) = GatedGuestStdin::new(send);
    let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
    let (mut live, lifecycle) = live_stream(
        &teardown,
        StreamSinks {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        StreamOperation::Direct,
        InputSource::with_spawner(
            reader,
            crate::direct_input::test_support::reading_then_failing_spawner,
        ),
        Some(sink),
        receipts,
    );
    let outcome = tokio::time::timeout(LIFECYCLE_DEADLINE, lifecycle)
        .await
        .expect("the L14 negative-control lifecycle did not finish (teardown hang)");
    let message = format!("{:#}", outcome.expect_err("the injected spawn failure"));
    assert!(
        message.contains("starting the host stdin reader failed: injected"),
        "{message}"
    );
    assert!(
        live.receipts
            .saw(|receipt| matches!(receipt, Receipt::ReaderEntered { .. })),
        "L13/L14's no-read oracle cannot see a read, so it would pass vacuously"
    );
    release_reader(&mut live.receipts, reader_steps).await;
}

/// Start-up failures share `finish_failed_exec`: the primary error stays
/// first and the teardown failure is appended, exactly as for a loop
/// failure.
#[tokio::test]
async fn l14b_start_failures_share_the_cleanup_reporting() {
    for missing_pipe in [true, false] {
        let (send, receipts) = Receipts::channel();
        let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
        let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
        let (reader, reader_steps) = GatedReader::new(send.clone());
        let (sink, _) = GatedGuestStdin::new(send);
        let teardown = if missing_pipe {
            StubTeardown::new().failing_at("stop", "stop failed")
        } else {
            StubTeardown::new()
                .tracking_sink(sink.dropped_flag())
                .failing_at("stop", "stop failed")
        };
        let (source, sink) = if missing_pipe {
            (InputSource::new(reader), None)
        } else {
            (
                InputSource::with_spawner(
                    reader,
                    crate::direct_input::test_support::failing_spawner,
                ),
                Some(sink),
            )
        };
        let (mut live, lifecycle) = live_stream(
            &teardown,
            StreamSinks {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            StreamOperation::Direct,
            source,
            sink,
            receipts,
        );
        let lifecycle = tokio::time::timeout(LIFECYCLE_DEADLINE, lifecycle);
        let message = match lifecycle
            .await
            .expect("the L14b lifecycle did not finish (teardown hang)")
        {
            Ok(code) => panic!("a start failure cannot be a guest status {code}"),
            Err(error) => format!("{error:#}"),
        };
        let primary = if missing_pipe {
            "the runtime did not provide a stdin pipe"
        } else {
            "starting the host stdin reader failed"
        };
        assert!(message.starts_with(primary), "{message}");
        assert!(
            message.contains("cleanup failed: stop: stop failed"),
            "{message}"
        );
        release_reader(&mut live.receipts, reader_steps).await;
    }
}

#[tokio::test]
async fn l15_output_is_flushed_while_input_is_still_open() {
    for pending_write in [false, true] {
        let (send, receipts) = Receipts::channel();
        let mut stdout = ReceiptSink::new(GuestStream::Stdout, send.clone());
        let mut stderr = ReceiptSink::new(GuestStream::Stderr, send.clone());
        let (reader, reader_steps) = GatedReader::new(send.clone());
        let (sink, _) = GatedGuestStdin::new(send);
        let teardown = StubTeardown::new().tracking_sink(sink.dropped_flag());
        let (mut live, lifecycle) = live_stream(
            &teardown,
            StreamSinks {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            StreamOperation::Direct,
            InputSource::new(reader),
            Some(sink),
            receipts,
        );
        let driver = async {
            if pending_write {
                reader_steps.send(one_chunk()).unwrap();
                live.expect("a pending guest write", |receipt| {
                    matches!(receipt, Receipt::WriteEntered { .. })
                })
                .await;
            } else {
                // A host read is genuinely in progress: input is open.
                live.expect("a host read in progress", |receipt| {
                    matches!(receipt, Receipt::ReaderEntered { call: 1 })
                })
                .await;
            }
            live.send(microsandbox::sandbox::exec::ExecEvent::Stdout(
                b"o1".to_vec().into(),
            ))
            .await;
            live.expect("flushed stdout before Exited", |receipt| {
                matches!(
                    receipt,
                    Receipt::Flushed {
                        stream: "stdout",
                        total: 2
                    }
                )
            })
            .await;
            live.send(microsandbox::sandbox::exec::ExecEvent::Stderr(
                b"e1".to_vec().into(),
            ))
            .await;
            live.expect("flushed stderr before Exited", |receipt| {
                matches!(
                    receipt,
                    Receipt::Flushed {
                        stream: "stderr",
                        total: 2
                    }
                )
            })
            .await;
            live.exit(0).await;
        };
        let (outcome, ()) = join_bounded("L15", lifecycle, driver).await;

        assert_eq!(
            outcome.expect("the guest status"),
            0,
            "pending_write={pending_write}"
        );
        assert_eq!(stdout.bytes(), b"o1");
        assert_eq!(stderr.bytes(), b"e1");
        release_reader(&mut live.receipts, reader_steps).await;
    }
}
