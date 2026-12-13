//! The streamed (non-TTY) exec lifecycle: one loop for both catalog and direct
//! streams, with the input pump and the bounded runtime race beside it.
//!
//! Its sibling is `direct_pty`. They share the guest seam and the release
//! sequence shape, not their host halves: a stream writes to the launcher's own
//! stdout/stderr and forwards bytes, a terminal owns the real tty and the
//! prompt. `session_runner` owns the session; this module owns the loop.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

use anyhow::Result;

use super::exec::ExecStdio;
use super::{GuestEvents, GuestExec, RuntimeExit, exec_failure_primary, finish_failed_exec};
use crate::config;
use crate::direct_input::{GuestInputStatus, InputFailure, InputPump, InputSource};
use crate::host_signals::{
    GuestSignal, PendingSend, SessionEnd, Supervision, SupervisionStep, signal_send,
    supervision_lost,
};
use crate::image_contract;
use crate::teardown::ExecTeardown;

#[cfg(test)]
mod tests;

/// Who owns a guest stream sink failure.
///
/// The legacy sink deliberately swallows `write_all`/`flush` errors: a tool or
/// shell launch whose output pipe dies keeps reporting the guest's own status,
/// and this ticket must not change that. A direct launch checks both, because a
/// lost stdout is a launcher failure (125) there — the one deliberate,
/// local, regression-tested exception (#398). The policy is not a second
/// switch: `StreamOperation::checks_sinks` already answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuestStream {
    Stdout,
    Stderr,
}

impl GuestStream {
    fn name(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// One streamed exec's guest output. The two streams stay separate (they are
/// different destinations, and `forward_pending` names which one failed).
pub(super) struct ExecOutput<'a, O: tokio::io::AsyncWrite + Unpin, E: tokio::io::AsyncWrite + Unpin>
{
    pub(super) stdout: &'a mut O,
    pub(super) stderr: &'a mut E,
}

/// One streamed launch, with every mode-dependent consequence already resolved
/// by the `PreparedExecution` dispatch: what the exec asks the SDK for, who owns
/// the guest's stdin, how a sink failure is treated, whose signal the status
/// carries and which running line the notice gets.
///
/// One value because it is **one** answer. Carrying the mode beside it would let
/// the two halves disagree — asking the SDK for no pipe while the loop tries to
/// take one — which is the defect this type exists to make impossible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamOperation {
    /// A tool launch: no guest stdin (the bootstrap's own `/dev/null`), output
    /// best-effort, the code-only status it always reported.
    Tool,
    /// A direct launch: the host's stdin forwarded, a lost sink a launcher
    /// failure, and the guest's reported signal as the status.
    Direct,
}

impl StreamOperation {
    /// The exec request's stdin and terminal policy.
    pub(super) fn stdio(self) -> ExecStdio {
        match self {
            Self::Tool => ExecStdio::Closed,
            Self::Direct => ExecStdio::Forwarded,
        }
    }

    /// Whether the loop takes the guest's stdin sink and pumps the host's reader.
    pub(super) fn forwards_input(self) -> bool {
        matches!(self, Self::Direct)
    }

    /// Whether a sink failure is a launcher failure rather than best-effort
    /// output (#398).
    pub(super) fn checks_sinks(self) -> bool {
        matches!(self, Self::Direct)
    }

    /// Whether the status is the guest's own reported signal rather than a bare
    /// code.
    pub(super) fn reports_guest_signal(self) -> bool {
        matches!(self, Self::Direct)
    }

    /// The running line this operation's launch gets.
    pub(super) fn running_line(self, command: &str) -> String {
        match self {
            Self::Tool => format!("==> Running {command} in sandbox (no TTY; streaming output)"),
            Self::Direct => format!("==> Running {command} in sandbox (streaming I/O)"),
        }
    }
}

/// The named launch context the exec lifecycle diagnostics are built from.
pub(super) struct ExecContext<'a> {
    pub(super) image: &'a str,
    pub(super) log_dir: &'a str,
    /// The one policy this stream runs under.
    pub(super) operation: StreamOperation,
}

/// The exec lifecycle for a streamed (non-TTY) launch.
///
/// It **owns** the event handle, the pinned runtime wait future and — for a
/// direct command — the host-input pump; it borrows the output sinks and
/// returns how the session ended ([`SessionEnd`]) or the primary failure.
///
/// There is exactly **one** release sequence, and every exit uses it: input
/// start-up failure, every loop break, and success all fall through to
/// `pump.stop()` → drop the wait future → drop the handle → teardown. The wait
/// future may hold the child-handle mutex, so a teardown that ran first would
/// deadlock (#258); a pump still blocked in a guest write must be cancelled
/// before the handle it writes through is released (#399). Nothing between
/// taking ownership and that epilogue may `?`, `return` or tear down.
///
/// A **forced** end ([`SessionEnd::Forced`]) is `Ok`: the sandbox is torn down by
/// the caller with the forced mode, next to the ordinary after-exit teardown, so
/// the two paths cannot disagree about what "torn down" means. A failure here
/// still owns its own teardown, exactly as before.
pub(super) async fn stream_exec_with_cleanup<
    T: ExecTeardown,
    H: GuestExec,
    R: std::io::Read + Send + 'static,
    O: tokio::io::AsyncWrite + Unpin,
    E: tokio::io::AsyncWrite + Unpin,
>(
    teardown: &T,
    mut handle: H,
    mut runtime_exit: RuntimeExit<'_>,
    input: impl FnOnce() -> InputSource<R>,
    output: ExecOutput<'_, O, E>,
    context: ExecContext<'_>,
    supervision: &mut Supervision,
) -> Result<SessionEnd> {
    use microsandbox::sandbox::exec::ExecEvent;
    // Kept as one value: the loop's forwarding branch and the frame it advances
    // both need the two sinks together.
    let mut output = output;
    // Taken once, before anything can forward: a cloneable control is what
    // makes a signal send a held branch instead of a borrow of the session.
    let control = handle.control();
    let mut pump: Option<InputPump> = None;
    let stream_result: Result<SessionEnd> = match start_stream_input(
        &mut handle,
        context.operation,
        input,
    ) {
        // F8/F9: nothing is running and the sink (if any) is already dropped.
        // The error joins the same epilogue as every other outcome; a start-up
        // failure must not have a release order of its own.
        Err(primary) => Err(primary),
        Ok(started) => {
            pump = started;
            let mut pending_input_failure: Option<PendingInputFailure> = None;
            // Held work, never awaited in the arm that accepted it. See
            // [`InFlight`]: a write awaited in the loop body is what let a
            // stopped consumer hide an interrupt and a lost runtime.
            let mut in_flight = InFlight::default();
            loop {
                // Every arm either continues or `break`s a value: never `?` out,
                // because the wait future and handle must be dropped here.
                match next_loop_step(
                    &mut pump,
                    &mut pending_input_failure,
                    &mut handle,
                    &mut runtime_exit,
                    supervision,
                    &mut in_flight,
                    &mut output,
                    context.operation,
                )
                .await
                {
                    // The sink took (or refused) the frame a previous step
                    // accepted. The slot is cleared here rather than inside the
                    // branch, so a cancelled poll keeps the same future instead
                    // of losing the bytes it had already written.
                    LoopStep::Forwarded(result) => {
                        in_flight.frame = None;
                        if let Err(primary) = result {
                            break Err(primary);
                        }
                    }
                    LoopStep::Signalled(result) => {
                        in_flight.signalling = None;
                        if let Err(primary) = result {
                            break Err(primary);
                        }
                    }
                    LoopStep::Supervision(step) => match step {
                        SupervisionStep::Forward(signal) => {
                            in_flight.signalling = Some(signal_send(control.clone(), signal));
                        }
                        // No drain and no further forwarding: the loop ends and
                        // the release sequence below cancels what is in flight.
                        SupervisionStep::Force(forced) => {
                            break Ok(SessionEnd::Forced(forced));
                        }
                        SupervisionStep::ReaderStopped => break Err(supervision_lost()),
                    },
                    // Accepted, not written: the write is the loop's first
                    // branch, so the next steps keep observing everything while
                    // the sink is slow.
                    LoopStep::Exec(ExecStep::Event(ExecEvent::Stdout(bytes))) => {
                        in_flight.frame =
                            Some(PendingFrame::new(bytes.to_vec(), GuestStream::Stdout));
                    }
                    LoopStep::Exec(ExecStep::Event(ExecEvent::Stderr(bytes))) => {
                        in_flight.frame =
                            Some(PendingFrame::new(bytes.to_vec(), GuestStream::Stderr));
                    }
                    LoopStep::Exec(ExecStep::Event(ExecEvent::Exited { code })) => {
                        // Read the identity the SDK published before this event,
                        // once, before any drain or handle release, and parse it
                        // here: this is where an SDK value becomes a number the
                        // status table will do arithmetic on.
                        let signal = if context.operation.reports_guest_signal() {
                            GuestSignal::reported(handle.termination_signal())
                        } else {
                            None
                        };
                        // Genuine stream loss outranks the guest's status.
                        // The SDK's local credit-window closure is different:
                        // reconcile it with this terminal event.
                        break match pending_input_failure.take() {
                            Some(pending) if !pending.failure.is_stdin_closed() => {
                                Err(pending.failure.into_error())
                            }
                            // Closing the SDK credit window precedes Exited;
                            // it is not evidence of transport loss.
                            _ => Ok(SessionEnd::Guest { code, signal }),
                        };
                    }
                    LoopStep::Exec(ExecStep::Event(ExecEvent::Failed(payload))) => {
                        // A contract breach (missing/unrunnable `bash`) becomes
                        // the image diagnostic; anything else keeps an escaped
                        // message rather than the Rust `Debug` dump (#258).
                        break Err(exec_failure_primary(
                            image_contract::launch_shell_spawn_diagnostic(context.image, &payload),
                            anyhow::anyhow!(
                                "exec session failed: {}",
                                config::escape_str(&payload.message)
                            ),
                        ));
                    }
                    LoopStep::Exec(ExecStep::Event(ExecEvent::Started { .. })) => {}
                    LoopStep::Exec(ExecStep::Event(ExecEvent::StdinError(error))) => {
                        // Legacy launches never requested a stdin pipe, so the
                        // runtime's write failures stay ignored exactly as
                        // before #399 (their contract is unchanged).
                        if pump.is_none() {
                            continue;
                        }
                        match crate::direct_input::classify_stdin_error(&error) {
                            // The guest stopped reading (`head`, an early exit).
                            // Expected: stop feeding it and let its own status
                            // stand — no broken-pipe warning, no 125.
                            GuestInputStatus::GuestClosedInput => {
                                if pending_input_failure
                                    .as_ref()
                                    .is_some_and(|pending| pending.failure.is_stdin_closed())
                                {
                                    pending_input_failure = None;
                                }
                                if let Some(pump) = pump.as_mut() {
                                    pump.stop().await;
                                }
                            }
                            GuestInputStatus::Failed(detail) => {
                                break Err(anyhow::anyhow!(
                                    "forwarding stdin to the guest failed: {detail}"
                                ));
                            }
                        }
                    }
                    // Every host byte reached the runtime and guest stdin was
                    // closed. That is the end of *forwarding*, not proof the
                    // program read it: a guest that exits early can leave
                    // runtime-buffered input unread (no loss bound end to end).
                    // Keep looping for its own exit status.
                    LoopStep::Input(Ok(_end)) => {}
                    LoopStep::Input(Err(failure)) => {
                        if !failure.awaits_session_end() {
                            // The guest is (or will be) waiting for an EOF that
                            // is never coming: waiting for it would hang.
                            break Err(failure.into_error());
                        }
                        // A transport failure may have taken the session with
                        // it; give the runtime's own terminal event a bounded
                        // chance to arrive so `RuntimeExited` keeps its
                        // msb-exit.log diagnostic.
                        pending_input_failure = Some(PendingInputFailure {
                            failure,
                            deadline: Box::pin(tokio::time::sleep(STREAM_END_RUNTIME_EXIT_GRACE)),
                        });
                    }
                    LoopStep::InputGraceExpired(failure) => break Err(failure),
                    LoopStep::Exec(ExecStep::StreamEnded) => {
                        break Err(anyhow::anyhow!(
                            "exec session event stream ended without Exited (agentd disconnect or \
                             microsandbox bug; partial output above; full logs: {}){}",
                            context.log_dir,
                            forwarding_also_failed(pending_input_failure.take())
                        ));
                    }
                    LoopStep::Exec(ExecStep::RuntimeExited(detail)) => {
                        break Err(anyhow::anyhow!(
                            "sandbox process exited unexpectedly while the exec stream was still \
                             open ({detail}); partial output above; see msb-exit.log under {} for \
                             the VMM's post-mortem record{}",
                            context.log_dir,
                            forwarding_also_failed(pending_input_failure.take())
                        ));
                    }
                }
            }
        }
    };
    // The one release sequence: the pump (and through it the sink), then the
    // wait future, then the handle. Unconditional, and before every teardown
    // path including a start-up failure.
    if let Some(pump) = pump.as_mut() {
        pump.stop().await;
    }
    drop(pump);
    drop(runtime_exit);
    drop(handle);
    match stream_result {
        Ok(end) => Ok(end),
        Err(primary) => Err(finish_failed_exec(teardown, primary, context.log_dir).await),
    }
}

/// The suffix that keeps a recorded transport failure visible when the
/// session's own terminal event wins the race.
fn forwarding_also_failed(pending: Option<PendingInputFailure>) -> String {
    match pending {
        Some(pending) => format!(
            "; forwarding stdin also failed: {}",
            pending.failure.into_error()
        ),
        None => String::new(),
    }
}

/// Take the sink out of the handle the lifecycle owns and start forwarding.
/// `Ok(None)` for an operation that forwards no guest stdin — decided before the
/// reader factory is called or a pipe is taken, so a tool launch never opens
/// host stdin at all. On error nothing is running and the sink is already
/// dropped, so the caller's epilogue has nothing extra to release.
fn start_stream_input<H: GuestExec, R: std::io::Read + Send + 'static>(
    handle: &mut H,
    operation: StreamOperation,
    input: impl FnOnce() -> InputSource<R>,
) -> Result<Option<InputPump>> {
    if !operation.forwards_input() {
        return Ok(None);
    }
    let source = input();
    // F8. `stdin_pipe()` was requested for this exec, so a missing sink is a
    // runtime contract breach, not an ordinary "no stdin".
    let sink = handle.take_stdin().ok_or_else(|| {
        anyhow::anyhow!("the runtime did not provide a stdin pipe for the direct command")
    })?;
    // F9.
    Ok(Some(source.start(sink).map_err(anyhow::Error::new)?))
}

/// One guest-output frame on its way to the host sink.
///
/// The frame owns its bytes and its progress; the sink is borrowed only while the
/// frame is polled. That is what lets the write be a `select!` branch: a future
/// that *borrowed* the sink cannot be stored in a slot the loop keeps using — the
/// borrow would have to cover the whole loop and would conflict with the next
/// frame — and a write awaited in the loop body is exactly what hid interrupts,
/// the grace deadline and a lost runtime behind a stopped consumer.
struct PendingFrame {
    bytes: Vec<u8>,
    stream: GuestStream,
    /// How much of `bytes` the sink has taken, so an interrupted poll resumes
    /// instead of rewriting what was already written.
    offset: usize,
    /// What the sink has been asked to do, and with what result.
    state: FrameState,
}

/// A frame's own progress through the sink.
///
/// One value rather than "a write result and a flush result", so a frame cannot be
/// flushed without having been written and neither outcome has to be invented when
/// it is missing: the pair is produced together, replayed together, and each is
/// reported after both were attempted — which is what the legacy contract requires,
/// because it reports the write's error only once the flush has also been tried.
enum FrameState {
    /// Neither the write nor the flush has been attempted.
    Writing,
    /// Both were attempted; their outcomes are kept so an interrupted poll replays
    /// them instead of writing again.
    Done {
        written: std::io::Result<()>,
        flushed: std::io::Result<()>,
    },
}

impl PendingFrame {
    fn new(bytes: Vec<u8>, stream: GuestStream) -> Self {
        Self {
            bytes,
            stream,
            offset: 0,
            state: FrameState::Writing,
        }
    }
}

/// The sends a step accepted and a peer has not taken yet.
///
/// Both are polled as `select!` branches, never awaited in a branch body or in the
/// loop body: a write awaited in the body suspends the whole loop. The pair is one
/// value so the two slots cannot drift apart from the arms that poll them.
#[derive(Default)]
struct InFlight {
    /// Guest output on its way to the host's stdout or stderr.
    frame: Option<PendingFrame>,
    /// A host signal on its way to the guest's process.
    signalling: Option<PendingSend>,
}

/// One step of the streaming loop. [`next_loop_step`] produces it; the loop
/// acts on it. Named so precedence can be tested directly (L6a).
enum LoopStep {
    Exec(ExecStep),
    Input(Result<crate::direct_input::InputEnd, InputFailure>),
    /// The recorded transport failure's grace expired; carries the launcher
    /// error it reports.
    InputGraceExpired(anyhow::Error),
    /// Guest output accepted earlier has been written and flushed.
    Forwarded(Result<()>),
    /// A forwarded host signal has been sent (or failed to be).
    Signalled(Result<()>),
    /// A host signal arrived, or the grace expired, with the decision taken.
    Supervision(SupervisionStep),
}

/// A transport failure waiting, bounded, for the session's own terminal event.
/// One struct, so "a deadline without a failure" cannot be represented.
struct PendingInputFailure {
    failure: InputFailure,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
}

/// Race the work already in flight, the input pump, an expired input-failure
/// grace, host-signal supervision and the exec event stream, in that order.
///
/// The order **is** the precedence, and `biased;` makes it deterministic:
///
/// 1. work a previous step accepted comes first. A full or stalled peer delays
///    these arms (they stay `Pending`) and never hides the ones below, which is
///    the whole point of holding them: a write awaited in the loop body used to
///    hide everything after it;
/// 2. the pump ends at most once, so it cannot starve anything, and an input
///    failure that already happened must beat a ready `Exited` — stream loss is
///    never a guest success;
/// 3. an expired grace for a recorded transport failure is deliberately ahead
///    of ordinary event consumption: a continuously ready stdout stream must
///    not be able to hold the bounded failure return open forever (L7b). Before
///    expiry this arm is `Pending`, so it costs nothing — do not "optimise" it
///    back below the exec arm;
/// 4. supervision, ahead of ordinary events for the same reason: a guest that
///    never stops writing must not be able to starve an interrupt (#401);
/// 5. ordinary exec events last.
///
/// `next_exec_step` is cancel-safe enough to re-poll: `recv()` on the event
/// channel is, `runtime_exit` is polled by reference, and a stream-end grace
/// that gets interrupted simply restarts on the next turn (`recv()` keeps
/// returning `None`).
///
/// Eight arguments is one over clippy's default: each one is a distinct piece of
/// held session state (pump, pending failure, handle, wait future, supervision,
/// in-flight sends, sinks, operation), and grouping them would only hide which
/// one an arm touches.
#[allow(clippy::too_many_arguments)]
async fn next_loop_step<O, E>(
    pump: &mut Option<InputPump>,
    pending: &mut Option<PendingInputFailure>,
    handle: &mut impl GuestEvents,
    runtime_exit: &mut RuntimeExit<'_>,
    supervision: &mut Supervision,
    in_flight: &mut InFlight,
    output: &mut ExecOutput<'_, O, E>,
    operation: StreamOperation,
) -> LoopStep
where
    O: tokio::io::AsyncWrite + Unpin,
    E: tokio::io::AsyncWrite + Unpin,
{
    let pump_running = pump.as_ref().is_some_and(InputPump::is_running);
    // The event stream is only drained while no output frame is in flight:
    // accepting a second frame then would interleave two writes on one sink.
    let accepting_events = in_flight.frame.is_none();
    tokio::select! {
        biased;
        result = forward_pending(&mut in_flight.frame, output, operation) => LoopStep::Forwarded(result),
        result = awaiting_signal(&mut in_flight.signalling) => LoopStep::Signalled(result),
        end = pump_finished(pump), if pump_running => LoopStep::Input(end),
        failure = input_grace_expired(pending), if pending.is_some() => {
            LoopStep::InputGraceExpired(failure)
        }
        step = supervision.next() => LoopStep::Supervision(step),
        step = next_exec_step(
            handle,
            runtime_exit,
            STREAM_END_RUNTIME_EXIT_GRACE,
            accepting_events,
        ) => {
            LoopStep::Exec(step)
        }
    }
}

/// Advance the frame a previous step accepted. Pending when there is none, so the
/// branch needs no gate and no `unreachable!`.
///
/// Cancel-safe by construction: the progress lives in the frame, not in this
/// future, so an interrupted poll resumes at the same offset and re-attempts only
/// the flush when the write was already complete. The residual is the sink's own:
/// dropping a Tokio blocking-pool write cannot cancel the syscall it dispatched
/// (documented in `main.rs`'s full-pipe control), so bytes the kernel has already
/// taken are reported by the sink on the next poll rather than lost or duplicated.
async fn forward_pending<O, E>(
    frame: &mut Option<PendingFrame>,
    output: &mut ExecOutput<'_, O, E>,
    operation: StreamOperation,
) -> Result<()>
where
    O: tokio::io::AsyncWrite + Unpin,
    E: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    let Some(pending) = frame.as_mut() else {
        return std::future::pending().await;
    };
    let stream = pending.stream;
    if let FrameState::Done { written, flushed } = &pending.state {
        return report_frame(stream, operation, written, flushed);
    }
    let sink: &mut (dyn tokio::io::AsyncWrite + Unpin) = match stream {
        GuestStream::Stdout => &mut *output.stdout,
        GuestStream::Stderr => &mut *output.stderr,
    };
    let written = write_frame(pending, sink).await;
    // Attempted whatever the write did, before either outcome is reported: the
    // legacy contract reports the write's error only after trying both, and a
    // direct launch's 125 must name the same failure it always did.
    let flushed = sink.flush().await;
    let reported = report_frame(stream, operation, &written, &flushed);
    pending.state = FrameState::Done { written, flushed };
    reported
}

/// The loop's result for a frame both the write and the flush were attempted for.
///
/// The legacy sink swallows both outcomes, deliberately: a tool or shell launch
/// whose output pipe dies keeps reporting the guest's own status, and this ticket
/// must not change that. A direct launch checks both, because a lost stdout is a
/// launcher failure (125) there — the one deliberate, local, regression-tested
/// exception (#398). `operation` is the only thing that decision reads.
fn report_frame(
    stream: GuestStream,
    operation: StreamOperation,
    written: &std::io::Result<()>,
    flushed: &std::io::Result<()>,
) -> Result<()> {
    if !operation.checks_sinks() {
        return Ok(());
    }
    written
        .as_ref()
        .map_err(|error| anyhow::anyhow!("writing guest {} failed: {error}", stream.name()))?;
    flushed
        .as_ref()
        .map_err(|error| anyhow::anyhow!("flushing guest {} failed: {error}", stream.name()))?;
    Ok(())
}

/// Take everything the sink accepts, advancing the frame's offset after each
/// reported count. `Ok(0)` is `WriteZero`, exactly as `write_all` treats it.
async fn write_frame(
    pending: &mut PendingFrame,
    sink: &mut (dyn tokio::io::AsyncWrite + Unpin),
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    while pending.offset < pending.bytes.len() {
        match sink.write(&pending.bytes[pending.offset..]).await {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(count) => pending.offset += count,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Poll the held signal send. Pending when the slot is empty.
async fn awaiting_signal(signalling: &mut Option<PendingSend>) -> Result<()> {
    match signalling {
        Some(send) => send.as_mut().await,
        None => std::future::pending().await,
    }
}

/// [`InputPump::finished`] over the optional pump; pending when there is none,
/// so the select arm needs no `unwrap`/`unreachable!`.
async fn pump_finished(
    pump: &mut Option<InputPump>,
) -> Result<crate::direct_input::InputEnd, InputFailure> {
    match pump.as_mut() {
        Some(pump) => pump.finished().await,
        None => std::future::pending().await,
    }
}

/// The pending input-failure grace once it expires; pending while there is
/// none. The error is rendered at expiry so the record stays in place.
async fn input_grace_expired(pending: &mut Option<PendingInputFailure>) -> anyhow::Error {
    match pending.as_mut() {
        Some(pending) => {
            (&mut pending.deadline).await;
            pending.failure.error()
        }
        None => std::future::pending().await,
    }
}
/// One step of racing an exec event stream against the sandbox's own
/// runtime exit — see [`next_exec_step`].
#[derive(Debug)]
enum ExecStep {
    /// The event stream produced an event.
    Event(microsandbox::sandbox::exec::ExecEvent),
    /// The event stream ended (channel closed) without an `Exited` event.
    StreamEnded,
    /// The sandbox process exited while the event stream was still open.
    /// Carries a short diagnostic detail (exit status or wait error) for
    /// the caller to fold into its own error message.
    RuntimeExited(String),
}

/// How long [`next_exec_step`] waits for the in-flight `runtime_exit`
/// future to complete after it has already observed the exec stream close,
/// before giving up and reporting a plain [`ExecStep::StreamEnded`].
///
/// On a real VMM kill the relay socket EOFs essentially instantly, so the
/// stream close is observed first almost every time — `sandbox.wait()`
/// (which classifies the exit and writes `msb-exit.log`) needs a moment
/// longer to actually reap the child. `child_reaping.rs`'s
/// `killed_vmm_child_is_reaped_and_reported_not_blocked` confirmed this
/// resolves "promptly" against a real sandbox; this budget is comfortably
/// above that observed latency while staying well short of anything a
/// human at a CLI would call a hang. If the stream closed for some other
/// reason and the sandbox process is genuinely still alive, this bound is
/// what keeps `next_exec_step` from hanging on it.
/// Also bounds stdin-credit closure reconciliation in streamed and PTY sessions:
/// the SDK may close credit before delivering the guest's terminal event.
pub(crate) const STREAM_END_RUNTIME_EXIT_GRACE: std::time::Duration =
    std::time::Duration::from_secs(3);

/// Format a resolved `runtime_exit` result into the short diagnostic detail
/// carried by [`ExecStep::RuntimeExited`].
fn describe_runtime_exit(
    result: microsandbox::MicrosandboxResult<std::process::ExitStatus>,
) -> String {
    match result {
        Ok(status) => format!("exit status: {status:?}"),
        Err(err) => format!("wait() failed: {err}"),
    }
}

/// Await the next exec event, racing it against `runtime_exit`.
///
/// This is the testable seam for issue #41's "never block forever on an
/// exited VMM" requirement: if the sandbox process dies while the exec
/// stream is still open (rather than the stream itself observing the
/// closed relay socket and ending on its own), this future resolves with
/// [`ExecStep::RuntimeExited`] instead of leaving the caller's `recv()`
/// pending indefinitely. `runtime_exit` must be pinned once by the caller
/// (via [`RuntimeExit`]) and reused across calls, mirroring the standard
/// `tokio::pin!`-a-long-lived-future-then-race-it-in-a-loop idiom — each
/// call here re-polls the *same* future rather than starting a fresh wait.
///
/// Follow-up fix: a plain `tokio::select!` between `events.recv()` and
/// `runtime_exit` has a real-world ordering bug. On an actual VMM kill, the
/// relay socket's EOF is observed by `events.recv() -> None` before
/// `sandbox.wait()` (backing `runtime_exit`) gets to complete — which means
/// `sandbox.wait()`'s exit classification, and the `msb-exit.log`
/// post-mortem write it performs, would never happen if we reported
/// `StreamEnded` right there (the still-in-flight `runtime_exit` future
/// would just be dropped by the caller). So when `events.recv()` resolves
/// to `None`, this function does *not* immediately report `StreamEnded`:
/// it first gives the already-in-flight `runtime_exit` future a bounded
/// ([`STREAM_END_RUNTIME_EXIT_GRACE`]) chance to finish, so the caller
/// reliably sees the classified [`ExecStep::RuntimeExited`] (and the log
/// write has reliably happened) instead of racing ahead of it. Only if
/// `runtime_exit` doesn't resolve within the grace window — i.e. the
/// stream closed for some reason other than the VMM dying — does this fall
/// back to `StreamEnded`, so a non-crash stream closure still can't hang.
async fn next_exec_step(
    events: &mut impl GuestEvents,
    runtime_exit: &mut RuntimeExit<'_>,
    stream_end_grace: std::time::Duration,
    accepting_events: bool,
) -> ExecStep {
    tokio::select! {
        // Gated, not removed: while a guest frame is still on its way to the
        // host, a second frame must not be accepted, but the runtime's own end
        // stays observable — otherwise a stalled consumer would hide a dead VMM
        // behind a write that can never finish.
        event = events.recv(), if accepting_events => match event {
            Some(event) => ExecStep::Event(event),
            None => match tokio::time::timeout(stream_end_grace, &mut *runtime_exit).await {
                Ok(result) => ExecStep::RuntimeExited(describe_runtime_exit(result)),
                Err(_) => ExecStep::StreamEnded,
            },
        },
        result = &mut *runtime_exit => ExecStep::RuntimeExited(describe_runtime_exit(result)),
    }
}
