//! The NDJSON v1 transport to the macOS notification helper, and the one task
//! that owns it.
//!
//! Requirements this file carries (issue #501 slice 4, B6/S6/S7):
//!
//! * **One owner.** A single task owns the helper child, the acknowledged banner
//!   state and the operation sequence. Nothing else may write to the helper, so
//!   "remove after post" can be an ordering this code enforces rather than an
//!   assumption about two writers. The child is owned by [`ReapingChild`], whose
//!   `Drop` kills and reaps it, so no path — a dropped handle, a timed-out
//!   `finish`, a panic — leaves the process behind.
//! * **Serialized operations.** A `Post` or `Remove` is never written while the
//!   previous one is waiting for its acknowledgement, and every wait is bounded
//!   by [`OP_ACK_TIMEOUT`]. A late acknowledgement is ignored rather than
//!   confused with the current one, because every operation carries a monotonic
//!   `seq` that the helper echoes back; an acknowledgement whose `id` is not the
//!   banner the operation named is a protocol failure, because one banner per
//!   session is replaced in place and the ID cannot be inferred from the `seq`.
//! * **Truthful banner state.** [`AckedState`] moves to `Present` only on
//!   `posted { ok: true }` and back to `Absent` only on `removed { ok: true }`.
//!   A write error, an ack timeout, a `posted { ok: false }` or an EOF while an
//!   operation was in flight leaves it `Ambiguous`, which the next `Remove`
//!   reconciles.
//! * **Nothing reaches the operator's stderr.** The child's stderr is
//!   `/dev/null`; the only line this feature prints is the session's hint, which
//!   the caller owns.
//! * **A launch never fails here** (R12). Every failure is a state, not an error
//!   returned to the launch: the helper is respawned within a bounded number of
//!   attempts and otherwise stays quiet.
//! * **The permission dialog is not a timeout.** `auth { status:
//!   "notDetermined" }` is a phase of its own: no `post`, no `remove`, and
//!   therefore no acknowledgement timer and no failure counted while the operator
//!   decides. Only an explicit `notDetermined` frame gates anything, so a helper
//!   that never sends `auth` cannot silence the session (see
//!   [`Driver::authorization`]).
//!
//! The clock is `tokio::time::Instant`, so a test can run the whole lifecycle
//! under `#[tokio::test(start_paused = true)]`; the coalescer is synchronous and
//! takes `std::time::Instant`, so the two meet at [`std_now`].

use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;

use crate::allowances::{LiveAllowances, Offer, grantable_destination};
use crate::egress_policy::Allowance;
use crate::notify::FinalWriteStatus;
use crate::notify::coalesce::{
    Coalescer, DesiredState, EntryOffer, NotificationPayload, PromptMode, PromptSignal,
    SessionMeta, Timings,
};
use crate::refusal::feed::{Hint, LiveRefusals};
use crate::refusal::{RefusalEntry, SessionId, SessionSnapshot, Update};

/// The only protocol version this build speaks (S6).
pub(crate) const PROTOCOL_VERSION: u32 = 1;

/// The longest line the helper may send. A longer one is a frame this build does
/// not understand, and it is skipped rather than buffered (S6).
pub(crate) const MAX_HELPER_LINE_BYTES: usize = 16 * 1024;

/// How long one `Post`/`Remove` may wait for its acknowledgement.
pub(crate) const OP_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a graceful quit may take before the child is killed.
pub(crate) const QUIT_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// How long one helper command write may take, including wait for first byte.
pub(crate) const HELPER_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a Quit write may take before the child is killed.
pub(crate) const HELPER_QUIT_WRITE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(500);

/// Outcome of one bounded helper command write.
#[derive(Debug)]
pub(crate) enum HelperWriteOutcome {
    Written,
    /// Ignore won before the first byte; nothing was written, not a failure.
    Cancelled,
    TimedOutBeforeFirstByte,
    Partial {
        written: usize,
        timed_out: bool,
    },
    FailedBeforeFirstByte(std::io::Error),
}

/// The whole cleanup-only spawn: spawn, `Remove`, `Quit`, reap.
pub(crate) const CLEANUP_SPAWN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(1500);

/// How long [`crate::notify::NotifierHandle::finish`] — and the shutdown
/// [`crate::notify::NotifierHandle`]'s `Drop` asks for — waits for the driver.
///
/// 3 s, not the plan's 1.5 s (recorded deviation, F2): 1.5 s is shorter than
/// [`OP_ACK_TIMEOUT`], so a post written just before teardown could never settle
/// and every teardown with an operation in flight aborted the driver instead of
/// folding the final snapshot. The arithmetic: 2 s for the operation in flight
/// ([`OP_ACK_TIMEOUT`]) + 500 ms for the graceful quit ([`QUIT_WAIT`]) + 500 ms of
/// margin.
///
/// Bounded honestly: a teardown that needs *both* an in-flight settle and a final
/// post can take 2 s + 2 s + 500 ms, and 3 s will abort that one. The final post
/// is the only thing lost, and only when the helper is already slow enough to be
/// two acknowledgements behind.
pub(crate) const NOTIFY_FINISH_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// After this long with nothing to do the helper is quit, so a session that
/// stops refusing does not keep an AppKit process alive.
pub(crate) const HELPER_IDLE_EXIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How many consecutive failed operations (spawn, write, acknowledgement) are
/// tolerated before this session stops trying. Two: one transient failure is
/// worth retrying, a helper that fails twice in a row is not going to start
/// working, and the stderr hint plus `agent-vm access` remain (R12).
const MAX_FAILURES: u32 = 2;

/// The argument that puts the helper into `serve` mode.
const SERVE_ARG: &str = "serve";

/// The `auth.status` that means the permission dialog is still up: the one status
/// this driver acts on besides `denied`.
const AUTH_NOT_DETERMINED: &str = "notDetermined";

// ---------------------------------------------------------------------------
// The wire: NDJSON v1
// ---------------------------------------------------------------------------

/// One command to the helper. Serialized as a single line of JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum HelperCommand {
    Post {
        v: u32,
        seq: u64,
        id: String,
        thread: String,
        title: String,
        subtitle: String,
        body: String,
        passive: bool,
        click: ClickUserInfo,
    },
    Remove {
        v: u32,
        seq: u64,
        id: String,
    },
    Quit {
        v: u32,
    },
}

impl HelperCommand {
    fn post(seq: u64, payload: &NotificationPayload, click: &ClickUserInfo) -> Self {
        Self::Post {
            v: PROTOCOL_VERSION,
            seq,
            id: payload.id.clone(),
            thread: payload.thread.clone(),
            title: payload.title.clone(),
            subtitle: payload.subtitle.clone(),
            body: payload.body.clone(),
            passive: payload.passive,
            click: click.clone(),
        }
    }

    fn remove(seq: u64, id: &str) -> Self {
        Self::Remove {
            v: PROTOCOL_VERSION,
            seq,
            id: id.to_owned(),
        }
    }

    fn quit() -> Self {
        Self::Quit {
            v: PROTOCOL_VERSION,
        }
    }
}

/// What a click needs to open the right report hours later (B8).
///
/// Every field is launcher-originated and strict: a path that is not UTF-8 is
/// refused by [`ClickUserInfo::try_from_paths`], because JSON cannot carry it and
/// a lossy conversion would name a directory that does not exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ClickUserInfo {
    pub(crate) session: String,
    pub(crate) project: String,
    pub(crate) state_dir: String,
    pub(crate) terminal: String,
}

impl ClickUserInfo {
    /// `None` on a relative or non-UTF-8 path, or a NUL byte in one.
    ///
    /// `argv` cannot carry a NUL, and a relative path would be resolved against
    /// whatever directory the helper happens to run in, so both are refused here
    /// rather than at click time (R8).
    pub(crate) fn try_from_paths(
        session: &SessionId,
        project: &Path,
        state_root: &Path,
        terminal: &str,
    ) -> Option<Self> {
        Some(Self {
            session: session.as_str().to_owned(),
            project: wire_path(project)?,
            state_dir: wire_path(state_root)?,
            terminal: wire_text(terminal)?,
        })
    }
}

/// One line, as an operand the helper can pass to `--project` / `--state-dir`.
fn wire_path(path: &Path) -> Option<String> {
    if !path.is_absolute() {
        return None;
    }
    wire_text(path.to_str()?)
}

/// Text that survives JSON *and* `argv`: non-empty, NUL-free, valid UTF-8.
fn wire_text(text: &str) -> Option<String> {
    if text.is_empty() || text.contains('\0') {
        return None;
    }
    Some(text.to_owned())
}

/// One event from the helper.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum HelperEvent {
    Launched {
        v: u32,
        #[serde(default)]
        serving: bool,
        #[serde(default)]
        pid: u32,
    },
    Auth {
        v: u32,
        #[serde(default)]
        granted: bool,
        #[serde(default)]
        status: String,
        #[serde(default, rename = "alertStyle")]
        alert_style: String,
        #[serde(default)]
        error: String,
    },
    Posted {
        v: u32,
        seq: u64,
        id: String,
        #[serde(default)]
        ok: bool,
        #[serde(default)]
        denied: bool,
        #[serde(default)]
        error: String,
    },
    Removed {
        v: u32,
        seq: u64,
        id: String,
        #[serde(default)]
        ok: bool,
    },
    Click {
        v: u32,
        action: String,
        session: String,
    },
    OpenFailed {
        v: u32,
        session: String,
        error: String,
    },
    StdinClosed {
        v: u32,
    },
    /// A frame whose `type` this build does not know. It is skipped rather than
    /// treated as an error, so a newer helper cannot break an older launcher.
    #[serde(other)]
    Unknown,
}

/// Decode one line. `None` for anything this build must skip: malformed JSON, a
/// missing or wrong `v`, an unknown shape (S6).
fn decode(line: &[u8]) -> Option<HelperEvent> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    if value.get("v")?.as_u64()? != u64::from(PROTOCOL_VERSION) {
        return None;
    }
    serde_json::from_value(value).ok()
}

/// Encode one command as one line.
fn encode(command: &HelperCommand) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(command).map_err(io::Error::other)?;
    line.push(b'\n');
    Ok(line)
}

// ---------------------------------------------------------------------------
// Backends
// ---------------------------------------------------------------------------

impl PartialEq for HelperWriteOutcome {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Written, Self::Written) => true,
            (Self::Cancelled, Self::Cancelled) => true,
            (Self::TimedOutBeforeFirstByte, Self::TimedOutBeforeFirstByte) => true,
            (
                Self::Partial {
                    written: a,
                    timed_out: at,
                },
                Self::Partial {
                    written: b,
                    timed_out: bt,
                },
            ) => a == b && at == bt,
            (Self::FailedBeforeFirstByte(a), Self::FailedBeforeFirstByte(b)) => {
                a.kind() == b.kind()
            }
            _ => false,
        }
    }
}

/// The helper process, as the driver sees it: write one line, read one line,
/// close stdin, go away.
pub(crate) trait HelperBackend: Send {
    /// Legacy whole-line write retained as the default seam for tests; the
    /// driver itself always calls the bounded methods below.
    fn write<'a>(&'a mut self, command: &'a HelperCommand) -> BoxFuture<'a, io::Result<()>> {
        let _ = command;
        Box::pin(async { Ok(()) })
    }

    fn write_post<'a>(
        &'a mut self,
        command: &'a HelperCommand,
        ticket: crate::refusal::DesktopTicket,
        live: &'a Arc<LiveRefusals>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, io::Result<HelperWriteOutcome>> {
        let _ = (ticket, live, deadline);
        Box::pin(async move {
            self.write(command)
                .await
                .map(|()| HelperWriteOutcome::Written)
        })
    }

    fn write_command<'a>(
        &'a mut self,
        command: &'a HelperCommand,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, io::Result<HelperWriteOutcome>> {
        let _ = deadline;
        Box::pin(async move {
            self.write(command)
                .await
                .map(|()| HelperWriteOutcome::Written)
        })
    }

    /// The next event, or `None` at EOF. Cancel-safe: bytes already read stay
    /// buffered in the backend, so dropping the future loses nothing.
    fn read(&mut self) -> BoxFuture<'_, io::Result<Option<HelperEvent>>>;
    fn close_stdin(&mut self) -> BoxFuture<'_, ()>;
    /// Kill if still running, then reap. Idempotent.
    fn terminate(&mut self) -> BoxFuture<'_, ()>;
}

/// How the driver obtains a backend. Production reads the executable once; a
/// test hands out in-memory fakes.
pub(crate) trait HelperSpawner: Send + Sync {
    fn spawn(&self) -> BoxFuture<'static, io::Result<Box<dyn HelperBackend>>>;
}

/// The helper process, held so that dropping the driver's future still kills and
/// reaps it (F3).
struct ReapingChild {
    child: Option<Child>,
}

impl ReapingChild {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn take(&mut self) -> Option<Child> {
        self.child.take()
    }

    #[cfg(test)]
    fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|child| child.id())
    }
}

impl Drop for ReapingChild {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let _ = child.start_kill();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    let _ = child.wait().await;
                });
            }
            Err(_) => {
                let _ = child.try_wait();
            }
        }
    }
}

enum WriterRequest {
    Write {
        line: Vec<u8>,
        ticket: Option<crate::refusal::DesktopTicket>,
        live: Option<Arc<LiveRefusals>>,
        deadline: std::time::Instant,
        reply: tokio::sync::oneshot::Sender<io::Result<HelperWriteOutcome>>,
    },
}

struct HelperWriter {
    sender: Option<std::sync::mpsc::Sender<WriterRequest>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn set_child_nonblocking(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: fcntl reads/updates flags on this child-owned descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0 {
        let result = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn poll_child_writable(fd: std::os::fd::RawFd, timeout: std::time::Duration) -> io::Result<bool> {
    let mut polled = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: polled is a live one-element pollfd naming fd.
    let ready = unsafe { libc::poll(&mut polled, 1, timeout_ms) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    if ready == 0 {
        return Ok(false);
    }
    if polled.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(polled.revents & (libc::POLLOUT | libc::POLLHUP) != 0)
}

fn raw_write_fd(fd: std::os::fd::RawFd, bytes: &[u8]) -> io::Result<usize> {
    // SAFETY: fd is the child-owned stdin pipe and bytes is a live slice.
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(written as usize)
    }
}

fn write_remaining(
    fd: std::os::fd::RawFd,
    mut bytes: &[u8],
    mut total: usize,
    deadline: std::time::Instant,
    stop: &std::sync::atomic::AtomicBool,
) -> HelperWriteOutcome {
    while !bytes.is_empty() {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return HelperWriteOutcome::Partial {
                written: total,
                timed_out: false,
            };
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return HelperWriteOutcome::Partial {
                written: total,
                timed_out: true,
            };
        }
        let remaining = deadline.saturating_duration_since(now);
        match poll_child_writable(fd, remaining.min(std::time::Duration::from_millis(20))) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(error) => {
                if total == 0 {
                    return HelperWriteOutcome::FailedBeforeFirstByte(error);
                }
                return HelperWriteOutcome::Partial {
                    written: total,
                    timed_out: false,
                };
            }
        }
        match raw_write_fd(fd, bytes) {
            Ok(0) => {
                return HelperWriteOutcome::Partial {
                    written: total,
                    timed_out: false,
                };
            }
            Ok(count) => {
                total += count;
                bytes = &bytes[count..];
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => {
                if total == 0 {
                    return HelperWriteOutcome::FailedBeforeFirstByte(error);
                }
                return HelperWriteOutcome::Partial {
                    written: total,
                    timed_out: false,
                };
            }
        }
    }
    HelperWriteOutcome::Written
}

fn write_line_bounded(
    fd: std::os::fd::RawFd,
    line: &[u8],
    ticket: Option<&crate::refusal::DesktopTicket>,
    live: Option<&Arc<LiveRefusals>>,
    deadline: std::time::Instant,
    stop: &std::sync::atomic::AtomicBool,
) -> HelperWriteOutcome {
    if let (Some(ticket), Some(live)) = (ticket, live) {
        let first_written = loop {
            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                return HelperWriteOutcome::TimedOutBeforeFirstByte;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return HelperWriteOutcome::TimedOutBeforeFirstByte;
            }
            let ticket_now = crate::refusal::FirstWriteTicket::Desktop {
                revision: ticket.revision,
                included: ticket.included.clone(),
            };
            if !live.first_write_is_live(&ticket_now) {
                return HelperWriteOutcome::Cancelled;
            }
            let remaining = deadline.saturating_duration_since(now);
            match poll_child_writable(fd, remaining.min(std::time::Duration::from_millis(20))) {
                Ok(false) => continue,
                Ok(true) => {}
                Err(error) => return HelperWriteOutcome::FailedBeforeFirstByte(error),
            }
            match live.commit_first_write(ticket_now, Some(line), |first| {
                raw_write_fd(fd, &first[..1])
            }) {
                crate::refusal::FirstWriteOutcome::Committed { written } => break written,
                crate::refusal::FirstWriteOutcome::Retry => continue,
                crate::refusal::FirstWriteOutcome::Cancelled
                | crate::refusal::FirstWriteOutcome::Stale => {
                    return HelperWriteOutcome::Cancelled;
                }
                crate::refusal::FirstWriteOutcome::Failed(error) => {
                    return HelperWriteOutcome::FailedBeforeFirstByte(error);
                }
            }
        };
        if first_written >= line.len() {
            return HelperWriteOutcome::Written;
        }
        return write_remaining(fd, &line[first_written..], first_written, deadline, stop);
    }
    write_remaining(fd, line, 0, deadline, stop)
}

fn writer_thread(
    stdin: ChildStdin,
    requests: std::sync::mpsc::Receiver<WriterRequest>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    ready: std::sync::mpsc::Sender<io::Result<()>>,
) {
    let fd = stdin.as_raw_fd();
    if let Err(error) = set_child_nonblocking(fd) {
        let _ = ready.send(Err(error));
        return;
    }
    let _ = ready.send(Ok(()));
    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        match requests.recv_timeout(std::time::Duration::from_millis(20)) {
            Ok(WriterRequest::Write {
                line,
                ticket,
                live,
                deadline,
                reply,
            }) => {
                let outcome =
                    write_line_bounded(fd, &line, ticket.as_ref(), live.as_ref(), deadline, &stop);
                let _ = reply.send(Ok(outcome));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(stdin);
}

impl HelperWriter {
    fn start(stdin: ChildStdin) -> io::Result<Self> {
        let (sender, requests) = std::sync::mpsc::channel();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (ready, ready_rx) = std::sync::mpsc::channel();
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("agent-vm-helper-writer".into())
            .spawn(move || writer_thread(stdin, requests, thread_stop, ready))
            .map_err(io::Error::other)?;
        match ready_rx.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(Ok(())) => Ok(Self {
                sender: Some(sender),
                stop,
                thread: Some(thread),
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other("the helper writer thread failed to start"))
            }
        }
    }

    fn submit(
        &self,
        line: Vec<u8>,
        ticket: Option<crate::refusal::DesktopTicket>,
        live: Option<Arc<LiveRefusals>>,
        deadline: std::time::Instant,
    ) -> io::Result<tokio::sync::oneshot::Receiver<io::Result<HelperWriteOutcome>>> {
        let sender = self
            .sender
            .as_ref()
            .ok_or_else(|| io::Error::other("the helper's stdin is closed"))?;
        let (reply, receiver) = tokio::sync::oneshot::channel();
        sender
            .send(WriterRequest::Write {
                line,
                ticket,
                live,
                deadline,
                reply,
            })
            .map_err(|_| io::Error::other("the helper writer thread stopped"))?;
        Ok(receiver)
    }

    fn shutdown(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for HelperWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The production helper: a real child process speaking NDJSON on its stdio.
pub(crate) struct ChildHelperBackend {
    child: ReapingChild,
    writer: Option<HelperWriter>,
    frames: Frames<ChildStdout>,
}

impl ChildHelperBackend {
    pub(crate) fn spawn(binary: &Path) -> io::Result<Self> {
        let mut child = Command::new(binary)
            .arg(SERVE_ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("the helper has no stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("the helper has no stdout"))?;
        let writer = HelperWriter::start(stdin)?;
        Ok(Self {
            child: ReapingChild::new(child),
            writer: Some(writer),
            frames: Frames::new(stdout),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_binary(binary: &Path) -> io::Result<Self> {
        Self::spawn(binary)
    }

    #[cfg(test)]
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.pid()
    }
}

impl HelperBackend for ChildHelperBackend {
    fn write<'a>(&'a mut self, command: &'a HelperCommand) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = std::time::Instant::now() + HELPER_WRITE_TIMEOUT;
            let outcome = self.write_command(command, deadline).await?;
            match outcome {
                HelperWriteOutcome::Written => Ok(()),
                _ => Err(io::Error::other(
                    "the helper command write did not complete",
                )),
            }
        })
    }

    fn write_post<'a>(
        &'a mut self,
        command: &'a HelperCommand,
        ticket: crate::refusal::DesktopTicket,
        live: &'a Arc<LiveRefusals>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, io::Result<HelperWriteOutcome>> {
        Box::pin(async move {
            let line = encode(command)?;
            let writer = self
                .writer
                .as_ref()
                .ok_or_else(|| io::Error::other("the helper's stdin is closed"))?;
            let receiver = writer.submit(line, Some(ticket), Some(Arc::clone(live)), deadline)?;
            receiver
                .await
                .map_err(|_| io::Error::other("the helper writer thread stopped"))?
        })
    }

    fn write_command<'a>(
        &'a mut self,
        command: &'a HelperCommand,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, io::Result<HelperWriteOutcome>> {
        Box::pin(async move {
            let line = encode(command)?;
            let writer = self
                .writer
                .as_ref()
                .ok_or_else(|| io::Error::other("the helper's stdin is closed"))?;
            let receiver = writer.submit(line, None, None, deadline)?;
            receiver
                .await
                .map_err(|_| io::Error::other("the helper writer thread stopped"))?
        })
    }

    fn read(&mut self) -> BoxFuture<'_, io::Result<Option<HelperEvent>>> {
        Box::pin(async move { self.frames.next().await })
    }

    fn close_stdin(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(mut writer) = self.writer.take() {
                let stop = Arc::clone(&writer.stop);
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = tokio::task::spawn_blocking(move || writer.shutdown()).await;
            }
        })
    }

    fn terminate(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(mut writer) = self.writer.take() {
                writer.shutdown();
            }
            let Some(mut child) = self.child.take() else {
                return;
            };
            let _ = child.start_kill();
            let _ = child.wait().await;
        })
    }
}

/// The line framing every helper frame goes through (S6): one newline-delimited
/// line at a time, at most [`MAX_HELPER_LINE_BYTES`], resynchronizing after an
/// oversize line without ever buffering more than the cap.
///
/// One implementation for the child's stdout and for the tests' byte slice
/// ([`Frames::from_bytes`]), so the boundaries are the ones the child really runs
/// rather than a second copy of the rules (F5).
struct Frames<R> {
    reader: BufReader<R>,
    /// Bytes read but not yet consumed as a line. Kept across `next` calls so a
    /// cancelled read loses nothing.
    line: Vec<u8>,
    /// Set while skipping an oversize frame: everything up to the next newline is
    /// dropped, so a line longer than the cap cannot grow this buffer.
    discarding: bool,
}

impl<R: AsyncRead + Unpin> Frames<R> {
    fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            line: Vec::new(),
            discarding: false,
        }
    }

    /// The next frame this build understands, or `None` at EOF.
    ///
    /// An oversize line, malformed JSON, an event shape this build does not know
    /// and any `v` but ours are skipped rather than reported, so a newer helper
    /// cannot break an older launcher. At EOF a partial line is dropped: nothing
    /// can tell whether the rest would have made it a frame.
    async fn next(&mut self) -> io::Result<Option<HelperEvent>> {
        loop {
            // Whatever is already buffered comes first. The frame that follows an
            // oversize one can arrive in the same read as its terminator, so
            // reading again before taking it would lose it at EOF.
            match self.take_line() {
                Line::Absent => {}
                Line::Skipped => continue,
                Line::Frame(bytes) => {
                    if bytes.len() > MAX_HELPER_LINE_BYTES {
                        continue;
                    }
                    if let Some(event) = decode(&bytes) {
                        return Ok(Some(event));
                    }
                    continue;
                }
            }
            if self.line.len() > MAX_HELPER_LINE_BYTES {
                // An oversize line with no terminator yet: forget what we have
                // and skip to the newline that ends it.
                self.line.clear();
                self.discarding = true;
            }
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                // EOF: whatever is left is a line that never ended.
                self.line.clear();
                self.discarding = false;
                return Ok(None);
            }
            self.line.extend_from_slice(available);
            let read = available.len();
            self.reader.consume(read);
        }
    }

    /// Take one complete line out of `line`.
    fn take_line(&mut self) -> Line {
        let Some(end) = self.line.iter().position(|byte| *byte == b'\n') else {
            return Line::Absent;
        };
        let mut bytes: Vec<u8> = self.line.drain(..=end).collect();
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
        if self.discarding {
            self.discarding = false;
            return Line::Skipped;
        }
        Line::Frame(bytes)
    }
}

/// What one [`Frames::take_line`] call found.
enum Line {
    /// No terminator in the buffer yet.
    Absent,
    /// A line was consumed and dropped: the remainder of an oversize one.
    Skipped,
    /// One complete line, without its terminator.
    Frame(Vec<u8>),
}

#[cfg(test)]
impl Frames<io::Cursor<Vec<u8>>> {
    /// The production framing over an in-memory stream, so a test can drive the
    /// boundaries a child would have to hit by chance.
    fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self::new(io::Cursor::new(bytes.into()))
    }
}

/// The production spawner: one executable path, spawned on demand.
pub(crate) struct ChildHelperSpawner {
    binary: PathBuf,
}

impl ChildHelperSpawner {
    pub(crate) fn new(binary: PathBuf) -> Self {
        Self { binary }
    }
}

impl HelperSpawner for ChildHelperSpawner {
    fn spawn(&self) -> BoxFuture<'static, io::Result<Box<dyn HelperBackend>>> {
        let binary = self.binary.clone();
        Box::pin(async move {
            let backend = ChildHelperBackend::spawn(&binary)?;
            Ok(Box::new(backend) as Box<dyn HelperBackend>)
        })
    }
}

// ---------------------------------------------------------------------------
// The client: one child, one line at a time
// ---------------------------------------------------------------------------

/// What a read produced.
enum ClientEvent {
    Event(HelperEvent),
    Eof,
    /// A read that did not produce a line. Every consumer treats it as [`Eof`]:
    /// the child is gone and nothing is owed to it. The error is carried anyway
    /// because it is the only clue when a helper dies for a reason the protocol
    /// does not explain, and a future reader of this state machine should not have
    /// to re-add the plumbing to see it.
    Failed(#[allow(dead_code)] io::Error),
}

/// The driver's view of the child process, with no protocol knowledge: it writes
/// whole commands, reads whole events and closes cleanly.
struct HelperClient {
    spawner: Box<dyn HelperSpawner>,
    backend: Option<Box<dyn HelperBackend>>,
}

impl HelperClient {
    fn new(spawner: Box<dyn HelperSpawner>) -> Self {
        Self {
            spawner,
            backend: None,
        }
    }

    fn is_running(&self) -> bool {
        self.backend.is_some()
    }

    async fn spawn(&mut self) -> io::Result<()> {
        self.backend = None;
        self.backend = Some(self.spawner.spawn().await?);
        Ok(())
    }

    async fn send_post(
        &mut self,
        command: &HelperCommand,
        ticket: crate::refusal::DesktopTicket,
        live: &Arc<LiveRefusals>,
        deadline: std::time::Instant,
    ) -> io::Result<HelperWriteOutcome> {
        let backend = self
            .backend
            .as_mut()
            .ok_or_else(|| io::Error::other("the helper is not running"))?;
        backend.write_post(command, ticket, live, deadline).await
    }

    async fn send_command(
        &mut self,
        command: &HelperCommand,
        deadline: std::time::Instant,
    ) -> io::Result<HelperWriteOutcome> {
        let backend = self
            .backend
            .as_mut()
            .ok_or_else(|| io::Error::other("the helper is not running"))?;
        backend.write_command(command, deadline).await
    }

    /// The next event. Parks for ever with no child, so the driver's `select!`
    /// branch is inert instead of busy.
    async fn next_event(&mut self) -> ClientEvent {
        let Some(backend) = self.backend.as_mut() else {
            return std::future::pending().await;
        };
        match backend.read().await {
            Ok(Some(event)) => ClientEvent::Event(event),
            Ok(None) => ClientEvent::Eof,
            Err(error) => ClientEvent::Failed(error),
        }
    }

    async fn close_stdin(&mut self) {
        if let Some(backend) = self.backend.as_mut() {
            backend.close_stdin().await;
        }
    }

    async fn terminate(&mut self) {
        if let Some(mut backend) = self.backend.take() {
            backend.terminate().await;
        }
    }

    /// `Quit`, drop stdin, wait up to `wait` for the child to go, then kill and
    /// reap whatever is left. Events that arrive in the window are discarded: the
    /// session is over, so nothing they say can still be acted on.
    async fn graceful_close(&mut self, wait: std::time::Duration) {
        if !self.is_running() {
            return;
        }
        let write_budget = wait.min(HELPER_QUIT_WRITE_TIMEOUT);
        let deadline = std::time::Instant::now() + write_budget;
        let quit_line_len = encode(&HelperCommand::quit())
            .map(|line| line.len())
            .unwrap_or(usize::MAX);
        let wrote = match tokio::time::timeout(
            write_budget + std::time::Duration::from_millis(100),
            self.send_command(&HelperCommand::quit(), deadline),
        )
        .await
        {
            Ok(Ok(HelperWriteOutcome::Written)) => true,
            Ok(Ok(HelperWriteOutcome::Partial { written, .. })) if written >= quit_line_len => true,
            _ => false,
        };
        if !wrote {
            self.terminate().await;
            return;
        }
        self.close_stdin().await;
        let deadline = Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.next_event()).await {
                Ok(ClientEvent::Eof) | Ok(ClientEvent::Failed(_)) | Err(_) => break,
                Ok(ClientEvent::Event(_)) => continue,
            }
        }
        self.terminate().await;
    }
}

// ---------------------------------------------------------------------------
// The acknowledged banner
// ---------------------------------------------------------------------------

/// What this session knows about the banner the helper is showing (B6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AckedState {
    /// No banner: a post is an add, and there is nothing to remove.
    Absent,
    /// The helper confirmed `posted { ok: true }` for this ID.
    Present { id: String },
    /// An operation's outcome is unknown (write error, ack timeout, EOF while in
    /// flight). The next `Remove` reconciles it.
    Ambiguous,
}

impl AckedState {
    /// Whether a banner may exist. `Ambiguous` counts as "may": the coalescer
    /// then reports `DesiredState::None` once nothing is owed, which is exactly
    /// the reconcile a `Remove` performs.
    fn maybe_present(&self) -> bool {
        !matches!(self, Self::Absent)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Process {
    /// No child. Kept `AckedState` across this state on purpose.
    Idle,
    Ready,
    /// Too many consecutive failures: this session stops trying (R12).
    Broken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Post,
    Remove,
}

struct PendingOp {
    seq: u64,
    kind: OpKind,
    /// The banner this operation names. An acknowledgement has to echo it: one
    /// banner per session is replaced in place, so a `seq` that matches but an
    /// `id` that does not is a protocol failure, not an accept (F4).
    expected_id: String,
    /// For a `Post`: the coalescer revision it carried and the entries it spoke
    /// for, so its acknowledgement can settle exactly those.
    post: Option<(u64, Vec<String>)>,
    deadline: Instant,
}

/// Everything the driver needs from the launch.
pub(crate) struct DriverInputs {
    pub(crate) refusals: Arc<LiveRefusals>,
    pub(crate) allowances: Arc<LiveAllowances>,
    pub(crate) notifications_off: Arc<Hint>,
    pub(crate) meta: SessionMeta,
    pub(crate) mode: PromptMode,
    pub(crate) click: ClickUserInfo,
    /// A test seam at the one instant a test cannot otherwise reach: between
    /// building a `Post` and committing it, where the pre-commit drain runs (F1,
    /// F6). `#[cfg(test)]`, so no production build carries a hook at all.
    #[cfg(test)]
    pub(crate) before_commit: Option<Box<dyn FnMut() + Send>>,
}

/// What a completion request asks for.
pub(crate) enum FinishPlan {
    /// The session ended: fold the last drained snapshot, flush one final post
    /// when the final write persisted, then close (R9, B5).
    Session {
        snapshot: SessionSnapshot,
        status: FinalWriteStatus,
    },
    /// The handle was dropped without `finish`: nothing may be folded and no
    /// banner may claim durability, but the child is closed by the same bounded
    /// path, so it is never left running (F3).
    Abandoned,
}

/// The session's completion request.
pub(crate) struct FinishRequest {
    pub(crate) plan: FinishPlan,
    pub(crate) done: oneshot::Sender<()>,
}

/// Start the driver task's body.
pub(crate) async fn run(
    inputs: DriverInputs,
    signals: mpsc::UnboundedReceiver<PromptSignal>,
    spawner: Box<dyn HelperSpawner>,
    requests: mpsc::UnboundedReceiver<FinishRequest>,
) {
    Driver::new(inputs, signals, spawner, requests).run().await
}

/// One wakeup.
enum Tick {
    Finish(Option<FinishRequest>),
    Signal(Option<PromptSignal>),
    Answer(Result<String, broadcast::error::RecvError>),
    Refusal(Result<Update, broadcast::error::RecvError>),
    Event(ClientEvent),
    Timer,
}

struct Driver {
    coalescer: Coalescer,
    allowances: Arc<LiveAllowances>,
    refusals: Arc<LiveRefusals>,
    notifications_off: Arc<Hint>,
    refusals_rx: broadcast::Receiver<Update>,
    answers: broadcast::Receiver<String>,
    signals: mpsc::UnboundedReceiver<PromptSignal>,
    requests: mpsc::UnboundedReceiver<FinishRequest>,
    client: HelperClient,
    click: ClickUserInfo,
    /// `agent-vm.<project_hash>.<sid>`: recorded from the last post, and the
    /// fallback a reconcile uses when the ack state is `Ambiguous`.
    banner_id: String,
    /// Entry ID → canonical destination, for the answer rechecks. Only the
    /// launcher can derive this, and a recheck is a query against the session's
    /// own answer set (B3).
    destinations: HashMap<String, Allowance>,
    /// Entry ID → the highest announced attempt seq folded in.
    seen: HashMap<String, u64>,
    /// Current session ignore cutoffs, refreshed from snapshots and updates.
    cutoffs: std::collections::BTreeMap<crate::ignores::IgnoredName, u64>,
    /// Snapshot/processed revision high-water mark; older queued updates are
    /// already represented by the authoritative snapshot and must not regress it.
    reconciled_rev: u64,
    /// In-flight desktop post identity, settled on ack/failure/timeout.
    handoff: Option<(u64, Vec<String>)>,
    acked: AckedState,
    process: Process,
    /// R5, and the switch that stops a denied session from posting (R6).
    denied: bool,
    /// The helper said `notDetermined`: the permission dialog is up and
    /// human-paced. Nothing is written while this is set ([`Driver::authorization`]).
    auth_pending: bool,
    seq: u64,
    pending: Option<PendingOp>,
    /// Consecutive failed operations; reset by any acknowledgement.
    failures: u32,
    /// When to try again after a failure, so a broken helper cannot spin.
    retry_at: Option<Instant>,
    /// The test seam from [`DriverInputs::before_commit`].
    #[cfg(test)]
    before_commit: Option<Box<dyn FnMut() + Send>>,
    /// When the helper was last written to or heard from.
    last_activity: Instant,
    /// Whether the one bounded cleanup-only spawn of this idle period is still
    /// available (§3.3 B).
    cleanup_armed: bool,
    signals_open: bool,
    answers_open: bool,
    refusals_open: bool,
    requests_open: bool,
}

/// The coalescer's clock. `tokio`'s clock is the one a virtual-clock test can
/// move, and in production it is the same monotonic clock.
fn std_now() -> std::time::Instant {
    Instant::now().into_std()
}

impl Driver {
    fn new(
        inputs: DriverInputs,
        signals: mpsc::UnboundedReceiver<PromptSignal>,
        spawner: Box<dyn HelperSpawner>,
        requests: mpsc::UnboundedReceiver<FinishRequest>,
    ) -> Self {
        // B3: subscribe to the answers *before* the refusals. A grant that lands
        // between the two is then either in the answer set the intake filters
        // against or on the answers channel; subscribed the other way round it
        // could be missed by both.
        let answers = inputs.allowances.subscribe_answers();
        let (snapshot, refusals_rx) = inputs.refusals.subscribe();
        let banner_id = format!(
            "agent-vm.{}.{}",
            inputs.meta.project_hash,
            inputs.meta.session_id.as_str()
        );
        let mut driver = Self {
            coalescer: Coalescer::new(inputs.meta, inputs.mode, Timings::default()),
            allowances: Arc::clone(&inputs.allowances),
            refusals: Arc::clone(&inputs.refusals),
            notifications_off: inputs.notifications_off,
            refusals_rx,
            answers,
            signals,
            requests,
            client: HelperClient::new(spawner),
            click: inputs.click,
            banner_id,
            destinations: HashMap::new(),
            seen: HashMap::new(),
            cutoffs: std::collections::BTreeMap::new(),
            reconciled_rev: 0,
            handoff: None,
            acked: AckedState::Absent,
            process: Process::Idle,
            denied: false,
            auth_pending: false,
            seq: 0,
            pending: None,
            failures: 0,
            retry_at: None,
            #[cfg(test)]
            before_commit: inputs.before_commit,
            last_activity: Instant::now(),
            cleanup_armed: false,
            signals_open: true,
            answers_open: true,
            refusals_open: true,
            requests_open: true,
        };
        driver.intake_snapshot(snapshot);
        driver
    }

    async fn run(mut self) {
        loop {
            self.pump().await;
            match self.next_tick().await {
                Tick::Finish(Some(request)) => {
                    self.finish(request).await;
                    return;
                }
                // A closed channel is parked, never polled again: a ready branch
                // that never yields would spin the loop.
                Tick::Finish(None) => self.requests_open = false,
                Tick::Signal(Some(signal)) => self.coalescer.on_prompt_signal(signal),
                Tick::Signal(None) => self.signals_open = false,
                Tick::Answer(answer) => self.apply_answer(answer),
                Tick::Refusal(update) => self.apply_update(update),
                Tick::Event(ClientEvent::Event(event)) => self.apply_event(event).await,
                Tick::Event(ClientEvent::Eof) | Tick::Event(ClientEvent::Failed(_)) => {
                    self.child_lost().await;
                }
                Tick::Timer => {}
            }
        }
    }

    // -- intake -------------------------------------------------------------

    /// Fold one snapshot in under its cutoffs and reconcile every known row.
    fn intake_snapshot(&mut self, snapshot: SessionSnapshot) {
        self.cutoffs = snapshot.ignore_cutoffs.clone();
        self.reconcile_snapshot(&snapshot);
    }

    fn view_stack(
        &mut self,
        entry_id: &str,
        view: &crate::refusal::AnnouncedView<'_>,
        allow_lower: bool,
    ) {
        let seq = view.facts.seq;
        let known = self.seen.get(entry_id).copied().unwrap_or(0);
        if !allow_lower && seq <= known {
            return;
        }
        let projected = view.row.projected(view);
        self.seen.insert(entry_id.to_owned(), seq);
        let destination = grantable_destination(&projected).ok();
        if let Some(destination) = &destination {
            self.destinations
                .insert(entry_id.to_owned(), destination.clone());
            if self.allowances.answered(destination) {
                self.coalescer.on_answered_destination(destination);
                return;
            }
        }
        let offer = match &destination {
            Some(destination) => match self.allowances.offer(destination) {
                Ok(Offer::SessionOrProject) => EntryOffer::SessionOrProject,
                Ok(Offer::ProjectNextLaunch) => EntryOffer::ProjectNextLaunch,
                Err(_) => EntryOffer::NotGrantableOrUnofferable,
            },
            None => EntryOffer::NotGrantableOrUnofferable,
        };
        let now = std_now();
        if allow_lower {
            self.coalescer
                .reconcile_entry_view(entry_id, Some(view), destination, offer, now);
        } else {
            self.coalescer.on_entry_view(view, destination, offer, now);
        }
    }

    fn drop_view(&mut self, entry_id: &str) {
        self.destinations.remove(entry_id);
        let now = std_now();
        self.coalescer.on_ignore_cutoff(
            entry_id,
            None,
            None,
            EntryOffer::NotGrantableOrUnofferable,
            now,
        );
    }

    fn reconcile_snapshot(&mut self, snapshot: &SessionSnapshot) {
        self.reconciled_rev = self.reconciled_rev.max(snapshot.rev);
        self.cutoffs = snapshot.ignore_cutoffs.clone();
        let mut present = std::collections::HashSet::new();
        let known_ids: Vec<String> = self.seen.keys().cloned().collect();
        for entry in &snapshot.entries {
            present.insert(entry.id.clone());
            if let Some(view) = entry.announced_view(&self.cutoffs) {
                self.view_stack(&entry.id, &view, true);
            } else {
                self.drop_view(&entry.id);
            }
        }
        for id in known_ids {
            if !present.contains(&id) {
                self.drop_view(&id);
            }
        }
    }

    fn fold_entry(&mut self, entry: &RefusalEntry) {
        let cutoffs = self.cutoffs.clone();
        if let Some(view) = entry.announced_view(&cutoffs) {
            self.view_stack(&entry.id, &view, false);
        } else {
            self.drop_view(&entry.id);
        }
    }

    fn settle_desktop_handoff(&mut self, revision: u64, _acked: bool) {
        if self
            .handoff
            .as_ref()
            .is_some_and(|(current, _)| *current == revision)
        {
            self.handoff = None;
        }
    }

    fn apply_update(&mut self, update: Result<Update, broadcast::error::RecvError>) {
        match update {
            Ok(update) => {
                if update.rev <= self.reconciled_rev {
                    // A snapshot or a newer update already represents this state;
                    // folding an older ignored entry must not drop a newer row.
                    return;
                }
                if let Some((name, cutoff)) = &update.ignore_cutoff {
                    let slot = self.cutoffs.entry(name.clone()).or_insert(0);
                    *slot = (*slot).max(*cutoff);
                    let snapshot = self.refusals.snapshot();
                    self.reconcile_snapshot(&snapshot);
                } else if let Some(entry) = update.entry.as_deref() {
                    self.fold_entry(entry);
                }
                self.reconciled_rev = self.reconciled_rev.max(update.rev);
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // The wakeup list is incomplete, so the snapshot is the truth:
                // recheck the answers first, then reconcile every entry from it.
                self.recheck_answers();
                let snapshot = self.refusals.snapshot();
                if snapshot.gap || snapshot.lost > 0 {
                    tracing::warn!(
                        target: "agent_vm::refusal",
                        gap = snapshot.gap,
                        lost = snapshot.lost,
                        "refusal announcements may be incomplete after a lagged update"
                    );
                }
                self.intake_snapshot(snapshot);
            }
            Err(broadcast::error::RecvError::Closed) => self.refusals_open = false,
        }
    }

    /// One answers wakeup. The pump that follows it re-checks every destination
    /// this driver still speaks for, so a wakeup naming one destination can never
    /// leave another answered one showing.
    fn apply_answer(&mut self, answer: Result<String, broadcast::error::RecvError>) {
        match answer {
            Ok(spelling) => match Allowance::parse(&spelling) {
                Ok(destination) => {
                    self.coalescer.on_answered_destination(&destination);
                }
                // An answer this build cannot spell is one it cannot name:
                // re-check the whole set rather than assume nothing was answered.
                Err(_) => {
                    self.recheck_answers();
                }
            },
            Err(broadcast::error::RecvError::Lagged(_)) => {
                self.recheck_answers();
            }
            Err(broadcast::error::RecvError::Closed) => self.answers_open = false,
        }
    }

    /// Query the session's answer set for every destination this driver still
    /// speaks for. Returns whether anything was dropped, so a caller that is
    /// about to commit a post knows to recompute (B3).
    fn recheck_answers(&mut self) -> bool {
        let answered: Vec<(String, Allowance)> = self
            .destinations
            .iter()
            .filter(|(_, destination)| self.allowances.answered(destination))
            .map(|(id, destination)| (id.clone(), destination.clone()))
            .collect();
        let mut dropped = false;
        for (id, destination) in answered {
            self.coalescer.on_answered_destination(&destination);
            self.destinations.remove(&id);
            dropped = true;
        }
        dropped
    }

    /// Consume everything already queued, so a signal or an answer that arrived
    /// before a timer expired is acted on before the timer's post (B2).
    fn drain_intake(&mut self) {
        loop {
            match self.signals.try_recv() {
                Ok(signal) => self.coalescer.on_prompt_signal(signal),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.signals_open = false;
                    break;
                }
            }
        }
        loop {
            match self.answers.try_recv() {
                Ok(answer) => self.apply_answer(Ok(answer)),
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Lagged(missed)) => {
                    self.apply_answer(Err(broadcast::error::RecvError::Lagged(missed)))
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.answers_open = false;
                    break;
                }
            }
        }
        loop {
            match self.refusals_rx.try_recv() {
                Ok(update) => self.apply_update(Ok(update)),
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Lagged(missed)) => {
                    self.apply_update(Err(broadcast::error::RecvError::Lagged(missed)));
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.refusals_open = false;
                    break;
                }
            }
        }
    }

    // -- the loop -----------------------------------------------------------

    /// Do one round of work: settle an expired operation, then act on what the
    /// coalescer asks for, then quit an idle helper.
    async fn pump(&mut self) {
        let now = Instant::now();
        self.drain_intake();
        // A retry deadline is *consumed* by the pump that reaches it. Whatever
        // happens next — the operation runs, or posting is no longer allowed —
        // nothing is waiting on that instant any more, so a spent deadline can
        // never keep the timer armed and spin the loop.
        if self.retry_at.is_some_and(|retry| now >= retry) {
            self.retry_at = None;
        }
        if self.auth_pending {
            // The permission dialog is up (see `Self::authorization`), so nothing
            // is written: no `post`, no `remove`, and with them no acknowledgement
            // timer and no failure counted for the wait. The intake above is
            // already folded, so refusals keep collecting in the coalescer while
            // the operator decides. A pending operation cannot exist here —
            // entering the phase abandons whatever was in flight — and the idle
            // exit is part of the same silence: quitting the helper would take the
            // dialog down with it.
            return;
        }
        if let Some(pending) = &self.pending {
            if now < pending.deadline {
                // One operation at a time (B6): nothing is written while this one
                // is waiting for its acknowledgement.
                return;
            }
            self.op_timed_out().await;
            return;
        }
        match self.desired(now) {
            Some(DesiredState::Post {
                payload,
                included_ids,
                revision,
                ..
            }) => self.post(payload, included_ids, revision).await,
            Some(DesiredState::None) => self.remove().await,
            None => {}
        }
        if self.process == Process::Ready
            && self.pending.is_none()
            && now.saturating_duration_since(self.last_activity) >= HELPER_IDLE_EXIT
        {
            self.idle_exit().await;
        }
    }

    /// What the coalescer wants, with the answer check that must happen
    /// immediately before a post is committed (B3, F1).
    ///
    /// A `Post` is built by one poll and committed by the caller. Between those
    /// two the pre-commit drain runs, and it can dispose of an attempt the poll
    /// had already put in the payload: a drained [`PromptSignal::Answered`]
    /// changes the coalescer without touching [`LiveAllowances`], so
    /// `recheck_answers()` cannot see it. The payload is therefore rebuilt after
    /// the drain and *that* result is returned; the earlier one is never sent.
    ///
    /// Residual window, honestly: the caller then awaits a spawn and the write
    /// itself, so an answer that lands in that gap is only caught by the next
    /// pass — the banner may be one update behind, never a banner for an attempt
    /// this pass had already seen answered.
    fn desired(&mut self, now: Instant) -> Option<DesiredState> {
        self.drain_intake();
        self.recheck_answers();
        let polled = self.poll_desired(now);
        if !matches!(polled, Some(DesiredState::Post { .. })) {
            return polled;
        }
        // The commit point: everything queued is folded, then the payload is
        // rebuilt from what that left behind.
        #[cfg(test)]
        if let Some(hook) = self.before_commit.as_mut() {
            hook();
        }
        self.drain_intake();
        self.recheck_answers();
        self.poll_desired(now)
    }

    /// One poll, with the acknowledgement state this driver holds.
    fn poll_desired(&mut self, now: Instant) -> Option<DesiredState> {
        self.coalescer
            .poll_desired(now.into_std(), self.acked.maybe_present(), false)
    }

    /// The next instant at which [`Self::pump`] has something new to do.
    fn deadline(&self) -> Option<Instant> {
        if self.auth_pending {
            // Nothing this driver writes is time-driven until the dialog is
            // answered, and the coalescer reports already-due work as `now` — a
            // timer here would spin the loop for as long as the dialog is up. The
            // settled `auth` is an event, not a deadline.
            return None;
        }
        if let Some(pending) = &self.pending {
            return Some(pending.deadline);
        }
        if let Some(retry) = self.retry_at {
            return Some(retry);
        }
        let coalescer = self
            .coalescer
            .next_deadline(std_now())
            .map(Instant::from_std);
        let idle = (self.process == Process::Ready).then(|| self.last_activity + HELPER_IDLE_EXIT);
        match (coalescer, idle) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        }
    }

    async fn next_tick(&mut self) -> Tick {
        let deadline = self.deadline();
        let timer = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let (signals_open, answers_open) = (self.signals_open, self.answers_open);
        let (refusals_open, requests_open) = (self.refusals_open, self.requests_open);
        tokio::select! {
            // Answers before refusals, matching the subscription order: an
            // answer always gets to speak before a refusal is considered.
            biased;
            request = receive_or_park(requests_open, &mut self.requests) => Tick::Finish(request),
            answer = broadcast_or_park(answers_open, &mut self.answers) => Tick::Answer(answer),
            signal = receive_or_park(signals_open, &mut self.signals) => Tick::Signal(signal),
            update = broadcast_or_park(refusals_open, &mut self.refusals_rx) => Tick::Refusal(update),
            event = self.client.next_event() => Tick::Event(event),
            _ = timer => Tick::Timer,
        }
    }

    // -- operations ---------------------------------------------------------

    /// Make sure a child is running. `false` means it is not (and this session
    /// has recorded why); the caller must not write anything.
    async fn ensure_spawn(&mut self) -> bool {
        if self.process == Process::Ready && self.client.is_running() {
            return true;
        }
        if self.process == Process::Broken {
            return false;
        }
        if let Some(retry) = self.retry_at
            && Instant::now() < retry
        {
            return false;
        }
        match self.client.spawn().await {
            Ok(()) => {
                self.process = Process::Ready;
                self.retry_at = None;
                self.touch();
                true
            }
            Err(_) => {
                self.spawn_failed();
                false
            }
        }
    }

    async fn post(
        &mut self,
        _payload: NotificationPayload,
        _included_ids: Vec<String>,
        revision: u64,
    ) {
        if self.denied || self.process == Process::Broken {
            return;
        }
        if !self.ensure_spawn().await {
            return;
        }
        // Ignore may have arrived while spawning: drain and poll desired again
        // before building the ticket.
        self.drain_intake();
        self.recheck_answers();
        let Some(DesiredState::Post {
            payload,
            included_ids,
            revision: current_revision,
        }) = self.poll_desired(Instant::now())
        else {
            let _ = revision;
            return;
        };
        let _ = revision;
        let included_tickets = self.coalescer.included_tickets(&included_ids);
        self.post_desired(payload, included_ids, included_tickets, current_revision)
            .await;
    }

    async fn post_desired(
        &mut self,
        payload: NotificationPayload,
        included_ids: Vec<String>,
        included_tickets: Vec<(String, u64, Option<crate::ignores::IgnoredName>)>,
        revision: u64,
    ) {
        debug_assert_eq!(
            payload.id, self.banner_id,
            "one banner per session: the remove path names the same ID"
        );
        self.seq += 1;
        let seq = self.seq;
        let command = HelperCommand::post(seq, &payload, &self.click);
        let expected_id = payload.id.clone();
        let ticket = crate::refusal::DesktopTicket {
            revision,
            included: included_tickets,
        };
        let deadline = std::time::Instant::now() + HELPER_WRITE_TIMEOUT;
        let backstop = HELPER_WRITE_TIMEOUT + std::time::Duration::from_millis(100);
        let outcome = match tokio::time::timeout(
            backstop,
            self.client
                .send_post(&command, ticket, &self.refusals, deadline),
        )
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => HelperWriteOutcome::FailedBeforeFirstByte(error),
            Err(_) => HelperWriteOutcome::TimedOutBeforeFirstByte,
        };
        match outcome {
            HelperWriteOutcome::Written => {
                self.banner_id = payload.id;
                self.handoff = Some((revision, included_ids.clone()));
                self.touch();
                self.pending = Some(PendingOp {
                    seq,
                    kind: OpKind::Post,
                    expected_id,
                    post: Some((revision, included_ids)),
                    deadline: Instant::now() + OP_ACK_TIMEOUT,
                });
            }
            HelperWriteOutcome::Cancelled => {
                // Normal outcome: nothing written, nothing failed, child stays.
            }
            HelperWriteOutcome::Partial { written, .. } => {
                let full = encode(&command)
                    .map(|line| line.len())
                    .unwrap_or(usize::MAX);
                if written >= full {
                    self.banner_id = payload.id;
                    self.handoff = Some((revision, included_ids.clone()));
                    self.touch();
                    self.pending = Some(PendingOp {
                        seq,
                        kind: OpKind::Post,
                        expected_id,
                        post: Some((revision, included_ids)),
                        deadline: Instant::now() + OP_ACK_TIMEOUT,
                    });
                } else {
                    self.partial_post_failed(included_ids, revision).await;
                }
            }
            HelperWriteOutcome::TimedOutBeforeFirstByte
            | HelperWriteOutcome::FailedBeforeFirstByte(_) => {
                self.post_failed_before_first_byte().await;
            }
        }
    }

    async fn post_failed_before_first_byte(&mut self) {
        self.failures += 1;
        self.pending = None;
        self.client.terminate().await;
        self.stopped();
        self.retry_at = Some(Instant::now() + OP_ACK_TIMEOUT);
        self.touch();
    }

    async fn partial_post_failed(&mut self, included_ids: Vec<String>, revision: u64) {
        self.failures += 1;
        self.pending = None;
        self.acked = AckedState::Ambiguous;
        self.client.terminate().await;
        self.stopped();
        self.retry_at = Some(Instant::now() + OP_ACK_TIMEOUT);
        self.coalescer
            .on_post_unknown(&included_ids, revision, std_now());
        self.settle_desktop_handoff(revision, false);
        self.touch();
    }

    async fn remove(&mut self) {
        if !self.acked.maybe_present() {
            return;
        }
        match self.process {
            Process::Ready => {
                self.seq += 1;
                let seq = self.seq;
                let command = HelperCommand::remove(seq, &self.banner_id);
                let expected_id = self.banner_id.clone();
                let deadline = std::time::Instant::now() + HELPER_WRITE_TIMEOUT;
                let backstop = HELPER_WRITE_TIMEOUT + std::time::Duration::from_millis(100);
                let outcome = match tokio::time::timeout(
                    backstop,
                    self.client.send_command(&command, deadline),
                )
                .await
                {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(error)) => HelperWriteOutcome::FailedBeforeFirstByte(error),
                    Err(_) => HelperWriteOutcome::TimedOutBeforeFirstByte,
                };
                match outcome {
                    HelperWriteOutcome::Written => {
                        self.touch();
                        self.pending = Some(PendingOp {
                            seq,
                            kind: OpKind::Remove,
                            expected_id,
                            post: None,
                            deadline: Instant::now() + OP_ACK_TIMEOUT,
                        });
                    }
                    HelperWriteOutcome::Partial { written, .. }
                        if written
                            >= encode(&command)
                                .map(|line| line.len())
                                .unwrap_or(usize::MAX) =>
                    {
                        self.touch();
                        self.pending = Some(PendingOp {
                            seq,
                            kind: OpKind::Remove,
                            expected_id,
                            post: None,
                            deadline: Instant::now() + OP_ACK_TIMEOUT,
                        });
                    }
                    HelperWriteOutcome::Cancelled
                    | HelperWriteOutcome::TimedOutBeforeFirstByte
                    | HelperWriteOutcome::FailedBeforeFirstByte(_)
                    | HelperWriteOutcome::Partial { .. } => {
                        self.command_write_failed().await;
                    }
                }
            }
            // Idle with a banner that may still be up: one bounded cleanup-only
            // spawn takes it away (§3.3 B). Never when `Absent`, and never twice
            // for the same idle period.
            Process::Idle if self.cleanup_armed => self.cleanup().await,
            Process::Idle | Process::Broken => {}
        }
    }

    async fn command_write_failed(&mut self) {
        self.failures += 1;
        self.acked = AckedState::Ambiguous;
        self.pending = None;
        self.client.terminate().await;
        self.stopped();
        self.retry_at = Some(Instant::now() + OP_ACK_TIMEOUT);
        self.touch();
    }

    /// Spawn → `Remove` → `Quit` → reap, all inside [`CLEANUP_SPAWN_TIMEOUT`].
    async fn cleanup(&mut self) {
        self.cleanup_armed = false;
        let id = self.banner_id.clone();
        self.seq += 1;
        let seq = self.seq;
        let removed = tokio::time::timeout(CLEANUP_SPAWN_TIMEOUT, async {
            if self.client.spawn().await.is_err() {
                return false;
            }
            let deadline = std::time::Instant::now() + HELPER_WRITE_TIMEOUT;
            match self
                .client
                .send_command(&HelperCommand::remove(seq, &id), deadline)
                .await
            {
                Ok(HelperWriteOutcome::Written) => {}
                _ => return false,
            }
            loop {
                match self.client.next_event().await {
                    ClientEvent::Event(HelperEvent::Removed {
                        seq: acked,
                        id: acked_id,
                        ok,
                        ..
                    }) if acked == seq && acked_id == id => return ok,
                    ClientEvent::Event(_) => continue,
                    ClientEvent::Eof | ClientEvent::Failed(_) => return false,
                }
            }
        })
        .await
        .unwrap_or(false);
        self.client.graceful_close(QUIT_WAIT).await;
        self.process = Process::Idle;
        if removed {
            self.acked = AckedState::Absent;
            self.coalescer.on_remove_acked();
        } else {
            self.acked = AckedState::Ambiguous;
        }
        self.touch();
    }

    /// Quit an idle helper, keeping [`AckedState`]: the banner is still in
    /// Notification Center, so a later removal must still be able to find it.
    async fn idle_exit(&mut self) {
        self.client.graceful_close(QUIT_WAIT).await;
        self.process = Process::Idle;
        if self.acked.maybe_present() {
            self.cleanup_armed = true;
        }
        self.touch();
    }

    /// The op in flight was never acknowledged: its outcome is unknown, and the
    /// helper is replaced rather than trusted.
    async fn op_timed_out(&mut self) {
        self.pending = None;
        self.handoff = None;
        self.op_failed().await;
    }

    async fn op_failed(&mut self) {
        self.failures += 1;
        self.acked = AckedState::Ambiguous;
        self.client.terminate().await;
        self.stopped();
        self.retry_at = Some(Instant::now() + OP_ACK_TIMEOUT);
        self.touch();
    }

    fn spawn_failed(&mut self) {
        self.failures += 1;
        self.stopped();
        self.retry_at = Some(Instant::now() + OP_ACK_TIMEOUT);
        self.touch();
    }

    /// No child is running any more. A banner may still be in Notification
    /// Center, so at most one bounded cleanup-only spawn may later take it away;
    /// and enough consecutive failures end the attempts for this session.
    fn stopped(&mut self) {
        self.process = if self.failures >= MAX_FAILURES {
            Process::Broken
        } else {
            Process::Idle
        };
        if self.process == Process::Idle && self.acked.maybe_present() {
            self.cleanup_armed = true;
        }
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    // -- helper events ------------------------------------------------------

    async fn apply_event(&mut self, event: HelperEvent) {
        match event {
            // Informational, or already handled by `posted`/`removed`.
            HelperEvent::Launched { .. }
            | HelperEvent::Click { .. }
            | HelperEvent::OpenFailed { .. }
            | HelperEvent::StdinClosed { .. }
            | HelperEvent::Unknown => {}
            HelperEvent::Auth { status, .. } => {
                if status == "denied" {
                    self.deny();
                }
                self.authorization(status == AUTH_NOT_DETERMINED);
            }
            HelperEvent::Posted {
                seq,
                id,
                ok,
                denied,
                ..
            } => {
                let Some(pending) = self.settle(seq, OpKind::Post) else {
                    // A late acknowledgement for an operation this driver already
                    // gave up on: it settles nothing.
                    return;
                };
                if pending.expected_id != id {
                    // The helper named a banner this driver did not write: it
                    // cannot say what is showing, so this is a protocol failure
                    // on the existing counter, never a silent accept (F4).
                    self.ack_failed().await;
                    if denied {
                        self.deny();
                    }
                    self.touch();
                    return;
                }
                if ok {
                    self.failures = 0;
                    self.retry_at = None;
                    self.acked = AckedState::Present { id: id.clone() };
                    self.banner_id = id;
                    if let Some((revision, included_ids)) = pending.post {
                        self.coalescer
                            .on_post_acked(&included_ids, revision, std_now());
                        self.settle_desktop_handoff(revision, true);
                    }
                } else {
                    // The helper could not add it: what is showing is unknown.
                    self.ack_failed().await;
                }
                if denied {
                    self.deny();
                }
            }
            HelperEvent::Removed { seq, id, ok, .. } => {
                let Some(pending) = self.settle(seq, OpKind::Remove) else {
                    return;
                };
                if pending.expected_id != id {
                    // A `Removed` for some other banner says nothing about the
                    // one this driver asked to remove: still unknown (F4).
                    self.ack_failed().await;
                    self.touch();
                    return;
                }
                if ok {
                    self.failures = 0;
                    self.retry_at = None;
                    self.acked = AckedState::Absent;
                    self.coalescer.on_remove_acked();
                } else {
                    self.ack_failed().await;
                }
            }
        }
        self.touch();
    }

    /// Take the pending operation when `seq` and `kind` match, so an
    /// acknowledgement for an operation this driver has already timed out cannot
    /// settle the one that replaced it (B6).
    fn settle(&mut self, seq: u64, kind: OpKind) -> Option<PendingOp> {
        match &self.pending {
            Some(pending) if pending.seq == seq && pending.kind == kind => self.pending.take(),
            _ => None,
        }
    }

    /// A negative, mismatched or failed acknowledgement: the banner state is
    /// unknown, and a retry is delayed so the write cannot spin.
    async fn ack_failed(&mut self) {
        self.failures += 1;
        self.acked = AckedState::Ambiguous;
        self.retry_at = Some(Instant::now() + OP_ACK_TIMEOUT);
        if self.failures >= MAX_FAILURES {
            // The child answered, but twice in a row it could not do the work (or
            // named the wrong banner): the session stops asking, and nothing is
            // left running behind it.
            self.process = Process::Broken;
            self.client.terminate().await;
        }
    }

    /// `auth.status == "denied"` or `posted { denied: true }`: posting stops for
    /// the session and the operator is told once, through the session's hint.
    ///
    /// `fire` is called on every denial on purpose — the [`Hint`]'s own once-flag
    /// is what makes the line appear exactly once, so this cannot print a second
    /// line and cannot disagree with ADR-0064's hint.
    fn deny(&mut self) {
        self.denied = true;
        // Nothing owed can still be posted, so no operation may stay in flight.
        self.pending = None;
        self.notifications_off.fire(None);
    }

    /// `auth` says whether the permission dialog is still up.
    ///
    /// `notDetermined` is a distinct phase rather than a status to ignore. The
    /// dialog is human-paced, so while it is up this driver (i) sends no `post`
    /// and no `remove`, (ii) therefore starts no acknowledgement timer, and (iii)
    /// counts no failure for the wait — see the gate in [`Self::pump`] and the
    /// absent deadline in [`Self::deadline`]. Owed refusals stay in the coalescer
    /// untouched, because only `posted { ok: true }` settles a post: a settled
    /// `authorized` posts them normally, and a settled `denied` takes the existing
    /// path (the hint fires once, posting stops for the session).
    ///
    /// An operation already in flight when the dialog turns up is abandoned, not
    /// blamed: it was written before this driver could know, so its failure would
    /// be the dialog's doing rather than the helper's, and the coalescer still
    /// owes it. That is the first post of a first-run session, written between
    /// the spawn and the helper's own `auth`.
    ///
    /// Keyed on an explicit frame and nothing else. A helper that never sends
    /// `auth` — an older build, or one that died before asking — must not silence
    /// notifications for ever, so absence is fail-open: only `notDetermined`
    /// gates, and losing the child clears the phase to be re-learned from the next
    /// one.
    fn authorization(&mut self, pending: bool) {
        self.auth_pending = pending;
        if pending && self.pending.take().is_some() {
            self.acked = AckedState::Ambiguous;
        }
    }

    /// The child went away without being asked to.
    async fn child_lost(&mut self) {
        let in_flight = self.pending.take().is_some();
        // The dialog went away with the child, so the phase is re-learned from the
        // next spawn's `auth` rather than held against a helper that is not there
        // (fail-open: nothing may gate posting for ever).
        self.auth_pending = false;
        self.client.terminate().await;
        // Only an operation in flight is open-ended: with none, `AckedState`
        // still describes the banner Notification Center is showing.
        if in_flight {
            self.acked = AckedState::Ambiguous;
        }
        self.failures += 1;
        self.stopped();
        self.touch();
    }

    // -- teardown -----------------------------------------------------------

    /// Fold the last drained snapshot, flush one final post when the final write
    /// persisted, then close the helper (R9, B5).
    ///
    /// A dropped handle asks for the same close with nothing to fold
    /// ([`FinishPlan::Abandoned`]), so `Drop` and `finish` share one bounded path
    /// instead of `Drop` aborting the driver (F3).
    async fn finish(&mut self, request: FinishRequest) {
        // 1. One operation at a time: a post already in flight settles (or times
        //    out) before the final one is written.
        self.settle_in_flight().await;
        if let FinishPlan::Session { snapshot, status } = request.plan {
            // 2. Drain the remaining channels and fold the final snapshot under the
            //    session's cutoffs against the authoritative answer set.
            self.drain_intake();
            self.recheck_answers();
            self.intake_snapshot(snapshot);
            self.recheck_answers();
            // 3. The documented exception to flood control, and only when the
            //    record that claims durability actually landed (R9).
            if status == FinalWriteStatus::Persisted
                && !self.denied
                && !self.auth_pending
                && let Some(DesiredState::Post {
                    payload,
                    included_ids,
                    revision,
                }) = self
                    .coalescer
                    .on_session_end(std_now(), self.acked.maybe_present())
                && self.ensure_spawn().await
            {
                let included_tickets = self.coalescer.included_tickets(&included_ids);
                self.post_desired(payload, included_ids, included_tickets, revision)
                    .await;
                self.settle_in_flight().await;
            }
        }
        // 4. Quit, wait, kill and reap.
        self.client.graceful_close(QUIT_WAIT).await;
        self.process = Process::Idle;
        let _ = request.done.send(());
    }

    /// Wait for the operation in flight, bounded by its own deadline.
    async fn settle_in_flight(&mut self) {
        loop {
            let Some(deadline) = self.pending.as_ref().map(|pending| pending.deadline) else {
                return;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.op_timed_out().await;
                return;
            }
            match tokio::time::timeout(remaining, self.client.next_event()).await {
                Ok(ClientEvent::Event(event)) => self.apply_event(event).await,
                Ok(ClientEvent::Eof) | Ok(ClientEvent::Failed(_)) => {
                    self.child_lost().await;
                    return;
                }
                Err(_) => {
                    self.op_timed_out().await;
                    return;
                }
            }
        }
    }
}

/// `pending()` for a closed channel, so a closed receiver cannot spin a
/// `select!` branch.
async fn receive_or_park<T>(open: bool, receiver: &mut mpsc::UnboundedReceiver<T>) -> Option<T> {
    if open {
        receiver.recv().await
    } else {
        std::future::pending().await
    }
}

async fn broadcast_or_park<T: Clone>(
    open: bool,
    receiver: &mut broadcast::Receiver<T>,
) -> Result<T, broadcast::error::RecvError> {
    if open {
        receiver.recv().await
    } else {
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests;
