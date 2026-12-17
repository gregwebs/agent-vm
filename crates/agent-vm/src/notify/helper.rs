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

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;

use crate::allowances::{
    AllowanceScope, FenceOutcome, LiveAllowances, Offer, fence_affected_handoff,
    grantable_destination,
};
use crate::egress_policy::Allowance;
use crate::notify::FinalWriteStatus;
use crate::notify::coalesce::{
    Coalescer, DesiredState, EntryOffer, NotificationPayload, PromptMode, PromptSignal,
    SessionMeta, Timings,
};
use crate::refusal::announcement::{
    AnswerKind, AttemptEvidence, ColdAckPresence, ColdDesktopState, ColdPost, ConsumerReplacement,
    DestinationReceiptKind, Epoch, EventPayload, FinalCarrier, FinalJournal, FinalJournalEntry,
    FinalTransition, FrozenState, IncompleteReason, LaneKey, LaneSet, OpGen, Ordinal,
    PresentedEntry, PublishedEvent, QuietReason, Reader, ReaderNext, ReleaseReason, Revision,
    RowChange, RowCoverage, RowLaneFloors, RowPresentation, Start, Surface, UnknownDeliveryOutcome,
    ViewGen, WaitDisposition,
};
use crate::refusal::feed::{Hint, LiveRefusals};
use crate::refusal::{RefusalEntry, SessionId, SessionSnapshot};

/// The only protocol version this build speaks (S6).
pub(crate) const PROTOCOL_VERSION: u32 = 1;

/// The longest line the helper may send. A longer one is a frame this build does
/// not understand, and it is skipped rather than buffered (S6).
pub(crate) const MAX_HELPER_LINE_BYTES: usize = 16 * 1024;

/// How long one `Post`/`Remove` may wait for its acknowledgement.
pub(crate) const OP_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a graceful quit may take before the child is killed.
pub(crate) const QUIT_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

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

/// The helper process, as the driver sees it: write one line, read one line,
/// close stdin, go away.
///
/// Two implementations: [`ChildHelperBackend`] for the real helper, and
/// [`tests::FakeHelperBackend`] for the lifecycle tests, which is why the driver
/// can be exercised under a virtual clock with no child process (S6).
pub(crate) trait HelperBackend: Send {
    fn write<'a>(&'a mut self, command: &'a HelperCommand) -> BoxFuture<'a, io::Result<()>>;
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
///
/// `kill_on_drop(true)` only *signals*: it calls `start_kill` and leaves the
/// reaping to tokio's orphan queue, which a shutting-down runtime never runs. A
/// dropped [`crate::notify::NotifierHandle`], a timed-out `finish` or a panicked
/// driver would then leave a child behind. This guard is the whole lifetime
/// instead of half of it, and it is why the command no longer sets
/// `kill_on_drop`: the signal is certain (synchronous) and the reap is real
/// (`wait()` on the current runtime).
///
/// Residual window, stated rather than papered over: with no runtime to run
/// `wait()` — a plain blocking caller, a runtime already shut down — the child is
/// signalled and `try_wait()` is all that is left, so the kernel may keep a
/// zombie until this process exits. Nothing here can wait without a runtime, and
/// a command that *did* block would deadlock a current-thread runtime instead.
struct ReapingChild {
    child: Option<Child>,
}

impl ReapingChild {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    /// Take the child out, so a bounded caller can kill and reap it itself; the
    /// guard then has nothing left to do.
    fn take(&mut self) -> Option<Child> {
        self.child.take()
    }

    /// The child's pid, for the test that can only observe its exit from outside.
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
        // 1. The signal: synchronous, so it happens even if nothing below runs.
        let _ = child.start_kill();
        // 2. The reap, on whatever runtime is current.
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

/// The production helper: a real child process speaking NDJSON on its stdio.
pub(crate) struct ChildHelperBackend {
    child: ReapingChild,
    /// `None` once stdin has been dropped: closing the pipe's write end is the
    /// EOF the helper drains and exits on. `AsyncWrite::shutdown` on a pipe only
    /// flushes, so the handle itself is what has to go.
    stdin: Option<ChildStdin>,
    frames: Frames<ChildStdout>,
}

impl ChildHelperBackend {
    pub(crate) fn spawn(binary: &Path) -> io::Result<Self> {
        let mut child = Command::new(binary)
            .arg(SERVE_ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // The helper's diagnostics never reach the operator's terminal: one
            // line per session is all this feature is allowed to print (R6).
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
        Ok(Self {
            child: ReapingChild::new(child),
            stdin: Some(stdin),
            frames: Frames::new(stdout),
        })
    }

    /// The same backend, for Phase 7's `#[ignore]` child-process contract tests,
    /// which drive this production backend against `harness fake-notifier`.
    #[cfg(test)]
    pub(crate) fn for_binary(binary: &Path) -> io::Result<Self> {
        Self::spawn(binary)
    }

    /// The child's pid, for the test that can only watch from outside.
    #[cfg(test)]
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.pid()
    }
}

impl HelperBackend for ChildHelperBackend {
    fn write<'a>(&'a mut self, command: &'a HelperCommand) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let line = encode(command)?;
            let stdin = self
                .stdin
                .as_mut()
                .ok_or_else(|| io::Error::other("the helper's stdin is closed"))?;
            stdin.write_all(&line).await?;
            stdin.flush().await
        })
    }

    fn read(&mut self) -> BoxFuture<'_, io::Result<Option<HelperEvent>>> {
        Box::pin(async move { self.frames.next().await })
    }

    fn close_stdin(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Dropping the pipe's write end is the EOF the helper waits for.
            self.stdin = None;
        })
    }

    fn terminate(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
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

    async fn send(&mut self, command: &HelperCommand) -> io::Result<()> {
        let backend = self
            .backend
            .as_mut()
            .ok_or_else(|| io::Error::other("the helper is not running"))?;
        backend.write(command).await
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
        let _ = self.send(&HelperCommand::quit()).await;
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
    /// Exact operation generation and per-row coverage for affected Desktop
    /// posts (internal only; legacy unaffected rows keep sensible defaults).
    op: crate::refusal::announcement::OpGen,
    coverage: Vec<RowCoverage>,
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
    /// Test-only controlled-replacement/progress control channel.
    #[cfg(test)]
    pub(crate) control: Option<mpsc::UnboundedReceiver<DriverControl>>,
}

/// Internal controlled-replacement control message (no production trigger).
pub(crate) enum DriverControl {
    #[allow(dead_code)]
    Progress(oneshot::Sender<crate::refusal::announcement::ReaderProgress>),
    #[allow(dead_code)]
    Replace(
        crate::refusal::announcement::ReaderProgress,
        oneshot::Sender<ConsumerReplacement>,
    ),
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
    Control(Option<DriverControl>),
    Signal(Option<PromptSignal>),
    Answer(Result<String, broadcast::error::RecvError>),
    Refusal(UpdateSignal),
    Event(ClientEvent),
    Timer,
}

/// One ordered result from the typed refusal reader.
#[allow(clippy::large_enum_variant)] // one result per loop turn; boxing would allocate per turn
enum UpdateSignal {
    Event(PublishedEvent),
    Reconcile(crate::refusal::announcement::TypedSnapshot),
    Lagged(u64),
    Closed,
}

impl UpdateSignal {
    fn from_next(next: ReaderNext) -> Self {
        match next {
            ReaderNext::Event(event) => Self::Event(event),
            ReaderNext::Reconcile(snapshot) => Self::Reconcile(snapshot),
            ReaderNext::Lagged(n) => Self::Lagged(n),
            ReaderNext::Closed => Self::Closed,
        }
    }
}

/// Result of attempting to commit one Desktop Post.
enum PostOutcome {
    Done,
    Retry,
}

#[derive(Clone)]
struct ReconciledAttempt {
    lane: LaneKey,
    facts: AttemptEvidence,
    state: FrozenState,
    wait: WaitDisposition,
}

#[derive(Clone)]
struct ReconciledRow {
    id: String,
    surface: Surface,
    attempts: BTreeMap<Ordinal, ReconciledAttempt>,
    cut_floors: RowLaneFloors,
    ignore_floors: RowLaneFloors,
}

struct ReconciledFinal {
    rows: Vec<ReconciledRow>,
    suppressed: Vec<Allowance>,
}

fn coverage_ordinals(lanes: &LaneSet) -> Vec<Ordinal> {
    let mut out = Vec::new();
    for range in lanes.ord_ranges() {
        let mut n = range.lo.get();
        while n <= range.hi.get() {
            out.push(Ordinal(n));
            n += 1;
        }
    }
    out.sort();
    out.dedup();
    out
}

fn attempt_cut_excluded(lane: &LaneKey, ordinal: Ordinal, floors: &RowLaneFloors) -> bool {
    matches!(lane, LaneKey::Name(_)) && floors.name.is_some_and(|floor| ordinal <= floor)
}

fn attempt_ignore_excluded(lane: &LaneKey, ordinal: Ordinal, floors: &RowLaneFloors) -> bool {
    matches!(lane, LaneKey::Name(_)) && floors.name.is_some_and(|floor| ordinal <= floor)
}

fn apply_final_journal(
    carrier: &FinalCarrier,
    journal: &FinalJournal,
) -> Result<ReconciledFinal, IncompleteReason> {
    if journal.overflow {
        return Err(IncompleteReason::FinalJournalOverflow);
    }
    if let crate::refusal::announcement::Completeness::Incomplete(reason) = carrier.complete {
        return Err(reason);
    }
    if journal.capture != carrier.capture {
        return Err(IncompleteReason::MissingAttemptEvidence);
    }
    let mut rows: Vec<ReconciledRow> = Vec::new();
    for row in &carrier.rows {
        if row.overflow {
            return Err(IncompleteReason::AttemptHistoryOverflow);
        }
        let mut attempts = BTreeMap::new();
        for attempt in &row.attempts {
            attempts.insert(
                attempt.ordinal,
                ReconciledAttempt {
                    lane: attempt.lane.clone(),
                    facts: attempt.facts.clone(),
                    state: attempt.state.clone(),
                    wait: attempt.wait,
                },
            );
        }
        rows.push(ReconciledRow {
            id: row.id.clone(),
            surface: row.surface,
            attempts,
            cut_floors: row.cut_floors,
            ignore_floors: row.ignore_floors,
        });
    }
    let mut suppressed: Vec<Allowance> = Vec::new();
    let mut entries: Vec<&FinalJournalEntry> = journal.entries.iter().collect();
    entries.sort_by_key(|entry| entry.seq);
    for entry in entries {
        match &entry.transition {
            FinalTransition::Post { coverage, op, .. } => {
                for rowcov in coverage {
                    let covered = coverage_ordinals(&rowcov.lanes);
                    for row in rows
                        .iter_mut()
                        .filter(|row| row.surface == Surface::Desktop && row.id == rowcov.id)
                    {
                        for ordinal in &covered {
                            if let Some(attempt) = row.attempts.get_mut(ordinal) {
                                let next = match &attempt.state {
                                    FrozenState::Owed => Some(FrozenState::InFlight(*op)),
                                    FrozenState::Staged { op: staged, .. } if staged == op => {
                                        Some(FrozenState::InFlight(*op))
                                    }
                                    _ => None,
                                };
                                if let Some(next) = next {
                                    attempt.state = next;
                                }
                            }
                        }
                    }
                }
            }
            FinalTransition::Ack { coverage, .. } => {
                for rowcov in coverage {
                    let covered = coverage_ordinals(&rowcov.lanes);
                    for row in rows
                        .iter_mut()
                        .filter(|row| row.surface == Surface::Desktop && row.id == rowcov.id)
                    {
                        for ordinal in &covered {
                            if let Some(attempt) = row.attempts.get_mut(ordinal)
                                && let FrozenState::InFlight(op) = attempt.state
                                && entry.op.is_none_or(|op_gen| op_gen == op)
                            {
                                attempt.state = FrozenState::Delivered(op);
                            }
                        }
                    }
                }
            }
            FinalTransition::Failure { coverage, .. }
            | FinalTransition::Release { coverage, .. } => {
                for rowcov in coverage {
                    let covered = coverage_ordinals(&rowcov.lanes);
                    for row in rows
                        .iter_mut()
                        .filter(|row| row.surface == Surface::Desktop && row.id == rowcov.id)
                    {
                        for ordinal in &covered {
                            if let Some(attempt) = row.attempts.get_mut(ordinal) {
                                let covered_by_op = match (&attempt.state, entry.op) {
                                    (FrozenState::InFlight(op), Some(entry_op)) => *op == entry_op,
                                    (FrozenState::Staged { op, .. }, Some(entry_op)) => {
                                        *op == entry_op
                                    }
                                    (FrozenState::InFlight(_), None)
                                    | (FrozenState::Staged { .. }, None) => true,
                                    _ => false,
                                };
                                if covered_by_op {
                                    if attempt_cut_excluded(
                                        &attempt.lane,
                                        *ordinal,
                                        &row.cut_floors,
                                    ) || attempt_ignore_excluded(
                                        &attempt.lane,
                                        *ordinal,
                                        &row.ignore_floors,
                                    ) {
                                        attempt.state = FrozenState::Excluded;
                                    } else {
                                        attempt.state = FrozenState::Owed;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            FinalTransition::Answer {
                coverage,
                scope,
                kind,
                op,
                ..
            } => {
                for rowcov in coverage {
                    let covered = coverage_ordinals(&rowcov.lanes);
                    for row in rows.iter_mut().filter(|row| row.id == rowcov.id) {
                        for ordinal in &covered {
                            if let Some(attempt) = row.attempts.get_mut(ordinal) {
                                if matches!(
                                    attempt.state,
                                    FrozenState::Excluded
                                        | FrozenState::Withdrawn(_)
                                        | FrozenState::Declined(_)
                                ) {
                                    continue;
                                }
                                attempt.state = FrozenState::Answered {
                                    op: op.or(entry.op),
                                    scope: *scope,
                                    kind: *kind,
                                };
                            }
                        }
                    }
                }
            }
            FinalTransition::Withdraw { surface, coverage } => {
                for rowcov in coverage {
                    let covered = coverage_ordinals(&rowcov.lanes);
                    for row in rows
                        .iter_mut()
                        .filter(|row| row.surface == *surface && row.id == rowcov.id)
                    {
                        for ordinal in &covered {
                            if let Some(attempt) = row.attempts.get_mut(ordinal)
                                && matches!(
                                    attempt.state,
                                    FrozenState::Owed | FrozenState::Staged { .. }
                                )
                            {
                                attempt.state =
                                    FrozenState::Withdrawn(entry.op.unwrap_or(OpGen(0)));
                            }
                        }
                    }
                }
            }
            FinalTransition::Suppress { destination } => {
                suppressed.push(destination.clone());
            }
            FinalTransition::Disposition {
                surface,
                coverage,
                wait,
            } => {
                for rowcov in coverage {
                    let covered = coverage_ordinals(&rowcov.lanes);
                    for row in rows
                        .iter_mut()
                        .filter(|row| row.surface == *surface && row.id == rowcov.id)
                    {
                        for ordinal in &covered {
                            if let Some(attempt) = row.attempts.get_mut(ordinal)
                                && matches!(attempt.state, FrozenState::Owed)
                            {
                                attempt.wait = *wait;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(ReconciledFinal { rows, suppressed })
}

struct Driver {
    coalescer: Coalescer,
    allowances: Arc<LiveAllowances>,
    refusals: Arc<LiveRefusals>,
    notifications_off: Arc<Hint>,
    refusals_rx: Reader,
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
    /// Entry ID → the highest count folded in, so a lag-recovery snapshot does not
    /// re-announce what is already known.
    seen: HashMap<String, u64>,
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
    /// Once-per-session typed incomplete notice latch (test-observed only in
    /// this slice; no production notice route is added).
    incomplete_notice: Option<IncompleteReason>,
    /// Last typed reader position consumed by this driver, for move-only
    /// `ReaderProgress` capture.
    reader_rev: Revision,
    reader_pub_seq: crate::refusal::announcement::PubSeq,
    /// Highest applied `(view_gen, cuts_epoch)` per affected row, so replay and
    /// snapshot reconciliation never reapply older presentations.
    applied_versions: HashMap<String, (ViewGen, Epoch)>,
    /// Test-only controlled replacement channel.
    #[cfg(test)]
    control: Option<mpsc::UnboundedReceiver<DriverControl>>,
    #[cfg(test)]
    control_open: bool,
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
        let (read, refusals_rx) = inputs
            .refusals
            .subscribe_announcements(Surface::Desktop, Start::First);
        let typed_snapshot = read.snapshot;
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
            incomplete_notice: None,
            reader_rev: typed_snapshot.rev,
            reader_pub_seq: typed_snapshot.pub_seq,
            applied_versions: HashMap::new(),
            #[cfg(test)]
            control: inputs.control,
            #[cfg(test)]
            control_open: true,
        };
        driver.intake_typed_snapshot(&typed_snapshot, true);
        driver
    }

    #[cfg(test)]
    fn capture_progress(&self) -> crate::refusal::announcement::ReaderProgress {
        let checkpoint = crate::refusal::announcement::ReaderCheckpoint {
            rev: self.reader_rev,
            pub_seq: self.reader_pub_seq,
        };
        self.refusals.progress_at(Surface::Desktop, checkpoint)
    }

    #[cfg(test)]
    fn replace_receiver(
        &mut self,
        progress: crate::refusal::announcement::ReaderProgress,
    ) -> ConsumerReplacement {
        let old = std::mem::take(&mut self.refusals_rx);
        let outcome = self.refusals.replace_reader(progress, old);
        match outcome {
            crate::refusal::announcement::ReplacementOutcome::Complete { snapshot, reader } => {
                self.refusals_rx = reader;
                self.refusals_open = true;
                ConsumerReplacement::Complete { snapshot }
            }
            crate::refusal::announcement::ReplacementOutcome::Incomplete {
                snapshot,
                reader,
                reason,
            } => {
                self.refusals_rx = reader;
                self.refusals_open = true;
                ConsumerReplacement::Incomplete { snapshot, reason }
            }
        }
    }

    #[cfg(test)]
    fn handle_control(&mut self, control: DriverControl) {
        match control {
            DriverControl::Progress(reply) => {
                let _ = reply.send(self.capture_progress());
            }
            DriverControl::Replace(progress, reply) => {
                let outcome = self.replace_receiver(progress);
                let _ = reply.send(outcome);
            }
        }
    }

    #[cfg(not(test))]
    fn handle_control(&mut self, _control: DriverControl) {}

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
                Tick::Control(Some(control)) => self.handle_control(control),
                Tick::Control(None) => {
                    #[cfg(test)]
                    {
                        self.control_open = false;
                    }
                }
                Tick::Signal(Some(signal)) => self.handle_signal(signal),
                Tick::Signal(None) => self.signals_open = false,
                Tick::Answer(answer) => self.apply_answer(answer),
                Tick::Refusal(update) => self.apply_update(update),
                Tick::Event(ClientEvent::Event(event)) => self.apply_event(event).await,
                Tick::Event(ClientEvent::Eof) | Tick::Event(ClientEvent::Failed(_)) => {
                    self.child_lost().await;
                }
                Tick::Timer => {
                    self.refresh_active_pending_presentation();
                    self.record_cold_desktop();
                }
            }
        }
    }

    /// A timer/deadline fired: for an active projection, refresh the exact
    /// presentation of pending rows from the owner's Book at this disposition
    /// seam before the coalescer promotes/posts them. Cold/fixed-declaration
    /// paths (Book absent) never run this derivation.
    fn refresh_active_pending_presentation(&mut self) {
        let active = self
            .refusals
            .with_live(|session| session.projection_active());
        if !active {
            return;
        }
        let ids = self.coalescer.due_pending_ids(std_now());
        if !ids.is_empty() {
            self.refresh_affected_rows(&ids);
        }
    }

    // -- intake -------------------------------------------------------------

    /// Fold one typed snapshot in (initial subscription or lag). Baseline
    /// installation is only done by the initial `Driver::new` handoff; lag/final
    /// snapshots only observe.
    fn intake_typed_snapshot(
        &mut self,
        snapshot: &crate::refusal::announcement::TypedSnapshot,
        _initial: bool,
    ) {
        for entry in &snapshot.raw.entries {
            let presentation = snapshot.presentation(Surface::Desktop, &entry.id).cloned();
            let observed_id = entry.id.clone();
            let observed_ordinal = Ordinal(entry.count);
            self.refusals.with_live(|session| {
                session
                    .cold_ledger_mut(Surface::Desktop)
                    .observe(&observed_id, observed_ordinal);
            });
            self.fold_entry_with_presentation(entry, presentation);
        }
        self.record_cold_desktop();
    }

    /// Legacy raw snapshot intake (used by the untouched final fallback path).
    fn intake_snapshot(&mut self, snapshot: SessionSnapshot) {
        for entry in &snapshot.entries {
            self.fold_entry(entry);
        }
    }

    /// Fold one live raw entry: observe it under the live lock and consume the
    /// current O(1) sparse-overlay presentation (miss = raw `Legacy` path).
    fn fold_entry(&mut self, entry: &RefusalEntry) {
        let observed_id = entry.id.clone();
        let observed_ordinal = Ordinal(entry.count);
        let presentation = self.refusals.with_live(|session| {
            session
                .cold_ledger_mut(Surface::Desktop)
                .observe(&observed_id, observed_ordinal);
            session
                .surface_presentation(Surface::Desktop, &observed_id)
                .cloned()
        });
        self.fold_entry_with_presentation(entry, presentation);
        self.record_cold_desktop();
    }

    fn fold_entry_with_presentation(
        &mut self,
        entry: &RefusalEntry,
        presentation: Option<PresentedEntry>,
    ) {
        let Some(presented_entry) = presentation else {
            self.fold_legacy_entry(entry);
            return;
        };
        self.apply_presentation_entry(&entry.id, Some(presented_entry));
    }

    fn fold_legacy_entry(&mut self, entry: &RefusalEntry) {
        let entry = entry.as_announced();
        let entry = entry.as_ref();
        let known = self.seen.get(&entry.id).copied().unwrap_or(0);
        if entry.count <= known {
            return;
        }
        self.seen.insert(entry.id.clone(), entry.count);
        let destination = grantable_destination(entry).ok();
        if let Some(destination) = &destination {
            self.destinations
                .insert(entry.id.clone(), destination.clone());
            if self.allowances.answered(destination) {
                // Answered elsewhere: the attempt is disposed of, not shown.
                self.record_answer_receipt_for(
                    &entry.id,
                    Some(destination.clone()),
                    AllowanceScope::Session,
                    AnswerKind::AlreadyAnswered,
                    Some(destination.clone()),
                    false,
                );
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
        self.coalescer
            .on_entry(entry, destination, offer, std_now());
    }

    /// Consume one exact sparse-overlay presentation for this Desktop driver.
    fn apply_presentation_entry(&mut self, id: &str, entry: Option<PresentedEntry>) {
        let Some(entry) = entry else {
            return;
        };
        let version = (entry.view_gen, entry.cuts_epoch);
        if self
            .applied_versions
            .get(id)
            .is_some_and(|applied| version <= *applied)
        {
            return;
        }
        self.applied_versions.insert(id.to_owned(), version);
        match entry.presentation {
            RowPresentation::Legacy(raw) => self.fold_legacy_entry(&raw),
            RowPresentation::Presented(presented) => {
                self.fold_presented_row(id, &presented, entry.view_gen, entry.cuts_epoch)
            }
            RowPresentation::Quiet {
                id: rid, reason, ..
            } => {
                self.retire_affected_row(&rid, Some(reason));
            }
            RowPresentation::Incomplete {
                id: rid, reason, ..
            } => {
                self.mark_affected_incomplete(&rid, reason);
            }
        }
    }

    fn fold_presented_row(
        &mut self,
        id: &str,
        presented: &crate::refusal::announcement::PresentedRow,
        view_gen: crate::refusal::announcement::ViewGen,
        cuts_epoch: crate::refusal::announcement::Epoch,
    ) {
        // Destination map keeps the raw-resolvable allowance (what a grant gate
        // resolves); offer is actionable only when witness and raw agree and
        // `LiveAllowances::offer` succeeds.
        let destination = presented
            .authority
            .raw
            .clone()
            .or_else(|| presented.authority.witness.clone());
        if let Some(destination) = &destination {
            self.destinations.insert(id.to_owned(), destination.clone());
        }
        let offer = match &presented.authority.actionable {
            Some(destination) => match self.allowances.offer(destination) {
                Ok(Offer::SessionOrProject) => EntryOffer::SessionOrProject,
                Ok(Offer::ProjectNextLaunch) => EntryOffer::ProjectNextLaunch,
                Err(_) => EntryOffer::NotGrantableOrUnofferable,
            },
            None => EntryOffer::NotGrantableOrUnofferable,
        };
        self.coalescer.on_affected_presented(
            &presented.row,
            destination,
            offer,
            presented.lanes.clone(),
            Some(presented.witness_ordinal),
            Some(presented.witness.clone()),
            view_gen,
            cuts_epoch,
            std_now(),
        );
        self.seen.insert(id.to_owned(), presented.row.count);
    }

    fn retire_affected_row(&mut self, id: &str, reason: Option<QuietReason>) {
        self.seen.remove(id);
        self.destinations.remove(id);
        let reason = reason.unwrap_or(QuietReason::Cut);
        if reason == QuietReason::Ignored {
            self.retire_affected_row_ignored(id);
            return;
        }
        self.coalescer.on_affected_quiet(id, reason, std_now());
    }

    fn retire_affected_row_ignored(&mut self, id: &str) {
        let handed_off_post = self.pending.as_ref().is_some_and(|pending| {
            pending.kind == OpKind::Post && pending.coverage.iter().any(|row| row.id == id)
        });
        let keep_context = handed_off_post || self.coalescer.entry_alerted(id);
        self.coalescer
            .on_affected_quiet_ignored(id, keep_context, std_now());
    }

    fn mark_affected_incomplete(&mut self, id: &str, reason: IncompleteReason) {
        self.seen.remove(id);
        self.destinations.remove(id);
        self.coalescer.on_affected_incomplete(id);
        let first = self.incomplete_notice.is_none();
        if first {
            self.incomplete_notice = Some(reason);
        }
        let id_owned = id.to_owned();
        self.refusals.with_live(|session| {
            let ledger = session.cold_ledger_mut(Surface::Desktop);
            if ledger.overflow.is_none() {
                ledger.overflow = Some(reason);
            }
            let _ = id_owned;
        });
    }

    /// Refresh every affected row's fixed-declaration presentation under the live
    /// lock after an exact ledger receipt/disposition update, then consume the
    /// rebuilt presentations. Legacy unaffected rows are never derived.
    fn refresh_affected_rows(&mut self, ids: &[String]) {
        let now = std_now();
        let mut updates: Vec<(String, Option<PresentedEntry>)> = Vec::new();
        self.refusals.with_live(|session| {
            for id in ids {
                // Fixed-declaration affected rows derive from their ignored mark;
                // active projected rows refresh after receipt/disposition changes
                // (including a Prompt answer settling Desktop covered attempts).
                let _ = session.refresh_affected_presentation(
                    Surface::Desktop,
                    id,
                    now,
                    crate::notify::coalesce::CUT_BACKSTOP,
                );
                if let Some(entry) = session.surface_presentation(Surface::Desktop, id).cloned() {
                    updates.push((id.clone(), Some(entry)));
                }
            }
        });
        let timings = crate::notify::coalesce::Timings::default();
        for (id, entry) in updates {
            // A zero-selected presentation caused by an unexpired wait is not a
            // retirement: the coalescer's pending debt (and its exact deadline)
            // must survive until promotion/expiry.
            let waiting = self.coalescer.pending_waiting(&id, now, &timings);
            if waiting
                && matches!(
                 entry.as_ref().map(|entry| &entry.presentation),
                 Some(RowPresentation::Quiet {
                 id: quiet_id,
                 reason: QuietReason::AllExcluded,
                                        ..
                 }) if quiet_id == &id
                )
            {
                continue;
            }
            self.apply_presentation_entry(&id, entry);
        }
        self.record_cold_desktop();
    }

    fn handle_signal(&mut self, signal: PromptSignal) {
        if let Some(projection) = signal.projection()
            && let Some((id, _)) = signal.identity()
            && let Some(current) = self.coalescer.affected_view_gen(id)
            && current != projection.view_gen
        {
            return;
        }
        let identity = signal.identity().map(|(id, _)| id.to_owned());
        let current_op = identity
            .as_ref()
            .and_then(|id| self.coalescer.affected_coverage(id))
            .and_then(|(_, op)| op);
        match &signal {
            PromptSignal::Answered {
                entry_id,
                count,
                destination,
                suppress_destination,
                ..
            } => {
                let kind = if *suppress_destination {
                    AnswerKind::StopAskingNever
                } else {
                    AnswerKind::CountScoped
                };
                let exact = self.prompt_answer_coverage(entry_id);
                self.record_answer_receipt_with_coverage(
                    entry_id,
                    exact.as_ref(),
                    Some(destination.clone()),
                    AllowanceScope::Session,
                    kind,
                    Some(destination.clone()),
                    *suppress_destination,
                );
                if let Some(coverage) = exact
                    .clone()
                    .or_else(|| self.coalescer.row_coverage(entry_id))
                {
                    let rows = self.journal_affected_rows(&[RowCoverage {
                        id: entry_id.clone(),
                        view_gen: ViewGen(0),
                        cuts_epoch: Epoch(0),
                        lanes: coverage,
                    }]);
                    if !rows.is_empty() {
                        self.journal_transition(
                            current_op,
                            FinalTransition::Answer {
                                coverage: rows,
                                scope: AllowanceScope::Session,
                                kind,
                                op: current_op,
                                destination: Some(destination.clone()),
                            },
                        );
                        if *suppress_destination {
                            self.journal_transition(
                                current_op,
                                FinalTransition::Suppress {
                                    destination: destination.clone(),
                                },
                            );
                        }
                    }
                }
                let _ = count;
            }
            PromptSignal::AlreadyAnswered {
                entry_id,
                destination,
                ..
            } => {
                let exact = self.prompt_answer_coverage(entry_id);
                self.record_answer_receipt_with_coverage(
                    entry_id,
                    exact.as_ref(),
                    Some(destination.clone()),
                    AllowanceScope::Session,
                    AnswerKind::AlreadyAnswered,
                    Some(destination.clone()),
                    false,
                );
                if let Some(coverage) = exact
                    .clone()
                    .or_else(|| self.coalescer.row_coverage(entry_id))
                {
                    let rows = self.journal_affected_rows(&[RowCoverage {
                        id: entry_id.clone(),
                        view_gen: ViewGen(0),
                        cuts_epoch: Epoch(0),
                        lanes: coverage,
                    }]);
                    if !rows.is_empty() {
                        self.journal_transition(
                            current_op,
                            FinalTransition::Answer {
                                coverage: rows,
                                scope: AllowanceScope::Session,
                                kind: AnswerKind::AlreadyAnswered,
                                op: current_op,
                                destination: Some(destination.clone()),
                            },
                        );
                    }
                }
            }
            PromptSignal::Queued { entry_id, .. }
            | PromptSignal::Cutting { entry_id, .. }
            | PromptSignal::Shown { entry_id, .. }
            | PromptSignal::Declined { entry_id, .. }
            | PromptSignal::Baselined { entry_id, .. } => {
                // Book dispositions are exact per-attempt transfers for projected
                // signals only; legacy signals keep their existing consumer path.
                if let Some(coverage) = signal
                    .projection()
                    .map(|projection| projection.coverage.clone())
                {
                    let wait = match &signal {
                        PromptSignal::Queued { .. } => WaitDisposition::PromptQueued,
                        PromptSignal::Cutting { observed_at, .. } => WaitDisposition::Cutting {
                            deadline: *observed_at + crate::notify::coalesce::CUT_BACKSTOP,
                        },
                        PromptSignal::Shown { observed_at, .. } => WaitDisposition::Visible {
                            deadline: *observed_at + crate::notify::coalesce::PROMPT_GRACE,
                        },
                        PromptSignal::Declined { .. } | PromptSignal::Baselined { .. } => {
                            WaitDisposition::Immediate
                        }
                        _ => WaitDisposition::Immediate,
                    };
                    let ordinals = coverage_ordinals(&coverage);
                    let id = entry_id.clone();
                    self.refusals.with_live(|session| {
                        if let Some(book) = session.book_mut() {
                            book.set_disposition(Surface::Desktop, &id, &ordinals, wait);
                        }
                    });
                    let rows = self.journal_affected_rows(&[RowCoverage {
                        id: entry_id.clone(),
                        view_gen: ViewGen(0),
                        cuts_epoch: Epoch(0),
                        lanes: coverage,
                    }]);
                    if !rows.is_empty() {
                        self.journal_transition(
                            current_op,
                            FinalTransition::Disposition {
                                surface: Surface::Desktop,
                                coverage: rows,
                                wait,
                            },
                        );
                    }
                }
            }
            PromptSignal::InputEnded { .. } => {}
        }
        // Exact affected answer coverage from the owner's Prompt receipt scopes
        // settlement to admitted ordinals; standalone/legacy signals keep the
        // existing count-scoped path.
        let exact_answer = match &signal {
            PromptSignal::Answered { entry_id, .. }
            | PromptSignal::AlreadyAnswered { entry_id, .. }
                if self.coalescer.entry_is_affected(entry_id) =>
            {
                self.prompt_answer_coverage(entry_id)
            }
            _ => None,
        };
        match (&signal, exact_answer) {
            (
                PromptSignal::Answered {
                    entry_id,
                    destination,
                    suppress_destination,
                    ..
                },
                Some(coverage),
            ) => {
                self.coalescer.on_answered_affected_exact(
                    entry_id,
                    &coverage,
                    destination,
                    *suppress_destination,
                );
                let _ = entry_id;
            }
            (PromptSignal::AlreadyAnswered { entry_id, .. }, Some(coverage)) => {
                self.coalescer
                    .on_already_answered_affected_exact(entry_id, &coverage);
                let _ = entry_id;
            }
            _ => self.coalescer.on_prompt_signal(signal),
        }
        // Mirror the newly updated coalescer disposition into the ColdLedger
        // before refreshing the fixed overlay so exact per-attempt waits come from
        // the updated owner state.
        self.record_cold_desktop();
        if let Some(id) = identity {
            self.refresh_affected_rows(&[id]);
        }
    }

    /// Record one exact answer/decline receipt under the live lock from the
    /// affected row's current exact coverage (or the legacy covered count).
    fn record_answer_receipt_for(
        &mut self,
        entry_id: &str,
        destination: Option<Allowance>,
        scope: AllowanceScope,
        kind: AnswerKind,
        receipt_destination: Option<Allowance>,
        suppress_destination: bool,
    ) {
        let coverage = self.coalescer.row_coverage(entry_id);
        let op = self
            .coalescer
            .affected_coverage(entry_id)
            .and_then(|(_, op)| op);
        let Some(coverage) = coverage else {
            return;
        };
        let ranges = match kind {
            AnswerKind::AlreadyAnswered => {
                if let Some(destination) = &destination {
                    match destination {
                        Allowance::Hostname(_) => coverage.name.ranges.clone(),
                        Allowance::Address(_) => coverage.other.ranges.clone(),
                    }
                } else {
                    coverage.ord_ranges()
                }
            }
            _ => coverage.ord_ranges(),
        };
        let id = entry_id.to_owned();
        let destination_clone = destination.clone();
        self.refusals.with_live(|session| {
            if kind == AnswerKind::AlreadyAnswered
                && let (Some(destination), Some(book)) =
                    (destination_clone.clone(), session.book_mut())
            {
                let lanes = match destination {
                    Allowance::Hostname(_) => crate::refusal::announcement::LaneSet {
                        name: crate::refusal::announcement::LaneCoverage {
                            ranges: ranges.clone(),
                        },
                        other: Default::default(),
                    },
                    Allowance::Address(_) => crate::refusal::announcement::LaneSet {
                        name: Default::default(),
                        other: crate::refusal::announcement::LaneCoverage {
                            ranges: ranges.clone(),
                        },
                    },
                };
                for surface in Surface::ALL {
                    book.settle_answer_cross_surface(surface, &id, &lanes, op, scope, kind);
                }
            }
            let ledger = session.cold_ledger_mut(Surface::Desktop);
            if !ranges.is_empty() {
                ledger.record_answer(&id, &ranges, op, scope, kind, receipt_destination.clone());
            }
            if kind == AnswerKind::AlreadyAnswered
                && let Some(destination) = destination_clone.clone()
            {
                ledger.record_destination(DestinationReceiptKind::AlreadyAnswered, destination);
            }
            if suppress_destination && let Some(destination) = destination_clone.clone() {
                ledger.record_destination(DestinationReceiptKind::NeverSuppressed, destination);
            }
        });
    }

    /// Exact answered coverage observed by the owner's Prompt ledger for this
    /// row, mapped onto the Desktop row's current lane partition. Used to scope
    /// affected answer signals to their admitted ordinals (a stale signal never
    /// settles a newer incarnation).
    fn prompt_answer_coverage(&self, entry_id: &str) -> Option<LaneSet> {
        let id = entry_id.to_owned();
        let ranges: Vec<crate::refusal::announcement::OrdRange> =
            self.refusals.with_live(|session| {
                session
                    .cold_ledger(Surface::Prompt)
                    .receipts(&id)
                    .map(|receipts| {
                        receipts
                            .answered
                            .iter()
                            .flat_map(|receipt| receipt.ranges.iter().copied())
                            .collect()
                    })
                    .unwrap_or_default()
            });
        if ranges.is_empty() {
            return None;
        }
        let current = self.coalescer.row_coverage(entry_id)?;
        let mut exact = LaneSet::default();
        for range in ranges {
            let mut n = range.lo.get();
            while n <= range.hi.get() {
                let ordinal = Ordinal(n);
                if current.name.contains(ordinal) {
                    exact.name.union_interval(ordinal, ordinal);
                } else if current.other.contains(ordinal) {
                    exact.other.union_interval(ordinal, ordinal);
                }
                n += 1;
            }
        }
        if exact.is_empty() { None } else { Some(exact) }
    }

    #[allow(clippy::too_many_arguments)] // exact receipt fields from the answer seam
    fn record_answer_receipt_with_coverage(
        &mut self,
        entry_id: &str,
        coverage_override: Option<&LaneSet>,
        destination: Option<Allowance>,
        scope: AllowanceScope,
        kind: AnswerKind,
        receipt_destination: Option<Allowance>,
        suppress_destination: bool,
    ) {
        let coverage = coverage_override
            .cloned()
            .or_else(|| self.coalescer.row_coverage(entry_id));
        let op = self
            .coalescer
            .affected_coverage(entry_id)
            .and_then(|(_, op)| op);
        let Some(coverage) = coverage else {
            return;
        };
        let ranges = match kind {
            AnswerKind::AlreadyAnswered => {
                if let Some(destination) = &destination {
                    match destination {
                        Allowance::Hostname(_) => coverage.name.ranges.clone(),
                        Allowance::Address(_) => coverage.other.ranges.clone(),
                    }
                } else {
                    coverage.ord_ranges()
                }
            }
            _ => coverage.ord_ranges(),
        };
        let id = entry_id.to_owned();
        let destination_clone = destination.clone();
        self.refusals.with_live(|session| {
            let ledger = session.cold_ledger_mut(Surface::Desktop);
            if !ranges.is_empty() {
                ledger.record_answer(&id, &ranges, op, scope, kind, receipt_destination.clone());
            }
            if kind == AnswerKind::AlreadyAnswered
                && let Some(destination) = destination_clone.clone()
            {
                ledger.record_destination(DestinationReceiptKind::AlreadyAnswered, destination);
            }
            if suppress_destination && let Some(destination) = destination_clone.clone() {
                ledger.record_destination(DestinationReceiptKind::NeverSuppressed, destination);
            }
        });
    }

    fn apply_update(&mut self, update: UpdateSignal) {
        match update {
            UpdateSignal::Event(published) => {
                let rev = match &published.payload {
                    EventPayload::Update { raw, .. } => raw.rev,
                    EventPayload::CutBatch { rev, .. } => rev.get(),
                    EventPayload::Withdraw { rev, .. } => rev.get(),
                    EventPayload::IgnoreBatch { rev, .. } => rev.get(),
                };
                self.reader_rev = self.reader_rev.max(Revision(rev));
                self.reader_pub_seq = self.reader_pub_seq.max(published.pub_seq);
                match published.payload {
                    EventPayload::Update { raw, affected } => {
                        let mut affected_ids = std::collections::HashSet::new();
                        for change in affected {
                            if change.surface == Surface::Desktop {
                                affected_ids.insert(change.id.clone());
                            }
                            self.apply_row_change(change);
                        }
                        if let Some(entry) = raw.entry.as_deref()
                            && !affected_ids.contains(&entry.id)
                        {
                            self.fold_entry(entry);
                        }
                    }
                    EventPayload::CutBatch { changes, .. } => {
                        for change in changes {
                            self.apply_row_change(change);
                        }
                    }
                    EventPayload::Withdraw {
                        surface, changes, ..
                    } => {
                        if surface == Surface::Desktop {
                            for change in changes {
                                self.apply_row_change(change);
                            }
                        }
                    }
                    EventPayload::IgnoreBatch { changes, .. } => {
                        for change in changes {
                            self.apply_row_change(change);
                        }
                    }
                }
            }
            UpdateSignal::Reconcile(snapshot) => {
                self.reader_rev = snapshot.rev;
                self.reader_pub_seq = snapshot.pub_seq;
                self.reconcile_snapshot(&snapshot);
            }
            UpdateSignal::Lagged(missed) => {
                let _ = missed;
                // The wakeup list is incomplete, so the snapshot is the truth:
                // recheck the answers first, then fold every entry from it.
                self.recheck_answers();
                let snapshot = self.refusals.snapshot_typed_for(Surface::Desktop);
                self.reader_rev = snapshot.rev;
                self.reader_pub_seq = snapshot.pub_seq;
                self.intake_typed_snapshot(&snapshot, false);
            }
            UpdateSignal::Closed => self.refusals_open = false,
        }
    }

    /// Reconcile a replacement snapshot at its own `rev`/`epoch`/`pub_seq`:
    /// fold only sparse affected presentations newer than what replay already
    /// applied, never re-folding the raw snapshot over live state.
    fn reconcile_snapshot(&mut self, snapshot: &crate::refusal::announcement::TypedSnapshot) {
        let mut rows: Vec<(String, PresentedEntry)> = snapshot.surfaces[Surface::Desktop.index()]
            .rows
            .iter()
            .map(|(id, entry)| (id.clone(), entry.clone()))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (id, entry) in rows {
            self.apply_presentation_entry(&id, Some(entry));
            self.record_cold_desktop();
        }
    }

    fn apply_row_change(&mut self, change: RowChange) {
        if change.surface != Surface::Desktop {
            return;
        }
        let id = change.id;
        let entry = PresentedEntry {
            presentation: change.presentation,
            view_gen: change.view_gen,
            cuts_epoch: change.epoch,
            coverage: change.coverage,
            provenance: change.provenance,
        };
        self.apply_presentation_entry(&id, Some(entry));
        self.record_cold_desktop();
    }

    /// One answers wakeup. The pump that follows it re-checks every destination
    /// this driver still speaks for, so a wakeup naming one destination can never
    /// leave another answered one showing.
    fn apply_answer(&mut self, answer: Result<String, broadcast::error::RecvError>) {
        match answer {
            Ok(spelling) => match Allowance::parse(&spelling) {
                Ok(destination) => {
                    let ids: Vec<String> = self
                        .coalescer
                        .destination_snapshot()
                        .into_iter()
                        .filter(|(_, d)| d == &destination)
                        .map(|(id, _)| id)
                        .collect();
                    for id in &ids {
                        self.record_answer_receipt_for(
                            id,
                            Some(destination.clone()),
                            AllowanceScope::Session,
                            AnswerKind::AlreadyAnswered,
                            Some(destination.clone()),
                            false,
                        );
                    }
                    self.coalescer.on_answered_destination(&destination);
                    self.record_cold_desktop();
                    self.refresh_affected_rows(&ids);
                    self.record_cold_desktop();
                }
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
        let mut ids = Vec::new();
        for (id, destination) in answered {
            self.record_answer_receipt_for(
                &id,
                Some(destination.clone()),
                AllowanceScope::Session,
                AnswerKind::AlreadyAnswered,
                Some(destination.clone()),
                false,
            );
            self.coalescer.on_answered_destination(&destination);
            self.destinations.remove(&id);
            ids.push(id);
            dropped = true;
        }
        if dropped {
            self.record_cold_desktop();
            self.refresh_affected_rows(&ids);
            self.record_cold_desktop();
        }
        dropped
    }

    /// Consume everything already queued, so a signal or an answer that arrived
    /// before a timer expired is acted on before the timer's post (B2).
    fn drain_intake(&mut self) {
        loop {
            match self.signals.try_recv() {
                Ok(signal) => self.handle_signal(signal),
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
            match self.refusals_rx.try_next() {
                Ok(update) => self.apply_update(UpdateSignal::Event(update)),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(missed)) => {
                    self.apply_update(UpdateSignal::Lagged(missed));
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                    self.refusals_open = false;
                    break;
                }
            }
        }
    }

    // -- cold owner-visible state ------------------------------------

    fn cold_desktop_snapshot_with(
        &self,
        session: &crate::refusal::SessionRefusals,
        pending_op: Option<ColdPost>,
    ) -> ColdDesktopState {
        let mut desktop = ColdDesktopState::new();
        desktop.pending = self
            .coalescer
            .cold_pending_map_with(&|id| session.attempt_history_len(id));
        desktop.notified = self.coalescer.cold_notified_map();
        desktop.destinations = self.destinations.clone();
        desktop.acked = Some(match &self.acked {
            AckedState::Absent => ColdAckPresence::Absent,
            AckedState::Present { id } => ColdAckPresence::Present { id: id.clone() },
            AckedState::Ambiguous => ColdAckPresence::Ambiguous,
        });
        desktop.pending_op = match pending_op {
            Some(op) => Some(op),
            None => self.pending.as_ref().and_then(|pending| {
                if pending.kind == OpKind::Post {
                    Some(ColdPost {
                        op: pending.op,
                        seq: pending.seq,
                        kind: crate::refusal::announcement::OpKind::Post,
                        banner_id: pending.expected_id.clone(),
                        coverage: pending.coverage.clone(),
                    })
                } else {
                    None
                }
            }),
        };
        desktop.early_signals = self.coalescer.cold_early_signals();
        desktop.revision = self.coalescer.revision();
        desktop.dirty = self.coalescer.dirty();
        desktop.last_post_at = self.coalescer.last_post_at();
        desktop
    }

    fn record_cold_desktop(&self) {
        self.record_cold_desktop_with(None);
    }

    fn record_cold_desktop_with(&self, pending_op: Option<ColdPost>) {
        self.refusals.with_live(|session| {
            let state = self.cold_desktop_snapshot_with(session, pending_op);
            crate::refusal::announcement::counters::LEDGER_STATE_UPDATES.bump();
            let ledger = session.cold_ledger_mut(Surface::Desktop);
            if let Some(desktop) = &mut ledger.desktop {
                *desktop = state;
            }
        });
    }

    fn journal_affected_rows(&self, coverage: &[RowCoverage]) -> Vec<RowCoverage> {
        let checks: Vec<(String, bool)> = self.refusals.with_live(|session| {
            coverage
                .iter()
                .map(|row| {
                    let overlay = session
                        .surface_presentation(Surface::Desktop, &row.id)
                        .is_some()
                        || session
                            .raw_entry_by_id(&row.id)
                            .is_some_and(|entry| entry.ignored.is_some());
                    (row.id.clone(), overlay)
                })
                .collect()
        });
        coverage
            .iter()
            .filter(|row| {
                self.coalescer.entry_is_affected(&row.id)
                    || checks.iter().any(|(id, overlay)| id == &row.id && *overlay)
            })
            .cloned()
            .collect()
    }

    fn journal_transition(&self, op: Option<OpGen>, transition: FinalTransition) {
        self.refusals.with_live(|session| {
            session.record_final_transition(op, transition);
        });
    }

    fn journal_post_commit(&self, coverage: &[RowCoverage], op: OpGen, seq: u64, banner: &str) {
        let affected = self.journal_affected_rows(coverage);
        if affected.is_empty() {
            return;
        }
        self.journal_transition(
            Some(op),
            FinalTransition::Post {
                coverage: affected,
                op,
                seq,
                kind: crate::refusal::announcement::OpKind::Post,
                banner_id: banner.to_owned(),
            },
        );
    }

    fn journal_ack(&self, coverage: &[RowCoverage], op: OpGen, seq: u64, banner: &str) {
        let affected = self.journal_affected_rows(coverage);
        if affected.is_empty() {
            return;
        }
        self.journal_transition(
            Some(op),
            FinalTransition::Ack {
                seq,
                kind: crate::refusal::announcement::OpKind::Post,
                banner_id: banner.to_owned(),
                coverage: affected,
            },
        );
    }

    fn journal_release_unknown(
        &self,
        coverage: &[RowCoverage],
        op: OpGen,
        outcome: UnknownDeliveryOutcome,
    ) {
        let affected = self.journal_affected_rows(coverage);
        if affected.is_empty() {
            return;
        }
        let transition = match outcome {
            UnknownDeliveryOutcome::AuthNotDetermined => FinalTransition::Release {
                coverage: affected,
                reason: ReleaseReason::AuthNotDetermined,
                outcome: Some(outcome),
            },
            UnknownDeliveryOutcome::Denied => FinalTransition::Release {
                coverage: affected,
                reason: ReleaseReason::Denied,
                outcome: Some(outcome),
            },
            UnknownDeliveryOutcome::ChildLost => FinalTransition::Release {
                coverage: affected,
                reason: ReleaseReason::ChildLost,
                outcome: Some(outcome),
            },
            _ => FinalTransition::Failure {
                coverage: affected,
                outcome,
            },
        };
        self.journal_transition(Some(op), transition);
    }

    // -- the loop -----------------------------------------------------------

    /// Do one round of work: settle an expired operation, then act on what the
    /// coalescer asks for, then quit an idle helper.
    async fn pump(&mut self) {
        let now = Instant::now();
        self.drain_intake();
        self.refresh_active_pending_presentation();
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
        let mut rounds = 0usize;
        loop {
            let desired = self.desired(now);
            match desired {
                Some(DesiredState::Post {
                    payload,
                    included_ids,
                    revision,
                    coverage,
                    op,
                }) => {
                    rounds += 1;
                    let outcome = self
                        .post(payload, included_ids, revision, coverage, op)
                        .await;
                    if matches!(outcome, PostOutcome::Retry) && rounds < 8 {
                        self.drain_intake();
                        continue;
                    }
                }
                Some(DesiredState::None) => self.remove().await,
                None => {}
            }
            break;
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
        #[cfg(test)]
        let control_open = self.control_open;
        #[cfg(test)]
        let mut control_rx = if control_open {
            self.control.take()
        } else {
            None
        };
        #[cfg(not(test))]
        let mut control_rx: Option<mpsc::UnboundedReceiver<DriverControl>> = None;
        let control = async {
            match control_rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        let tick = tokio::select! {
         // Answers before refusals, matching the subscription order: an
         // answer always gets to speak before a refusal is considered.
         biased;
         request = receive_or_park(requests_open, &mut self.requests) => Tick::Finish(request),
        control = control => Tick::Control(control),
         answer = broadcast_or_park(answers_open, &mut self.answers) => Tick::Answer(answer),
         signal = receive_or_park(signals_open, &mut self.signals) => Tick::Signal(signal),
        update = reader_or_park(refusals_open, &mut self.refusals_rx) => Tick::Refusal(UpdateSignal::from_next(update)),
         event = self.client.next_event() => Tick::Event(event),
         _ = timer => Tick::Timer,
               };
        #[cfg(test)]
        {
            self.control = control_rx;
        }
        tick
    }

    // -- operations ---------------------------------------------------------

    /// Final one-shot spawn: unlike normal operation, a retry backoff left by
    /// an unknown/failed Post in the capture-to-Finish gap must not suppress the
    /// final reconciled Post. A Broken session still spawns nothing.
    async fn ensure_spawn_final(&mut self) -> bool {
        if self.process == Process::Ready && self.client.is_running() {
            return true;
        }
        if self.process == Process::Broken {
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

    fn consume_live_presentations(&mut self, ids: &[String]) {
        let updates: Vec<(String, Option<PresentedEntry>)> = self.refusals.with_live(|session| {
            ids.iter()
                .map(|id| {
                    (
                        id.clone(),
                        session.surface_presentation(Surface::Desktop, id).cloned(),
                    )
                })
                .collect()
        });
        for (id, entry) in updates {
            self.apply_presentation_entry(&id, entry);
        }
        self.record_cold_desktop();
    }

    fn release_post_op(
        &mut self,
        op: crate::refusal::announcement::OpGen,
        coverage: &[RowCoverage],
        _outcome: Option<crate::refusal::announcement::UnknownDeliveryOutcome>,
    ) {
        let coverage_owned = coverage.to_vec();
        self.refusals.with_live(|session| {
            if let Some(book) = session.book_mut() {
                for row in &coverage_owned {
                    book.release_post_failure(Surface::Desktop, &row.id, op, &row.lanes);
                }
                // Spawn failure/partial cancel happens before handoff: release the
                // op's still-Staged attempts back to Owed with their retained wait.
                book.release_op(Surface::Desktop, op);
            }
            let ledger = session.cold_ledger_mut(Surface::Desktop);
            if let Some(desktop) = &mut ledger.desktop {
                desktop.pending_op = None;
            }
        });
        self.coalescer.on_post_failed(op, coverage);
        // Clear pending_op in the ColdLedger before the exact re-derivation so
        // the released attempts are owed again (not still InFlight).
        self.record_cold_desktop();
        let ids: Vec<String> = coverage.iter().map(|row| row.id.clone()).collect();
        self.refresh_affected_rows(&ids);
    }

    async fn post(
        &mut self,
        payload: NotificationPayload,
        included_ids: Vec<String>,
        revision: u64,
        coverage: Vec<RowCoverage>,
        op: crate::refusal::announcement::OpGen,
    ) -> PostOutcome {
        // A denied session stops posting (R6); a broken one has stopped trying.
        if self.denied || self.process == Process::Broken {
            return PostOutcome::Done;
        }
        let active_book = self
            .refusals
            .with_live(|session| session.projection_active());
        let mut invalid = false;
        if active_book {
            let coverage_stage = coverage.clone();
            self.refusals.with_live(|session| {
                for row in &coverage_stage {
                    if row.lanes.is_empty() {
                        // Passive displayed context carries no new attempt to stage.
                        continue;
                    }
                    if let Some(entry) = session
                        .surface_presentation(Surface::Desktop, &row.id)
                        .cloned()
                    {
                        match entry.presentation {
                            RowPresentation::Presented(presented) => {
                                if presented.lanes != row.lanes {
                                    invalid = true;
                                } else if let Some(book) = session.book_mut()
                                    && book.stage(
                                        Surface::Desktop,
                                        &row.id,
                                        op,
                                        &row.lanes,
                                        crate::refusal::announcement::FrameTag::Visible,
                                    ) != crate::refusal::announcement::StageOutcome::Staged
                                {
                                    invalid = true;
                                }
                            }
                            RowPresentation::Legacy(_) => {}
                            RowPresentation::Quiet { .. } | RowPresentation::Incomplete { .. } => {
                                invalid = true;
                            }
                        }
                    }
                }
                if invalid && let Some(book) = session.book_mut() {
                    book.release_op(Surface::Desktop, op);
                }
            });
        }
        if invalid {
            let ids: Vec<String> = coverage.iter().map(|row| row.id.clone()).collect();
            self.coalescer.on_post_failed(op, &coverage);
            self.consume_live_presentations(&ids);
            return PostOutcome::Retry;
        }
        if !self.ensure_spawn().await {
            let affected = self.journal_affected_rows(&coverage);
            if !affected.is_empty() {
                self.journal_transition(
                    Some(op),
                    FinalTransition::Release {
                        coverage: affected,
                        reason: ReleaseReason::SpawnFailed,
                        outcome: None,
                    },
                );
            }
            self.release_post_op(op, &coverage, None);
            return PostOutcome::Done;
        }
        debug_assert_eq!(
            payload.id, self.banner_id,
            "one banner per session: the remove path names the same ID"
        );
        #[cfg(test)]
        helper_test_gates::hit(helper_test_gates::Point::AfterStagingBeforeHandoff).await;

        // Recheck every included row's current presentation via O(1) lookup
        // after the spawn await (including a row staged Legacy that became
        // affected during the wait). Unaffected Legacy rows pass unchanged.
        let mut candidates: Vec<(String, LaneSet, Option<Allowance>, Option<Allowance>)> =
            Vec::new();
        let mut legacy_ids: Vec<String> = Vec::new();
        let mut invalid = false;
        let now_std = std_now();
        self.refusals.with_live(|session| {
            for row in &coverage {
                if row.lanes.is_empty() {
                    // Passive delivered context is not a handoff subject.
                    continue;
                }
                let mut entry = session
                    .surface_presentation(Surface::Desktop, &row.id)
                    .cloned();
                if let Some(e) = &entry
                    && let RowPresentation::Presented(presented) = &e.presentation
                {
                    let agrees =
                        session.raw_offer_agrees(&row.id, presented.authority.raw.as_ref());
                    if (!agrees || presented.lanes != row.lanes) && !session.projection_active() {
                        let _ = session.refresh_affected_presentation(
                            Surface::Desktop,
                            &row.id,
                            now_std,
                            crate::notify::coalesce::CUT_BACKSTOP,
                        );
                        entry = session
                            .surface_presentation(Surface::Desktop, &row.id)
                            .cloned();
                    }
                }
                match entry.as_ref().map(|entry| &entry.presentation) {
                    None => {
                        if self.coalescer.entry_is_affected(&row.id) {
                            invalid = true;
                        } else {
                            legacy_ids.push(row.id.clone());
                        }
                    }
                    Some(RowPresentation::Legacy(_)) => {
                        if self.coalescer.entry_is_affected(&row.id) {
                            invalid = true;
                        } else {
                            legacy_ids.push(row.id.clone());
                        }
                    }
                    Some(RowPresentation::Presented(presented)) => {
                        let agrees =
                            session.raw_offer_agrees(&row.id, presented.authority.raw.as_ref());
                        if !agrees || presented.lanes != row.lanes {
                            invalid = true;
                        } else {
                            candidates.push((
                                row.id.clone(),
                                presented.lanes.clone(),
                                presented.authority.actionable.clone(),
                                presented.authority.witness.clone(),
                            ));
                        }
                    }
                    Some(RowPresentation::Quiet { .. })
                    | Some(RowPresentation::Incomplete { .. }) => {
                        invalid = true;
                    }
                }
            }
        });
        // Evaluate the locking `LiveAllowances::offer` outside the live lock:
        // lock order is allowances state -> live lock, never the reverse.
        let mut handoff: Vec<(String, LaneSet, Option<Allowance>)> = Vec::new();
        for (id, lanes, actionable, witness) in candidates {
            let offer_ok = actionable
                .as_ref()
                .is_none_or(|destination| self.allowances.offer(destination).is_ok());
            if !offer_ok {
                invalid = true;
            } else {
                // The authoritative-answer fence checks each covered attempt's
                // canonical (witness) destination, never the raw aggregate that
                // may belong to a settled lane; HTTP Other debt has no grantable
                // destination and must not be blocked by a Name-lane answer.
                handoff.push((id, lanes, actionable.or(witness)));
            }
        }
        if invalid {
            let ids: Vec<String> = coverage.iter().map(|row| row.id.clone()).collect();
            self.refusals.with_live(|session| {
                if let Some(book) = session.book_mut() {
                    book.release_op(Surface::Desktop, op);
                }
                for id in &ids {
                    let _ = session.refresh_affected_presentation(
                        Surface::Desktop,
                        id,
                        now_std,
                        crate::notify::coalesce::CUT_BACKSTOP,
                    );
                }
            });
            self.coalescer.on_post_failed(op, &coverage);
            self.consume_live_presentations(&ids);
            self.record_cold_desktop();
            return PostOutcome::Retry;
        }

        #[cfg(test)]
        helper_test_gates::hit(helper_test_gates::Point::BeforeHandoffCommit).await;

        // One locked handoff for every included row: authoritative-answer fence,
        // row validation and the atomic batch commit happen under the same live
        // lock before seq/send. Legacy-only posts take the same fence, so an
        // ignore cannot land between recheck and send.
        let destinations: Vec<Allowance> = handoff
            .iter()
            .filter_map(|(_, _, destination)| destination.clone())
            .collect();
        let handoff_commit = handoff.clone();
        let legacy_commit = legacy_ids.clone();
        let expected_lanes: Vec<(String, LaneSet)> = coverage
            .iter()
            .map(|row| (row.id.clone(), row.lanes.clone()))
            .collect();
        match fence_affected_handoff(&self.allowances, &self.refusals, &destinations, |session| {
            for (id, lanes) in &expected_lanes {
                if lanes.is_empty() {
                    continue;
                }
                let entry = session.surface_presentation(Surface::Desktop, id);
                if legacy_commit.iter().any(|legacy| legacy == id) {
                    if entry.is_some_and(|entry| {
                        !matches!(entry.presentation, RowPresentation::Legacy(_))
                    }) {
                        return false;
                    }
                    continue;
                }
                let Some(entry) = entry else {
                    return false;
                };
                let RowPresentation::Presented(presented) = &entry.presentation else {
                    return false;
                };
                if presented.lanes != *lanes
                    || !session.raw_offer_agrees(id, presented.authority.raw.as_ref())
                {
                    return false;
                }
            }
            let Some(book) = session.book_mut() else {
                return true;
            };
            let rows: Vec<(String, LaneSet)> = handoff_commit
                .iter()
                .map(|(id, lanes, _)| (id.clone(), lanes.clone()))
                .collect();
            book.try_begin_handoff_rows(Surface::Desktop, op, &rows)
        }) {
            FenceOutcome::Answered => {
                self.refusals.with_live(|session| {
                    if let Some(book) = session.book_mut() {
                        book.release_op(Surface::Desktop, op);
                    }
                });
                self.coalescer.on_post_failed(op, &coverage);
                for destination in &destinations {
                    let ids: Vec<String> = self
                        .coalescer
                        .destination_snapshot()
                        .into_iter()
                        .filter(|(_, d)| d == destination)
                        .map(|(id, _)| id)
                        .collect();
                    for id in &ids {
                        self.record_answer_receipt_for(
                            id,
                            Some(destination.clone()),
                            AllowanceScope::Session,
                            AnswerKind::AlreadyAnswered,
                            Some(destination.clone()),
                            false,
                        );
                    }
                    self.coalescer.on_answered_destination(destination);
                }
                let ids: Vec<String> = coverage.iter().map(|row| row.id.clone()).collect();
                self.refresh_affected_rows(&ids);
                return PostOutcome::Retry;
            }
            FenceOutcome::Committed(false) => {
                self.refusals.with_live(|session| {
                    if let Some(book) = session.book_mut() {
                        book.release_op(Surface::Desktop, op);
                    }
                });
                self.coalescer.on_post_failed(op, &coverage);
                let ids: Vec<String> = coverage.iter().map(|row| row.id.clone()).collect();
                self.refresh_affected_rows(&ids);
                return PostOutcome::Retry;
            }
            FenceOutcome::Committed(true) => {}
        }
        #[cfg(test)]
        helper_test_gates::hit(helper_test_gates::Point::AfterHandoffBeforeSend).await;

        let seq = self.seq + 1;
        let command = HelperCommand::post(seq, &payload, &self.click);
        let expected_id = payload.id.clone();
        self.coalescer.on_post_committed(op, &coverage);
        self.journal_post_commit(&coverage, op, seq, &expected_id);
        // Record the pending op with exact coverage/op/seq/kind under the live
        // lock before `client.send`.
        self.record_cold_desktop_with(Some(ColdPost {
            op,
            seq,
            kind: crate::refusal::announcement::OpKind::Post,
            banner_id: expected_id.clone(),
            coverage: coverage.clone(),
        }));
        self.seq = seq;
        match self.client.send(&command).await {
            Ok(()) => {
                self.banner_id = payload.id;
                self.touch();
                self.pending = Some(PendingOp {
                    seq,
                    kind: OpKind::Post,
                    expected_id,
                    post: Some((revision, included_ids)),
                    op,
                    coverage,
                    deadline: Instant::now() + OP_ACK_TIMEOUT,
                });
            }
            // A write error leaves the outcome unknown, and the child is not
            // trusted with the next operation.
            Err(_) => {
                self.journal_release_unknown(&coverage, op, UnknownDeliveryOutcome::WriteError);
                self.release_post_op(op, &coverage, Some(UnknownDeliveryOutcome::WriteError));
                self.op_failed().await;
            }
        }
        PostOutcome::Done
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
                match self.client.send(&command).await {
                    Ok(()) => {
                        self.touch();
                        self.pending = Some(PendingOp {
                            seq,
                            kind: OpKind::Remove,
                            expected_id,
                            post: None,
                            op: crate::refusal::announcement::OpGen(0),
                            coverage: Vec::new(),
                            deadline: Instant::now() + OP_ACK_TIMEOUT,
                        });
                    }
                    Err(_) => self.op_failed().await,
                }
            }
            // Idle with a banner that may still be up: one bounded cleanup-only
            // spawn takes it away (§3.3 B). Never when `Absent`, and never twice
            // for the same idle period.
            Process::Idle if self.cleanup_armed => self.cleanup().await,
            Process::Idle | Process::Broken => {}
        }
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
            if self
                .client
                .send(&HelperCommand::remove(seq, &id))
                .await
                .is_err()
            {
                return false;
            }
            loop {
                match self.client.next_event().await {
                    // The removal this spawn exists for has to come back naming
                    // the banner it was asked to take away; anything else leaves
                    // the outcome unknown, exactly as a mismatch does elsewhere.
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
        self.record_cold_desktop();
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
        let pending = self.pending.take();
        self.release_pending_unknown(
            pending,
            crate::refusal::announcement::UnknownDeliveryOutcome::Timeout,
        );
        self.op_failed().await;
    }

    /// Release an abandoned pending op as an unknown outcome: affected attempts
    /// return to postable `Owed` (or `Excluded` at a cut floor), never settle.
    fn release_pending_unknown(
        &mut self,
        pending: Option<PendingOp>,
        outcome: crate::refusal::announcement::UnknownDeliveryOutcome,
    ) {
        if let Some(pending) = pending
            && pending.kind == OpKind::Post
        {
            self.journal_release_unknown(&pending.coverage, pending.op, outcome);
            self.release_post_op(pending.op, &pending.coverage, Some(outcome));
        } else {
            self.record_cold_desktop();
        }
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
                    self.release_pending_unknown(
                        Some(pending),
                        crate::refusal::announcement::UnknownDeliveryOutcome::BadSeqOrId,
                    );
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
                    if let Some((revision, included_ids)) = pending.post {
                        let acked_at = std_now();
                        self.coalescer.on_post_acked_exact(
                            &included_ids,
                            revision,
                            acked_at,
                            pending.op,
                            pending.seq,
                            crate::refusal::announcement::OpKind::Post,
                            &id,
                            &pending.coverage,
                        );
                    }
                    self.journal_ack(&pending.coverage, pending.op, pending.seq, &id);
                    // Record the exact completed-Post receipt (covered ordinals,
                    // op/seq/kind/banner) and update Book/overlay under the live
                    // lock before local ack mutation; presence is not coverage.
                    let rows = pending.coverage.clone();
                    let op = pending.op;
                    let seq_num = pending.seq;
                    let banner = id.clone();
                    let mut overlay_updates: Vec<(String, Option<PresentedEntry>)> = Vec::new();
                    let now_std = std_now();
                    self.refusals.with_live(|session| {
                        let mut state_before = self.cold_desktop_snapshot_with(session, None);
                        state_before.acked = Some(ColdAckPresence::Present { id: id.clone() });
                        for row in &rows {
                            let ranges = row.lanes.ord_ranges();
                            if !ranges.is_empty() {
                                session.cold_ledger_mut(Surface::Desktop).record_post_acked(
                                    &row.id,
                                    &ranges,
                                    op,
                                    seq_num,
                                    crate::refusal::announcement::OpKind::Post,
                                    &banner,
                                );
                            }
                            if let Some(book) = session.book_mut() {
                                book.settle_post_ack(Surface::Desktop, &row.id, op, &row.lanes);
                            }
                        }
                        let ledger = session.cold_ledger_mut(Surface::Desktop);
                        if let Some(desktop) = &mut ledger.desktop {
                            *desktop = state_before;
                        }
                        for row in &rows {
                            let affected = session
                                .raw_entry_by_id(&row.id)
                                .is_some_and(|entry| entry.ignored.is_some());
                            if affected {
                                let _ = session.refresh_affected_presentation(
                                    Surface::Desktop,
                                    &row.id,
                                    now_std,
                                    crate::notify::coalesce::CUT_BACKSTOP,
                                );
                                overlay_updates.push((
                                    row.id.clone(),
                                    session
                                        .surface_presentation(Surface::Desktop, &row.id)
                                        .cloned(),
                                ));
                            }
                        }
                    });
                    self.acked = AckedState::Present { id: id.clone() };
                    self.banner_id = id;
                    for (row_id, entry) in overlay_updates {
                        if entry.is_some() {
                            self.apply_presentation_entry(&row_id, entry);
                        }
                    }
                    self.record_cold_desktop();
                } else {
                    // The helper could not add it: what is showing is unknown.
                    self.release_pending_unknown(
                        Some(pending),
                        crate::refusal::announcement::UnknownDeliveryOutcome::WriteError,
                    );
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
                    self.record_cold_desktop();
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
        let pending = self.pending.take();
        self.release_pending_unknown(
            pending,
            crate::refusal::announcement::UnknownDeliveryOutcome::Denied,
        );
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
        if pending {
            let taken = self.pending.take();
            if taken.is_some() {
                self.acked = AckedState::Ambiguous;
                self.release_pending_unknown(
                    taken,
                    crate::refusal::announcement::UnknownDeliveryOutcome::AuthNotDetermined,
                );
            }
        }
    }

    /// The child went away without being asked to.
    async fn child_lost(&mut self) {
        let taken = self.pending.take();
        let in_flight = taken.is_some();
        // The dialog went away with the child, so the phase is re-learned from the
        // next spawn's `auth` rather than held against a helper that is not there
        // (fail-open: nothing may gate posting for ever).
        self.auth_pending = false;
        self.client.terminate().await;
        // Only an operation in flight is open-ended: with none, `AckedState`
        // still describes the banner Notification Center is showing.
        if in_flight {
            self.acked = AckedState::Ambiguous;
            self.release_pending_unknown(
                taken,
                crate::refusal::announcement::UnknownDeliveryOutcome::ChildLost,
            );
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
            // 2. Under the live lock take the frozen carrier + post-settle
            // journal (never a pre-settle clone), so step-1 transitions are
            // replayed and a settled/timed-out survivor is not frozen InFlight.
            let (carrier, journal) = self
                .refusals
                .with_live(|session| session.final_carrier_and_journal());
            if let (Some(carrier), Some(journal)) = (carrier, journal) {
                self.finish_typed(snapshot, status, carrier, journal).await;
            } else {
                // Legacy tests that call NotifierHandle::finish directly keep the
                // untouched raw fold path byte/order-identical.
                self.recheck_answers();
                self.intake_snapshot(snapshot);
                self.recheck_answers();
                if status == FinalWriteStatus::Persisted
                    && !self.denied
                    && !self.auth_pending
                    && let Some(DesiredState::Post {
                        payload,
                        included_ids,
                        revision,
                        coverage,
                        op,
                    }) = self
                        .coalescer
                        .on_session_end(std_now(), self.acked.maybe_present())
                {
                    self.post(payload, included_ids, revision, coverage, op)
                        .await;
                    self.settle_in_flight().await;
                }
            }
        }
        // 4. Quit, wait, kill and reap.
        self.client.graceful_close(QUIT_WAIT).await;
        self.process = Process::Idle;
        let _ = request.done.send(());
    }

    fn intake_snapshot_excluding(&mut self, snapshot: &SessionSnapshot, exclude: &[String]) {
        for entry in &snapshot.entries {
            if exclude.iter().any(|id| id == &entry.id) {
                continue;
            }
            self.fold_entry(entry);
        }
    }

    fn reconcile_final_affected(
        &mut self,
        reconciled: &ReconciledFinal,
        carrier: &FinalCarrier,
        finish_now: std::time::Instant,
    ) {
        let timings = Timings::default();
        for row in &reconciled.rows {
            if row.surface != Surface::Desktop {
                continue;
            }
            let selected: Vec<(Ordinal, ReconciledAttempt)> = row
                .attempts
                .iter()
                .filter(|(_, attempt)| {
                    matches!(attempt.state, FrozenState::Owed)
                        && attempt.wait.postable(finish_now, timings.cut_backstop)
                })
                .map(|(ordinal, attempt)| (*ordinal, attempt.clone()))
                .collect();
            if selected.is_empty() {
                // Final compose uses only reconciled postable owed attempts; a
                // delivered/cut/unexpired row contributes no final post body.
                self.coalescer
                    .on_affected_quiet(&row.id, QuietReason::Cut, finish_now);
                continue;
            }
            let raw = self
                .refusals
                .with_live(|session| session.raw_entry_by_id(&row.id).cloned());
            let Some(raw) = raw else {
                continue;
            };
            let raw_allowance = grantable_destination(&raw).ok();
            let Some(witness) = selected.last().cloned() else {
                continue;
            };
            let first_ms = selected
                .first()
                .map(|(_, attempt)| attempt.facts.observed_ms)
                .unwrap_or(witness.1.facts.observed_ms);
            let witness_allowance = if matches!(witness.1.lane, LaneKey::Name(_)) {
                witness
                    .1
                    .facts
                    .name
                    .as_ref()
                    .and_then(|name| Allowance::parse(&name.name).ok())
            } else {
                None
            };
            if let Some(destination) = &witness_allowance
                && reconciled.suppressed.contains(destination)
            {
                self.coalescer
                    .on_affected_quiet(&row.id, QuietReason::Cut, finish_now);
                continue;
            }
            let mut lanes = LaneSet::default();
            for (ordinal, attempt) in &selected {
                match attempt.lane {
                    LaneKey::Name(_) => lanes.name.union_interval(*ordinal, *ordinal),
                    LaneKey::Other => lanes.other.union_interval(*ordinal, *ordinal),
                }
            }
            let mut entry = raw.clone();
            entry.count = selected.len() as u64;
            entry.ignored = None;
            entry.first_ms = first_ms;
            entry.last_ms = witness.1.facts.observed_ms;
            entry.last_site = witness.1.facts.site.clone();
            entry.last_ip = witness.1.facts.ip;
            entry.name = witness.1.facts.name.clone();
            entry.last_revision = witness.1.facts.policy_revision;
            let actionable = match (&witness_allowance, &raw_allowance) {
                (Some(witness), Some(raw)) if witness == raw => Some(witness.clone()),
                _ => None,
            };
            let offer = match &actionable {
                Some(destination) => match self.allowances.offer(destination) {
                    Ok(Offer::SessionOrProject) => EntryOffer::SessionOrProject,
                    Ok(Offer::ProjectNextLaunch) => EntryOffer::ProjectNextLaunch,
                    Err(_) => EntryOffer::NotGrantableOrUnofferable,
                },
                None => EntryOffer::NotGrantableOrUnofferable,
            };
            let destination = raw_allowance.or(witness_allowance);
            self.coalescer.on_affected_final(
                &entry,
                destination,
                offer,
                lanes,
                Some(witness.0),
                Some(witness.1.facts.clone()),
                ViewGen(0),
                carrier.capture.epoch,
                finish_now,
            );
        }
    }

    async fn finish_typed(
        &mut self,
        snapshot: SessionSnapshot,
        status: FinalWriteStatus,
        carrier: FinalCarrier,
        journal: FinalJournal,
    ) {
        let affected_ids: Vec<String> = carrier
            .rows
            .iter()
            .filter(|row| row.surface == Surface::Desktop)
            .map(|row| row.id.clone())
            .collect();
        // Legacy fold order preserved for unaffected rows; affected IDs are
        // excluded from the raw cumulative fold.
        self.recheck_answers();
        self.intake_snapshot_excluding(&snapshot, &affected_ids);
        self.recheck_answers();
        let finish_now = std_now();
        match apply_final_journal(&carrier, &journal) {
            Ok(reconciled) => {
                self.reconcile_final_affected(&reconciled, &carrier, finish_now);
                self.record_cold_desktop();
                if status == FinalWriteStatus::Persisted
                    && !self.denied
                    && !self.auth_pending
                    && let Some(DesiredState::Post {
                        payload,
                        included_ids,
                        revision,
                        coverage,
                        op,
                    }) = self
                        .coalescer
                        .on_session_end(finish_now, self.acked.maybe_present())
                {
                    self.post_final(payload, included_ids, revision, coverage, op)
                        .await;
                    self.settle_in_flight().await;
                }
            }
            Err(reason) => {
                if self.incomplete_notice.is_none() {
                    self.incomplete_notice = Some(reason);
                }
                self.refusals.with_live(|session| {
                    session.note_incomplete(reason);
                });
                for id in &affected_ids {
                    self.coalescer.on_affected_incomplete(id);
                }
                self.record_cold_desktop();
                if status == FinalWriteStatus::Persisted
                    && !self.denied
                    && !self.auth_pending
                    && let Some(DesiredState::Post {
                        payload,
                        included_ids,
                        revision,
                        coverage,
                        op,
                    }) = self
                        .coalescer
                        .on_session_end(finish_now, self.acked.maybe_present())
                {
                    self.post_final(payload, included_ids, revision, coverage, op)
                        .await;
                    self.settle_in_flight().await;
                }
            }
        }
    }

    /// Final post: the reconciled payload is already composed; no spawn
    /// recheck/handoff re-derivation and never a final Remove.
    async fn post_final(
        &mut self,
        payload: NotificationPayload,
        included_ids: Vec<String>,
        revision: u64,
        coverage: Vec<RowCoverage>,
        op: OpGen,
    ) {
        if self.denied || self.process == Process::Broken {
            return;
        }
        // Only the affected final path bypasses a gap failure's retry backoff;
        // legacy-only final posts keep the existing spawn/backoff behavior.
        let affected_final = coverage
            .iter()
            .any(|row| self.coalescer.entry_is_affected(&row.id));
        let spawned = if affected_final {
            self.ensure_spawn_final().await
        } else {
            self.ensure_spawn().await
        };
        if !spawned {
            return;
        }
        let seq = self.seq + 1;
        let expected_id = payload.id.clone();
        self.coalescer.on_post_committed(op, &coverage);
        self.journal_post_commit(&coverage, op, seq, &expected_id);
        self.record_cold_desktop_with(Some(ColdPost {
            op,
            seq,
            kind: crate::refusal::announcement::OpKind::Post,
            banner_id: expected_id.clone(),
            coverage: coverage.clone(),
        }));
        self.seq = seq;
        let command = HelperCommand::post(seq, &payload, &self.click);
        match self.client.send(&command).await {
            Ok(()) => {
                self.banner_id = payload.id;
                self.touch();
                self.pending = Some(PendingOp {
                    seq,
                    kind: OpKind::Post,
                    expected_id,
                    post: Some((revision, included_ids)),
                    op,
                    coverage,
                    deadline: Instant::now() + OP_ACK_TIMEOUT,
                });
            }
            Err(_) => {
                self.release_post_op(op, &coverage, Some(UnknownDeliveryOutcome::WriteError));
                self.op_failed().await;
            }
        }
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

/// `pending` for a closed reader, so a closed channel cannot spin a `select!`
/// branch.
async fn reader_or_park(open: bool, reader: &mut Reader) -> ReaderNext {
    if open {
        reader.next().await
    } else {
        std::future::pending().await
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
pub(crate) mod helper_test_gates {
    use crate::test_fixtures::gates::{AsyncGate, AsyncRegistry, arm_async, hit_async};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        AfterStagingBeforeHandoff,
        BeforeHandoffCommit,
        AfterHandoffBeforeSend,
    }

    static GATES: AsyncRegistry<Point> = Mutex::new(Vec::new());

    // Keyed by the test thread: #[tokio::test] driver tasks run on the same
    // current-thread runtime, so parallel tests arming the same point never block
    // each other's driver.
    fn thread_target() -> String {
        format!("{:?}", std::thread::current().id())
    }

    pub(crate) fn arm(point: Point) -> Arc<AsyncGate> {
        arm_async(&GATES, point, Some(&thread_target()))
    }

    pub(crate) async fn hit(point: Point) {
        let target = thread_target();
        hit_async(&GATES, point, Some(&target)).await;
    }
}

#[cfg(test)]
mod tests;
