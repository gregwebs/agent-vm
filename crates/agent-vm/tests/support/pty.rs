//! Shared pseudo-terminal driver for boot-free interactive tests.
//!
//! Extracted from `secret_pty.rs` so the image-approval prompt and the hidden
//! secret prompt run the same harness rather than drifting copies. The helper
//! owns only the terminal: the caller builds and isolates the `Command` (env,
//! cwd, arguments) and names the prompt bytes it waits for. No environment is
//! cleared here and no program-specific prose is hardcoded.
//!
//! Deliberate properties, kept from the original:
//!
//! - The child is **not** a session leader and gets no controlling terminal.
//!   `is_terminal()` only needs the descriptors to be a tty, and on macOS a
//!   session-leader death revokes the slave, which would hide the terminal
//!   state these tests measure.
//! - The terminal flags are captured between `openpty` and `spawn`, so a
//!   restoration assertion compares against the real baseline rather than a
//!   value the child may already have made raw.
//! - Every wait is bounded by the caller's deadline, and `Drop` kills and reaps
//!   a still-running child on every path, including a panic — **while draining
//!   the terminal**. A killed child that has filled the slave's output buffer is
//!   blocked in `write()` inside `exit()`, and `wait4` cannot return until that
//!   write finishes; a `kill` followed by `wait` with nothing reading the master
//!   deadlocked this suite for two days. `Drop` therefore drains, then closes the
//!   master so a write that is still blocked fails, and after a deadline reports
//!   the captured output instead of waiting forever.
//! - Polling includes the `try_wait` check, so a `POLLHUP`-only state (Linux
//!   reports that once the child is gone) cannot spin to the deadline.
//! - Each drain call is bounded by [`DRAIN_SLICE`], not by how long the writer
//!   keeps the slave writable: a descendant that retains the terminal and keeps
//!   writing cannot hold the reap inside one drain call.

#![cfg(unix)]
#![allow(dead_code)]

use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// What the driver does once the prompt is visible.
pub enum Action<'a> {
    /// Write these bytes to the child's stdin.
    Write(&'a [u8]),
    /// Deliver this signal to the child.
    Signal(libc::c_int),
}

/// Where one of the child's output descriptors goes.
///
/// `Terminal` is the pty (what `Pty::spawn` has always done), `Piped` is an
/// owned pipe the *test* must drain, and `File` is a test-owned file. A caller
/// that pipes an output is responsible for reading it concurrently: the driver's
/// waits only poll the terminal, so a child blocked on a full pipe would stall
/// them. Every current caller takes the handle immediately and drains it in a
/// thread, which is the property these variants exist to exercise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtyOutput {
    Terminal,
    Piped,
    File(std::path::PathBuf),
}

/// The child's stdout/stderr assignment for [`Pty::spawn_with_stdio`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtyStdio {
    pub stdout: PtyOutput,
    pub stderr: PtyOutput,
}

fn open_pty() -> io::Result<(RawFd, RawFd)> {
    let mut master: RawFd = -1;
    let mut slave: RawFd = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((master, slave))
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read what is queued, never past `deadline`.
///
/// The loop continues while the writer keeps the slave writable, so it is bounded
/// by the clock rather than by the writer: a caller that must observe its own
/// deadline passes it here, or a writer that never pauses holds it for as long as
/// it likes.
fn read_some_until(fd: RawFd, output: &mut Vec<u8>, deadline: Option<Instant>) -> io::Result<bool> {
    let mut buffer = [0_u8; 4096];
    loop {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            // Still open, out of time: the same answer `EAGAIN` gives below.
            return Ok(true);
        }
        let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
        if read > 0 {
            output.extend_from_slice(&buffer[..read as usize]);
            continue;
        }
        if read == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EIO) => return Ok(false),
            Some(libc::EAGAIN) => return Ok(true),
            _ if error.kind() == io::ErrorKind::Interrupted => continue,
            _ => return Err(error),
        }
    }
}

/// Read what is queued without a clock, for callers that poll first.
fn read_some(fd: RawFd, output: &mut Vec<u8>) -> io::Result<bool> {
    read_some_until(fd, output, None)
}

/// Drain the master for at most `slice`, and report whether the read end is still
/// open.
///
/// A read takes only what is queued, so a caller that drains only queued output
/// depends on the writer being slower than the reader: while a descendant keeps the
/// slave open and writing, the caller can be held inside one drain for as long as
/// the writer feeds it. Both halves are bounded here — the slice by the clock
/// around `poll`, and each read loop by the same deadline — so control returns to
/// the caller by its deadline rather than by the writer's behaviour;
/// `Pty::reap_draining` is the caller that must observe its child and its own
/// deadline in between.
///
/// `pty_driver` drives this directly with a descriptor that answers every read, so
/// the bound is observed rather than inferred from a pty's timing.
pub(crate) fn drain_slice(fd: RawFd, output: &mut Vec<u8>, slice: Duration) -> io::Result<()> {
    let deadline = Instant::now() + slice;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        let timeout = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pollfd, 1, timeout) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            // The slice expired: the clock above is the bound, not one poll's
            // timeout, so this does not return from under it.
            continue;
        }
        if !read_some_until(fd, output, Some(deadline))? {
            return Ok(());
        }
    }
}

fn write_some(fd: RawFd, payload: &[u8]) -> io::Result<usize> {
    let written = unsafe { libc::write(fd, payload.as_ptr().cast(), payload.len()) };
    if written >= 0 {
        return Ok(written as usize);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EAGAIN) => Ok(0),
        Some(libc::EIO) => Ok(payload.len()),
        _ if error.kind() == io::ErrorKind::Interrupted => Ok(0),
        _ => Err(error),
    }
}

/// A terminal's geometry, named so `rows` and `cols` cannot be swapped.
///
/// The two values are adjacent `u16`s at every layer, and an earlier version of
/// this helper even reversed them between layers; naming them makes the
/// transposition a compile error instead of a silently wrong window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub rows: u16,
    pub cols: u16,
}

fn set_winsize(fd: RawFd, geometry: Geometry) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: geometry.rows,
        ws_col: geometry.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn terminal_user_flags(fd: RawFd) -> libc::tcflag_t {
    let mut attrs = std::mem::MaybeUninit::<libc::termios>::uninit();
    let rc = unsafe { libc::tcgetattr(fd, attrs.as_mut_ptr()) };
    assert_eq!(
        rc,
        0,
        "tcgetattr on fd {fd}: {}",
        io::Error::last_os_error()
    );
    let flags = unsafe { attrs.assume_init() }.c_lflag;
    flags & (libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN)
}

/// A child running against a fresh pty. Both ends stay in the parent so a test
/// can inspect terminal state and any input the child left queued.
pub struct Pty {
    /// Released only by `Drop`, which closes it as the last resort for a child
    /// that is still blocked writing to an unreaped terminal.
    master: Option<OwnedFd>,
    slave: OwnedFd,
    child: Option<Child>,
    status: Option<ExitStatus>,
    baseline_flags: libc::tcflag_t,
    prompt: Vec<u8>,
    /// Piped outputs, handed to the test exactly once so it can drain them.
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    /// The geometry this driver set, so a test can state what it expects.
    winsize: Geometry,
    /// Everything this driver has read from the terminal, so a test that waits
    /// for several needles cannot lose text read by an earlier wait.
    received: Vec<u8>,
    /// How far [`Pty::wait_for_text`] has matched, so each wait names a fresh
    /// occurrence rather than text an earlier wait already consumed.
    consumed: usize,
}

/// How long one drain call may keep `reap_draining` from observing its child:
/// long enough to move a terminal buffer's worth of output, short enough that
/// `try_wait` and the reap deadline are consulted many times a second.
const DRAIN_SLICE: Duration = Duration::from_millis(20);

/// How long `Drop` drains a killed child before it closes the master, and how
/// long it then waits for the write that closing the master interrupts.
const DROP_DRAIN_DEADLINE: Duration = Duration::from_secs(5);
const DROP_CLOSE_DEADLINE: Duration = Duration::from_secs(5);

impl Drop for Pty {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let _ = child.kill();
        let mut output = std::mem::take(&mut self.received);
        // Draining is what makes the wait terminate: the killed child may be in
        // `write()` on its way out of `exit()`, which `wait4` cannot outlast.
        if let Some(status) = self.reap_draining(&mut child, &mut output, DROP_DRAIN_DEADLINE) {
            self.status = Some(status);
            return;
        }
        // A child wedged in that write is not woken by `SIGKILL` alone (measured:
        // two such children survived 23 hours). Closing the master fails the
        // write with `EIO`, so `exit()` can finish.
        self.master = None;
        if let Some(status) = self.reap_draining(&mut child, &mut output, DROP_CLOSE_DEADLINE) {
            self.status = Some(status);
            return;
        }
        let message = format!(
            "the pty child {} did not exit within {:?} of SIGKILL with the master closed; captured \
             output: {:?}",
            child.id(),
            DROP_DRAIN_DEADLINE + DROP_CLOSE_DEADLINE,
            String::from_utf8_lossy(&output)
        );
        // A panic from a `Drop` that runs during an unwind aborts the process, so
        // the failure is reported and the suite continues to the next test there.
        if std::thread::panicking() {
            eprintln!("{message}");
        } else {
            panic!("{message}");
        }
    }
}

impl Pty {
    /// Spawn `command` with a fresh pty on stdin/stdout/stderr and wait for
    /// `prompt` on the master. `prompt` is the caller's expectation; the helper
    /// carries no program-specific text.
    ///
    /// Every terminal, which is what every pre-#400 caller means; use
    /// [`spawn_with_stdio`](Self::spawn_with_stdio) to redirect an output.
    pub fn spawn(command: &mut Command, prompt: &[u8]) -> io::Result<Self> {
        Self::spawn_with_stdio(
            command,
            prompt,
            PtyStdio {
                stdout: PtyOutput::Terminal,
                stderr: PtyOutput::Terminal,
            },
        )
    }

    /// Spawn `command` with a fresh pty on stdin and the caller's choice for
    /// stdout/stderr.
    ///
    /// The slave stays open in this process for the child's whole life: on macOS
    /// a session-leader death revokes the terminal, so a retained slave is what
    /// makes a post-exit attribute comparison mean anything.
    pub fn spawn_with_stdio(
        command: &mut Command,
        prompt: &[u8],
        stdio: PtyStdio,
    ) -> io::Result<Self> {
        Self::spawn_inner(
            command,
            prompt,
            stdio,
            false,
            Geometry { rows: 24, cols: 80 },
        )
    }

    /// [`spawn_with_stdio`](Self::spawn_with_stdio) with the child made a
    /// session leader whose **controlling terminal** is this pty.
    ///
    /// Most callers only need `is_terminal()`, and a session-leader death on
    /// macOS revokes the slave, so the default deliberately leaves the child in
    /// the caller's session. A reader that verifies *foreground* ownership
    /// (`tcgetpgrp(stdin) == getpgrp()`) cannot be satisfied any other way, so
    /// that caller opts in here instead of growing a second driver.
    pub fn spawn_controlling(
        command: &mut Command,
        prompt: &[u8],
        stdio: PtyStdio,
    ) -> io::Result<Self> {
        Self::spawn_controlling_with_geometry(
            command,
            prompt,
            stdio,
            Geometry { rows: 24, cols: 80 },
        )
    }

    /// [`spawn_controlling`](Self::spawn_controlling) with the slave geometry
    /// set before exec instead of the fixed 24x80.
    pub fn spawn_controlling_with_geometry(
        command: &mut Command,
        prompt: &[u8],
        stdio: PtyStdio,
        geometry: Geometry,
    ) -> io::Result<Self> {
        Self::spawn_inner(command, prompt, stdio, true, geometry)
    }

    fn spawn_inner(
        command: &mut Command,
        prompt: &[u8],
        stdio: PtyStdio,
        controlling_terminal: bool,
        geometry: Geometry,
    ) -> io::Result<Self> {
        let (master, slave) = open_pty()?;
        let baseline_flags = terminal_user_flags(slave);
        set_winsize(slave, geometry)?;
        let dup = |fd: RawFd| unsafe { libc::dup(fd) };
        let output = |kind: &PtyOutput, slave: RawFd| -> io::Result<Stdio> {
            Ok(match kind {
                PtyOutput::Terminal => unsafe { Stdio::from_raw_fd(dup(slave)) },
                PtyOutput::Piped => Stdio::piped(),
                PtyOutput::File(path) => Stdio::from(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(path)?,
                ),
            })
        };
        command
            .stdin(unsafe { Stdio::from_raw_fd(dup(slave)) })
            .stdout(output(&stdio.stdout, slave)?)
            .stderr(output(&stdio.stderr, slave)?);
        if controlling_terminal {
            // Both calls are async-signal-safe and only touch this process's own
            // session and the terminal prepared above; a failure is reported as
            // the spawn error rather than a child that cannot be asked.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn()?;
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        set_nonblocking(master.as_raw_fd())?;
        Ok(Self {
            master: Some(master),
            slave,
            stdout: child.stdout.take(),
            stderr: child.stderr.take(),
            child: Some(child),
            status: None,
            baseline_flags,
            prompt: prompt.to_vec(),
            winsize: geometry,
            received: Vec::new(),
            consumed: 0,
        })
    }

    /// Take the child's piped stdout, if it was spawned with `PtyOutput::Piped`.
    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.stdout.take()
    }

    /// Take the child's piped stderr, if it was spawned with `PtyOutput::Piped`.
    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.stderr.take()
    }

    /// Resize the retained terminal and tell the child, without touching any
    /// controlling-tty or process-group assumption: the signal goes to the
    /// exact owned child.
    pub fn resize(&mut self, geometry: Geometry) -> io::Result<()> {
        set_winsize(self.slave.as_raw_fd(), geometry)?;
        self.winsize = geometry;
        let Some(child) = self.child.as_ref() else {
            return Err(io::Error::other("the pty child has already exited"));
        };
        let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGWINCH) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The terminal geometry this driver last set.
    pub fn winsize(&self) -> Geometry {
        self.winsize
    }

    pub fn id(&self) -> Option<u32> {
        self.child.as_ref().map(|child| child.id())
    }

    /// Whether the child is still running; reaps it if it has exited.
    pub fn is_running(&mut self) -> bool {
        self.reap_if_exited().expect("try_wait the pty child");
        self.child.is_some()
    }

    pub fn baseline_flags(&self) -> libc::tcflag_t {
        self.baseline_flags
    }

    pub fn terminal_flags(&self) -> libc::tcflag_t {
        terminal_user_flags(self.slave.as_raw_fd())
    }

    /// Read anything the child left in the terminal's input queue — what the
    /// caller's shell would receive next.
    pub fn read_leftover(&self) -> Vec<u8> {
        let slave = self.slave.as_raw_fd();
        let mut buffer = [0_u8; 4096];
        let mut pollfd = libc::pollfd {
            fd: slave,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pollfd, 1, 200) } <= 0 {
            return Vec::new();
        }
        let read = unsafe { libc::read(slave, buffer.as_mut_ptr().cast(), buffer.len()) };
        if read > 0 {
            buffer[..read as usize].to_vec()
        } else {
            Vec::new()
        }
    }

    /// Block until the terminal attributes return to the recorded baseline.
    pub fn wait_for_restored_terminal(&mut self, deadline: Duration) {
        let start = Instant::now();
        while start.elapsed() <= deadline {
            if self.terminal_flags() == self.baseline_flags {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the terminal was not restored within {deadline:?}");
    }

    /// The master's descriptor, or `None` once `Drop` has released it.
    fn master_fd(&self) -> Option<RawFd> {
        self.master.as_ref().map(|fd| fd.as_raw_fd())
    }

    /// Reap `child` within `limit`, draining the terminal the whole time, and
    /// report its status. `None` means it did not exit in time.
    ///
    /// Each iteration drains for at most [`DRAIN_SLICE`], so a slave that keeps
    /// writing cannot hold this loop inside the drain instead of reaching
    /// `try_wait` and the deadline above it.
    fn reap_draining(
        &self,
        child: &mut Child,
        output: &mut Vec<u8>,
        limit: Duration,
    ) -> Option<ExitStatus> {
        let deadline = Instant::now() + limit;
        loop {
            match self.master_fd() {
                Some(fd) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let _ = drain_slice(fd, output, remaining.min(DRAIN_SLICE));
                }
                // Nothing left to drain: the child's blocked write fails now, so
                // only the reap is still worth waiting for.
                None => std::thread::sleep(Duration::from_millis(20)),
            }
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(_) => return None,
            }
            if Instant::now() >= deadline {
                return None;
            }
        }
    }

    /// Poll until the prompt appears, returning everything read so far.
    pub fn wait_for_prompt(&mut self, deadline: Duration) -> io::Result<Vec<u8>> {
        self.wait_for_prompt_core(Some(deadline))
            .map(|(output, _)| output)
    }

    /// Wait until the prompt appears, using the prompt itself as the receipt
    /// that the child reached the interactive read rather than an absolute
    /// wall-clock bound. Returns the bytes read and how long the prompt took
    /// under the current host load, so the caller can scale a bound for the
    /// next step instead of failing on scheduling delay.
    pub fn wait_for_prompt_observed(&mut self) -> io::Result<(Vec<u8>, Duration)> {
        self.wait_for_prompt_core(None)
    }

    fn wait_for_prompt_core(
        &mut self,
        deadline: Option<Duration>,
    ) -> io::Result<(Vec<u8>, Duration)> {
        let start = Instant::now();
        let mut output = Vec::new();
        loop {
            if let Some(deadline) = deadline
                && start.elapsed() > deadline
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the expected prompt did not appear",
                ));
            }
            let Some(fd) = self.master_fd() else {
                return Err(io::Error::other("the pty master was closed"));
            };
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pollfd, 1, 50) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if pollfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let _ = read_some(fd, &mut output)?;
            }
            if output.windows(self.prompt.len()).any(|w| w == self.prompt) {
                return Ok((output, start.elapsed()));
            }
            if self.reap_if_exited()? {
                return Err(io::Error::other(format!(
                    "the child exited before the prompt: {:?}",
                    self.status
                )));
            }
        }
    }

    /// Read everything the terminal delivers within `deadline`, stopping early
    /// once `until` appears.
    ///
    /// Unlike [`Self::wait_for_prompt`] the bytes are returned **either way**, so
    /// a caller that accumulates output cannot lose text to a poll timeout.
    pub fn read_available(
        &mut self,
        deadline: Duration,
        until: Option<&[u8]>,
    ) -> io::Result<Vec<u8>> {
        let start = Instant::now();
        let mut output = Vec::new();
        while start.elapsed() <= deadline {
            let Some(fd) = self.master_fd() else {
                self.received.extend_from_slice(&output);
                return Ok(output);
            };
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pollfd, 1, 20) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if pollfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let _ = read_some(fd, &mut output)?;
            }
            if let Some(needle) = until
                && output.windows(needle.len()).any(|window| window == needle)
            {
                self.received.extend_from_slice(&output);
                return Ok(output);
            }
            if self.reap_if_exited()? {
                self.received.extend_from_slice(&output);
                return Ok(output);
            }
        }
        self.received.extend_from_slice(&output);
        Ok(output)
    }

    /// Everything the terminal has delivered so far.
    pub fn transcript(&self) -> String {
        String::from_utf8_lossy(&self.received).into_owned()
    }

    /// Wait until `needle` appears **after the previous wait's match**, reading as
    /// needed, and return the whole transcript.
    ///
    /// Every wait names a fresh boundary: a second wait for text the first one
    /// already matched would otherwise be satisfied by the first occurrence, and a
    /// test that then writes an answer would be answering a question the child has
    /// not asked yet. One wait, one occurrence.
    pub fn wait_for_text(&mut self, needle: &str, deadline: Duration) -> String {
        assert!(!needle.is_empty(), "an empty needle names no boundary");
        let start = Instant::now();
        loop {
            let text = self.transcript();
            let fresh = &self.received[self.consumed..];
            if let Some(found) = fresh
                .windows(needle.len())
                .position(|window| window == needle.as_bytes())
            {
                self.consumed += found + needle.len();
                return text;
            }
            if start.elapsed() > deadline {
                panic!("{needle:?} never appeared within {deadline:?}; output: {text}");
            }
            let _ = self.read_available(Duration::from_millis(100), None);
        }
    }

    /// Drive the child: wait for the prompt, perform `action`, then read until
    /// the child exits plus a short final drain. `deadline` bounds the whole
    /// interaction including reaping.
    pub fn drive(
        &mut self,
        action: &Action,
        deadline: Duration,
    ) -> io::Result<(ExitStatus, Vec<u8>)> {
        let start = Instant::now();
        let mut output = Vec::new();
        let mut prompt_seen = false;
        let mut acted = false;
        let mut payload_sent = 0usize;
        while self.child.is_some() {
            let Some(fd) = self.master_fd() else {
                return Err(io::Error::other("the pty master was closed"));
            };
            if start.elapsed() > deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "the child did not finish within {deadline:?}; output so far: {:?}",
                        String::from_utf8_lossy(&output)
                    ),
                ));
            }
            let mut events = libc::POLLIN;
            if prompt_seen && !acted && matches!(action, Action::Write(_)) {
                events |= libc::POLLOUT;
            }
            let mut pollfd = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pollfd, 1, 50) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if pollfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let _ = read_some(fd, &mut output)?;
            }
            if !prompt_seen && output.windows(self.prompt.len()).any(|w| w == self.prompt) {
                prompt_seen = true;
            }
            if prompt_seen && !acted {
                match action {
                    Action::Write(payload) => {
                        if pollfd.revents & libc::POLLOUT != 0 && payload_sent < payload.len() {
                            payload_sent += write_some(fd, &payload[payload_sent..])?;
                        }
                        if payload_sent >= payload.len() {
                            acted = true;
                        }
                    }
                    Action::Signal(signal) => {
                        if let Some(child) = self.child.as_ref() {
                            unsafe { libc::kill(child.id() as libc::pid_t, *signal) };
                        }
                        acted = true;
                    }
                }
            }
            self.reap_if_exited()?;
        }
        self.drain_after_exit(&mut output)?;
        let status = self.status.expect("a reaped child has a status");
        Ok((status, output))
    }

    /// Reap the child within `deadline`, draining output, and return its status.
    pub fn wait_for_exit(
        &mut self,
        output: &mut Vec<u8>,
        deadline: Duration,
    ) -> io::Result<ExitStatus> {
        let start = Instant::now();
        while self.child.is_some() {
            let Some(fd) = self.master_fd() else {
                return Err(io::Error::other("the pty master was closed"));
            };
            if start.elapsed() > deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "the child did not exit within {deadline:?}; output so far: {:?}",
                        String::from_utf8_lossy(output)
                    ),
                ));
            }
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pollfd, 1, 50) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if pollfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let _ = read_some(fd, output)?;
            }
            self.reap_if_exited()?;
        }
        self.drain_after_exit(output)?;
        Ok(self.status.expect("a reaped child has a status"))
    }

    /// Send the whole payload, retrying only while the master would block. The
    /// child is alive in every caller, so a short retry loop is enough.
    pub fn write_all(&self, payload: &[u8]) {
        let Some(fd) = self.master_fd() else {
            panic!("writing to a pty whose master was closed");
        };
        let mut sent = 0;
        while sent < payload.len() {
            match write_some(fd, &payload[sent..]) {
                Ok(0) => std::thread::sleep(Duration::from_millis(10)),
                Ok(written) => sent += written,
                Err(error) => panic!("writing to the pty: {error}"),
            }
        }
    }

    fn reap_if_exited(&mut self) -> io::Result<bool> {
        if let Some(child) = self.child.as_mut()
            && let Some(status) = child.try_wait()?
        {
            self.status = Some(status);
            self.child = None;
        }
        Ok(self.child.is_none())
    }

    fn drain_after_exit(&self, output: &mut Vec<u8>) -> io::Result<()> {
        let Some(fd) = self.master_fd() else {
            return Ok(());
        };
        let end = Instant::now() + Duration::from_millis(500);
        loop {
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pollfd, 1, 50) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready > 0 && !read_some(fd, output)? {
                return Ok(());
            }
            if Instant::now() >= end {
                return Ok(());
            }
        }
    }
}
