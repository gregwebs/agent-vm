//! The pty driver's own safety property: a bounded wait, never a deadlock.
//!
//! A killed child that has filled the terminal's output buffer is blocked in
//! `write()` inside `exit()`, and `wait4` cannot return until that write finishes.
//! `Pty::drop` used to call `kill` then `wait` with nothing reading the master, and
//! two such children held this suite for two days. These rows state the halves of
//! the fix: `wait_for_exit` reports a child that will not leave as a timed-out
//! wait **with its captured output**, `Drop` still terminates, and one drain call
//! is bounded by the clock rather than by how long a writer keeps the slave
//! writable — twice over, the slice around `poll` and the read loop inside it.
//!
//! Both bodies run on their own thread and the test watches it through a channel,
//! so a regression here fails this binary instead of hanging the suite. That is
//! the property under test, not an optional courtesy.

#![cfg(unix)]

use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[path = "support/pty.rs"]
mod pty;

use pty::Pty;

/// Well past any pty buffer (macOS keeps 1 KiB of it), from a shell builtin, so
/// the writing process is the child this driver owns and kills.
const FLOOD: &str = "i=0; while [ $i -lt 2000 ]; do printf \
     '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\n'; i=$((i+1)); done";

/// A needle from the flood, so an assertion can tell captured output from an
/// empty message.
const NEEDLE: &str = "0123456789abcdef";

/// How long the test waits for the driver's thread before calling it hung. Three
/// times every deadline the driver itself uses.
const GUARD: Duration = Duration::from_secs(30);

/// A child that fills the terminal and then waits, never exiting on its own.
fn flooding_and_waiting() -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", &format!("{FLOOD}; sleep 60")]);
    command
}

/// A child that fills the terminal and exits: the shape that used to deadlock
/// `Drop`, because the write it is blocked in happens on the way out.
fn flooding_and_exiting() -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", FLOOD]);
    command
}

/// A child that starts a descendant which keeps the terminal open and writes to it
/// every few milliseconds, then waits for that descendant.
///
/// The sleeps are the point: a writer this slow keeps the slave writable only
/// briefly, so the read loop returns to the drain between writes and the drain's
/// own clock is what ends it. A row that means "no drain follows the writer"
/// cannot use this fixture; see [`descendant_writing_without_pausing`].
///
/// The descendant stops when a write fails, so closing the master at the end of
/// `Drop` is what lets it exit.
const TRICKLE: &str =
    "/bin/sh -c 'while printf \"trickle-0123456789abcdef\\n\"; do sleep 0.01; done' & wait";

fn descendant_keeping_the_terminal_written() -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", TRICKLE]);
    command
}

/// Run `body` on its own thread and fail — rather than wait forever — if the
/// driver does not come back.
fn bounded<T: Send + 'static>(what: &str, body: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(body());
    });
    receiver
        .recv_timeout(GUARD)
        .unwrap_or_else(|_| panic!("{what} did not return within {GUARD:?}: the pty driver hung"))
}

#[test]
fn a_child_that_writes_past_the_buffer_and_never_exits_fails_the_wait() {
    let (kind, message, drop_took) =
        bounded("the bounded wait and the drop that follows it", || {
            let mut pty = Pty::spawn(&mut flooding_and_waiting(), b"").expect("spawn under a pty");
            let mut output = Vec::new();
            let error = pty
                .wait_for_exit(&mut output, Duration::from_millis(500))
                .expect_err("a child that never exits cannot be reaped");
            let kind = error.kind();
            let message = error.to_string();
            let start = Instant::now();
            drop(pty);
            (kind, message, start.elapsed())
        });
    assert_eq!(
        kind,
        std::io::ErrorKind::TimedOut,
        "the wait must report a deadline, not an I/O error: {message}"
    );
    assert!(
        message.contains(NEEDLE),
        "the failure must carry the captured output: {message}"
    );
    assert!(
        drop_took < Duration::from_secs(11),
        "the drop took {drop_took:?}: the kill-and-drain deadline did not bound it"
    );
}

/// The drain's own clock ends a drain, however long the writer keeps writing: the
/// trickle's pauses are what let the read loop return in the row below, so this row
/// is about the slice, not about a writer that never stops.
#[test]
fn the_drop_returns_when_a_trickling_writer_outlasts_the_slice() {
    let (transcript, took) = bounded(
        "the drop of a child whose descendant keeps writing to the terminal",
        || {
            let mut pty = Pty::spawn(&mut descendant_keeping_the_terminal_written(), b"")
                .expect("spawn under a pty");
            // Captured output first: the drop's report is built from this buffer.
            let transcript = pty.wait_for_text("trickle-0123456789abcdef", Duration::from_secs(10));
            let start = Instant::now();
            drop(pty);
            (transcript, start.elapsed())
        },
    );
    assert!(
        transcript.contains("trickle-0123456789abcdef"),
        "the driver captured the descendant's output: {transcript}"
    );
    assert!(
        took < Duration::from_secs(11),
        "the drop took {took:?}: the drain advanced only as fast as the writer and reached no \
         deadline"
    );
}

/// A writer that never pauses is what an unbounded read loop follows: every read is
/// answered, so the loop never returns to the caller that must observe its child and
/// its own deadline.
///
/// The descriptor is a pipe, not a pty, and the writer does not sleep: a blocking
/// pipe answers a read by *blocking* rather than with `EAGAIN`, so the loop stays
/// positive whatever the race between reader and writer. A pty cannot state this
/// property — measured, `yes` writing to a slave without pause still lets these
/// reads outpace it and reach `EAGAIN`, which is why the trickle row above can pass
/// with the inner bound absent and this one cannot.
#[test]
fn one_drain_call_returns_to_the_reaper_while_a_writer_never_pauses() {
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    let feeding = std::thread::spawn(move || {
        use std::io::Write as _;
        // Until the read end closes, which is when the drain has returned and
        // dropped it.
        while writer.write_all(b"x").is_ok() {}
    });
    let reader = std::os::fd::OwnedFd::from(reader);
    let (took, read) = bounded("one drain call's own slice", move || {
        use std::os::fd::AsRawFd as _;
        let mut output = Vec::new();
        let start = Instant::now();
        pty::drain_slice(reader.as_raw_fd(), &mut output, Duration::from_millis(50))
            .expect("draining a pipe");
        (start.elapsed(), output.len())
    });
    let _ = feeding.join();
    assert!(read > 0, "the drain read what the writer had queued");
    assert!(
        took < Duration::from_secs(5),
        "one drain call took {took:?}: it followed the writer's bytes instead of its own slice"
    );
}

#[test]
fn the_drop_reaps_a_child_that_is_blocked_writing_on_its_way_out() {
    let took = bounded("the drop of a flooding child", || {
        let pty = Pty::spawn(&mut flooding_and_exiting(), b"").expect("spawn under a pty");
        // Let the child fill the buffer and reach its exit, which is where the
        // old `kill`-then-`wait` deadlocked.
        std::thread::sleep(Duration::from_millis(500));
        let start = Instant::now();
        drop(pty);
        start.elapsed()
    });
    assert!(
        took < Duration::from_secs(11),
        "the drop took {took:?}: draining and the close deadline did not bound it"
    );
}
