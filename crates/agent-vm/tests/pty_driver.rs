//! The pty driver's own safety property: a bounded wait, never a deadlock.
//!
//! A killed child that has filled the terminal's output buffer is blocked in
//! `write()` inside `exit()`, and `wait4` cannot return until that write finishes.
//! `Pty::drop` used to call `kill` then `wait` with nothing reading the master, and
//! two such children held this suite for two days. These rows state the two halves
//! of the fix: `wait_for_exit` reports a child that will not leave as a timed-out
//! wait **with its captured output**, and `Drop` still terminates.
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

/// Run `body` on its own thread and fail — rather than wait forever — if the
/// driver does not come back.
fn bounded<T: Send + 'static>(what: &str, body: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(body());
    });
    receiver.recv_timeout(GUARD).unwrap_or_else(|_| {
        panic!("{what} did not return within {GUARD:?}: the pty driver hung")
    })
}

#[test]
fn a_child_that_writes_past_the_buffer_and_never_exits_fails_the_wait() {
    let (kind, message, drop_took) = bounded(
        "the bounded wait and the drop that follows it",
        || {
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
        },
    );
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
