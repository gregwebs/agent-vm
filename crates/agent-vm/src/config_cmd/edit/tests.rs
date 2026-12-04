//! What the editor's signal guard puts back, measured against this process's own
//! dispositions.
//!
//! `signal_hook` keeps its action installed after `unregister`, which swallows the
//! signal, so a guard that only unregistered would leave this process unable to die
//! to the interrupt it was watching — and `host_signals` refuses to install at all
//! after another registrant has been and gone. A child cannot see either fact
//! (it inherits `SIG_DFL` across `exec` whatever this process does), so the rows
//! here read the real dispositions back.
//!
//! The rows build the guard's captured state directly rather than calling
//! [`EditorSignals::install`]: a real registration would poison the registry for
//! `host_signals`'s own test in this binary, and the catching half is what the PTY
//! rows observe end to end (an interrupt that the editor survived still vetoes the
//! publication).

use super::EditorSignals;

/// The action installed for `signal` right now.
fn action_of(signal: libc::c_int) -> libc::sigaction {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: a null `act` only reads the disposition into `action`, a live local
    // of the type `sigaction` writes.
    let rc = unsafe { libc::sigaction(signal, std::ptr::null(), action.as_mut_ptr()) };
    assert_eq!(
        rc,
        0,
        "reading signal {signal}: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `sigaction` returned 0, so it initialized `action`.
    unsafe { action.assume_init() }
}

fn handler_of(signal: libc::c_int) -> libc::sighandler_t {
    action_of(signal).sa_sigaction
}

fn handlers() -> [libc::sighandler_t; 2] {
    [handler_of(libc::SIGINT), handler_of(libc::SIGQUIT)]
}

/// Install `disposition` for `signal`, returning the action it replaced.
fn replace(signal: libc::c_int, disposition: libc::sighandler_t) -> libc::sigaction {
    let before = action_of(signal);
    let mut wanted = unsafe { std::mem::MaybeUninit::<libc::sigaction>::zeroed().assume_init() };
    wanted.sa_sigaction = disposition;
    // SAFETY: `wanted` is a fully initialized action for this signal, and the old
    // one was captured a moment ago.
    let rc = unsafe { libc::sigaction(signal, &wanted, std::ptr::null_mut()) };
    assert_eq!(
        rc,
        0,
        "installing a disposition for {signal}: {}",
        std::io::Error::last_os_error()
    );
    before
}

/// A guard holding only captured actions, as `install` does after a registration
/// that failed part-way: the restore is what is under test, not the registration.
fn guard_of(previous: Vec<(libc::c_int, libc::sigaction)>) -> EditorSignals {
    EditorSignals {
        arrivals: Vec::new(),
        base: Vec::new(),
        registrations: Vec::new(),
        previous,
    }
}

/// `Drop` puts back both actions exactly as they were, so a finished session's
/// process can die to the interrupt the guard was watching.
#[test]
fn the_guard_restores_the_actions_it_captured() {
    // Dispositions are process-wide, so this row is serialized against the tests
    // that spawn children into them.
    let _serialized = crate::test_env::guard();
    let before = [
        replace(libc::SIGINT, libc::SIG_IGN),
        replace(libc::SIGQUIT, libc::SIG_IGN),
    ];
    assert_eq!(
        handlers(),
        [libc::SIG_IGN, libc::SIG_IGN],
        "the dispositions under test are installed"
    );
    drop(guard_of(vec![
        (libc::SIGINT, before[0]),
        (libc::SIGQUIT, before[1]),
    ]));
    assert_eq!(
        handlers(),
        [before[0].sa_sigaction, before[1].sa_sigaction],
        "both captured dispositions are back"
    );
}

/// A guard with one registration and two captured actions — the state a failure on
/// the second registration leaves — restores both, not just the one it registered.
#[test]
fn a_partial_installation_restores_what_it_had_captured() {
    let _serialized = crate::test_env::guard();
    let before = replace(libc::SIGQUIT, libc::SIG_IGN);
    assert_eq!(handler_of(libc::SIGQUIT), libc::SIG_IGN);
    drop(guard_of(vec![(libc::SIGQUIT, before)]));
    assert_eq!(
        handler_of(libc::SIGQUIT),
        before.sa_sigaction,
        "a captured action is restored even though nothing was registered"
    );
}

/// The three facts an approval can leave behind, each said as itself: a later
/// failure may name what this run recorded and may not invent one, and a receipt
/// that failed to print is carried rather than dropped.
#[test]
fn a_commit_is_reported_as_what_it_recorded() {
    assert_eq!(
        super::Commit::Nothing.recorded(),
        "no source was approved in this run",
        "a review that found nothing to approve records nothing"
    );
    assert_eq!(
        super::Commit::Recorded {
            count: 2,
            receipt: None
        }
        .recorded(),
        "2 source(s) were approved and recorded in this run"
    );
    let failed = super::Commit::Recorded {
        count: 1,
        receipt: Some(anyhow::anyhow!("stderr is gone")),
    };
    assert!(
        failed
            .recorded()
            .contains("the receipt could not be printed: stderr is gone"),
        "{}",
        failed.recorded()
    );
    assert!(
        failed
            .recorded()
            .contains("1 source(s) were approved and recorded"),
        "the approvals are on disk even though the receipt failed: {}",
        failed.recorded()
    );
    assert!(failed.receipt_failed(), "a failed receipt is a failure");
    assert!(!super::Commit::Nothing.receipt_failed());
}

/// The window, not a flag: an arrival is above the base of every attempt that has
/// not closed it yet, and closing one attempt opens the next at the counts it read
/// — so a delivery after a check is the next attempt's rather than nobody's.
#[test]
fn an_arrival_after_an_attempts_check_belongs_to_the_next_one() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let signals = EditorSignals {
        arrivals: vec![(libc::SIGINT, std::sync::Arc::clone(&count))],
        base: vec![std::cell::Cell::new(0)],
        registrations: Vec::new(),
        previous: Vec::new(),
    };
    assert_eq!(signals.pending(), None, "a fresh window has no arrival");
    count.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        signals.close_attempt(),
        Some(libc::SIGINT),
        "the arrival inside the window is this attempt's"
    );
    assert_eq!(
        signals.pending(),
        None,
        "closing it consumed nothing to erase"
    );
    count.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        signals.pending(),
        Some(libc::SIGINT),
        "an arrival after the check is the next attempt's, not erased"
    );
    assert_eq!(signals.close_attempt(), Some(libc::SIGINT));
    assert_eq!(signals.pending(), None);
}
