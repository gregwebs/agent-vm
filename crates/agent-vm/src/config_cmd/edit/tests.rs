//! The editor's signal guard, measured against this process's own dispositions.
//!
//! `signal_hook` keeps its action installed after `unregister`, which swallows the
//! signal, so a guard that only unregistered would leave this process unable to die
//! to the interrupt it was watching. These rows read the dispositions back instead
//! of inferring restoration from a child: a child gets `SIG_DFL` across `exec`
//! either way, so a spawned process cannot see this at all.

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

/// The guard catches both signals while it is armed and puts back the exact actions
/// it found when it goes.
#[test]
fn the_guard_catches_both_signals_and_restores_them() {
    // Dispositions are process-wide, so this row is serialized against the tests
    // that spawn children into them.
    let _serialized = crate::test_env::guard();
    let before = handlers();
    {
        let guard = EditorSignals::install().expect("installing the editor's signal guard");
        assert_ne!(
            handlers(),
            before,
            "both signals are caught while the guard is armed"
        );
        drop(guard);
    }
    assert_eq!(
        handlers(),
        before,
        "both dispositions are back to what the process had before the guard"
    );
}

/// `install` captures each previous action before it registers that signal, so a
/// registration that fails part-way still restores every captured action through
/// `Drop`. This builds that state directly — nothing registered, both captured —
/// because a `signal_hook` registration failure cannot be injected.
#[test]
fn a_partial_installation_restores_what_it_had_captured() {
    let _serialized = crate::test_env::guard();
    let before = replace(libc::SIGQUIT, libc::SIG_IGN);
    assert_eq!(
        handler_of(libc::SIGQUIT),
        libc::SIG_IGN,
        "the disposition under test is installed"
    );
    {
        let guard = EditorSignals {
            flags: Vec::new(),
            registrations: Vec::new(),
            previous: vec![(libc::SIGQUIT, before)],
        };
        drop(guard);
    }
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
        "{:?}",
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
