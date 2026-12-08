//! S1's test-only child-exec barrier: the protocol, and the exact property it
//! establishes (spec R25, ADR-0087 Decision 2).
//!
//! These tests drive a real `/bin/sh` child, never Docker. They prove the
//! *harness*: that a controller can synchronise between the child's `fchdir` to
//! the held directory and its `exec`, displace the lexical route in that window,
//! and observe a client that still runs in the held directory. S1's own evidence
//! — the real Docker CLI and buildx on Linux docker-ce and macOS Docker Desktop,
//! separately for probe and export, with the context sentinel baked into the
//! BuildKit result — is recorded by the run that uses this harness against that
//! client; no fake client stands in for it (C17 is regression-only).

use std::ffi::OsStr;

#[path = "support/child_exec_barrier.rs"]
mod child_exec_barrier;
mod support;

use child_exec_barrier::{ABORTED, ChildExecBarrier, HeldDir, displace, write_sentinel};

/// The held directory is the one the child runs in, and the exec happened after
/// the release: the program reads `A` through its working directory and `B`
/// through the displaced lexical route.
///
/// Both reads happen in the program the barrier execs, so `A` is reachable only
/// through the `fchdir` the barrier sits behind: if the `fchdir` had not run,
/// the first read would have failed, and if the exec had happened before the
/// release, the second read would have been `A` too.
#[test]
fn a_released_child_runs_in_the_held_directory_after_the_lexical_route_moves() {
    let base = support::project_tempdir();
    let route = base.path().join("context");
    let held = base.path().join("context.held");
    std::fs::create_dir(&route).unwrap();
    write_sentinel(&route, "A\n").unwrap();
    let out = base.path().join("child.stdout");

    let held_dir = HeldDir::open(&route).unwrap();
    let mut barrier = ChildExecBarrier::new().unwrap();
    let script = format!("cat ./sentinel; cat {}/sentinel", route.display());
    let mut child = barrier
        .spawn_held_after_fchdir(
            &[OsStr::new("/bin/sh"), OsStr::new("-c"), OsStr::new(&script)],
            &held_dir,
            Some(&out),
            None,
        )
        .unwrap();

    barrier.wait_ready().unwrap();
    assert_eq!(
        std::fs::read_to_string(route.join("sentinel")).unwrap(),
        "A\n",
        "nothing has moved yet: the barrier fired before the controller acted"
    );
    displace(&route, &held, "B\n").unwrap();
    barrier.release().unwrap();

    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0), "the child failed: {status:?}");
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "A\nB\n",
        "the working directory is the held descriptor's directory (A) and the exec \
         followed the displacement (B)"
    );
}

/// The control: a by-name read of the displaced route gets the replacement.
/// Without this, `A` above would prove nothing about which directory the child
/// was in.
#[test]
fn a_by_name_reopen_of_the_displaced_route_reads_the_replacement() {
    let base = support::project_tempdir();
    let route = base.path().join("context");
    let held = base.path().join("context.held");
    std::fs::create_dir(&route).unwrap();
    write_sentinel(&route, "A\n").unwrap();
    displace(&route, &held, "B\n").unwrap();

    assert_eq!(
        std::fs::read_to_string(route.join("sentinel")).unwrap(),
        "B\n"
    );
    assert_eq!(
        std::fs::read_to_string(held.join("sentinel")).unwrap(),
        "A\n"
    );
}

/// An aborted barrier never execs the client: the child exits with the abort
/// status and the program's side effect is absent.
#[test]
fn an_aborted_barrier_never_execs_the_client() {
    let base = support::project_tempdir();
    let route = base.path().join("context");
    std::fs::create_dir(&route).unwrap();
    write_sentinel(&route, "A\n").unwrap();
    let marker = base.path().join("executed");

    let held_dir = HeldDir::open(&route).unwrap();
    let mut barrier = ChildExecBarrier::new().unwrap();
    let script = format!("touch {}", marker.display());
    let mut child = barrier
        .spawn_held_after_fchdir(
            &[OsStr::new("/bin/sh"), OsStr::new("-c"), OsStr::new(&script)],
            &held_dir,
            None,
            None,
        )
        .unwrap();
    barrier.wait_ready().unwrap();
    barrier.abort().unwrap();

    let status = child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(126),
        "an aborted barrier exits before exec ({ABORTED})"
    );
    assert!(
        !marker.exists(),
        "the client was never exec'd, so its side effect never happened"
    );
}

/// A client that cannot be exec'd reports its own status; the barrier does not
/// turn it into a parent-side failure or a hang.
#[test]
fn a_client_that_cannot_be_exec_d_reports_its_status() {
    let base = support::project_tempdir();
    let route = base.path().join("context");
    std::fs::create_dir(&route).unwrap();
    write_sentinel(&route, "A\n").unwrap();

    let held_dir = HeldDir::open(&route).unwrap();
    let mut barrier = ChildExecBarrier::new().unwrap();
    let mut child = barrier
        .spawn_held_after_fchdir(&[OsStr::new("/nonexistent/client")], &held_dir, None, None)
        .unwrap();
    // The barrier still fires: entering the held directory succeeded, and only
    // the exec of the named program fails.
    barrier.wait_ready().unwrap();
    barrier.release().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(127), "exec failure exits 127");
}
