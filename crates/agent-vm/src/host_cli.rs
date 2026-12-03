//! Bounded host CLI children: one environment allow-list, one process-group
//! kill and one reap ceiling, shared by OAuth rotation
//! (`oauth_refresh`) and the macOS keychain reader
//! ([`crate::host_credential`], #492).
//!
//! The program is resolved on `PATH` rather than as an absolute path because
//! that is also the tests' seam — a fake binary earlier on `PATH` stands in for
//! `claude`, `codex` and `security`. It adds no authority: whoever can shadow
//! `PATH` can already edit the host credential file directly.
//!
//! **Every** return after a successful spawn goes through [`finalize`]: the
//! child's process group is killed, the child is reaped, and both collectors get
//! a bounded chance to finish. That is not only about the timeout path — a
//! non-zero exit, a wait error and a *successful* exit whose descendants still
//! hold a pipe all used to return without it, leaking one process group (and a
//! blocked collector thread) per lookup, and the OAuth hook retries lookups.
//!
//! The `timeout` these functions take is a **polling budget**: it is checked only
//! while the child has not exited, so a child that answers late but answers is
//! still a success, and the cleanup after it is bounded by [`REAP_CEILING`] plus
//! [`STDERR_GRACE`] rather than by the budget.

use std::{
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use crate::secret_bytes::{SecretBytes, checked_read_limit};

pub(crate) const POLL_OVERSHOOT: Duration = Duration::from_millis(50);
/// How long a killed child gets to be reaped before the deadline is declared
/// spent anyway.
pub(crate) const REAP_CEILING: Duration = Duration::from_secs(2);
/// How long to wait for a collector thread to finish once the child has exited.
pub(crate) const STDERR_GRACE: Duration = Duration::from_millis(100);

/// Everything a host CLI child may inherit. Cleared first: a vendor CLI does
/// not need agent-vm's own environment, and a credential must never reach it
/// by accident.
const ENV_ALLOW_LIST: [&str; 17] = [
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Why a bounded child produced nothing usable. Never carries child output:
/// stderr is drained unread and stdout is returned only on success.
#[derive(Debug)]
pub(crate) enum Failure {
    Spawn(std::io::ErrorKind),
    /// A non-zero exit, or a signal death (`None`) — including the child we can
    /// no longer wait on, which nothing distinguishes from one killed by a
    /// signal.
    ///
    /// Only the macOS keychain reader classifies the status (its 44 means "no
    /// such item", which is not a failure). The field stays a field rather than
    /// being dropped so that the `Some(44)`/`None` distinction remains visible
    /// in a `Debug` line on every target, so it is expected to be unread on a
    /// build with no reader — the Linux CI leg, where a plain `dead_code` would
    /// fail `-D warnings`.
    Exit(
        #[cfg_attr(
            not(any(target_os = "macos", test)),
            expect(
                dead_code,
                reason = "the exit status is classified only by the macOS keychain reader"
            )
        )]
        Option<i32>,
    ),
    TimedOut,
    Oversized,
    /// A capture that produced no usable bytes: a descendant still held the
    /// pipe at the deadline, the reserve or cap arithmetic failed, or the read
    /// itself failed before the sentinel.
    StdoutUnavailable,
}

pub(crate) fn run_discarding_stdout(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
) -> Result<(), Failure> {
    run_bounded(program, args, cwd, timeout, None).map(drop)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn run_capturing_stdout(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
    max_bytes: u64,
) -> Result<SecretBytes, Failure> {
    run_bounded(program, args, cwd, timeout, Some(max_bytes))
}

fn run_bounded(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
    stdout_cap: Option<u64>,
) -> Result<SecretBytes, Failure> {
    run_bounded_core(
        program,
        args,
        cwd,
        timeout,
        stdout_cap,
        collect_capped,
        peek_exit,
    )
}

/// Has the direct child exited, **without reaping it**?
///
/// [`Child::try_wait`] is the obvious primitive and it reaps. Reaping frees the
/// pid, and that pid is also the child's process-group id, so between that reap
/// and [`kill_group`]'s `kill(-pid)` the number could be recycled: the kill would
/// then either miss the descendants (`ESRCH`, which the old code read as "the
/// group is already gone") or, worse, signal an unrelated new group. `waitid`
/// with `WNOWAIT` peeks at the zombie instead — the pid stays allocated, and with
/// it the group id — so the kill happens while the number is still ours and the
/// reap comes after it. That ordering is the whole point of this function.
fn peek_exit(child: &mut Child) -> std::io::Result<Option<std::process::ExitStatus>> {
    use std::os::unix::process::ExitStatusExt as _;

    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            child.id() as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let (pid, status, code) = unsafe { waitid_ended(&info) };
    if pid == 0 {
        return Ok(None);
    }
    // `waitid` reports how the child ended in two parts; `ExitStatus` takes the
    // `waitpid` status word, which packs them the POSIX way: the exit code in
    // the high byte, or the signal plus a core-dump flag in the low one.
    let raw = match code {
        libc::CLD_EXITED => status << 8,
        libc::CLD_DUMPED => status | 0x80,
        _ => status & 0x7f,
    };
    Ok(Some(std::process::ExitStatus::from_raw(raw)))
}

/// `siginfo_t`'s wait-related fields: the child, its status and how it ended.
/// Linux reaches them through accessors rather than fields because the kernel
/// struct is a union; the BSD-shaped targets name them directly.
///
/// # Safety
/// `info` must have been filled by a successful `waitid` call.
#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe fn waitid_ended(info: &libc::siginfo_t) -> (libc::pid_t, libc::c_int, libc::c_int) {
    unsafe { (info.si_pid(), info.si_status(), info.si_code) }
}

/// See the Linux variant of [`waitid_ended`].
///
/// # Safety
/// `info` must have been filled by a successful `waitid` call.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
unsafe fn waitid_ended(info: &libc::siginfo_t) -> (libc::pid_t, libc::c_int, libc::c_int) {
    (info.si_pid, info.si_status, info.si_code)
}

/// [`run_bounded`] with its wait primitive injectable, because an OS wait error
/// cannot be manufactured reliably from a test and that path still has to clean
/// up. Test-only: production always passes [`peek_exit`].
#[cfg(test)]
fn run_bounded_with<W>(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
    stdout_cap: Option<u64>,
    wait: W,
) -> Result<SecretBytes, Failure>
where
    W: FnMut(&mut Child) -> std::io::Result<Option<std::process::ExitStatus>>,
{
    run_bounded_core(
        program,
        args,
        cwd,
        timeout,
        stdout_cap,
        collect_capped,
        wait,
    )
}

/// The one supervisor body. `collect` is the stdout-collector starter, so a test
/// can drive the real worker with an injected reader, reserve or observation
/// without a second supervisor.
fn run_bounded_core<W, C>(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
    stdout_cap: Option<u64>,
    collect: C,
    mut wait: W,
) -> Result<SecretBytes, Failure>
where
    W: FnMut(&mut Child) -> std::io::Result<Option<std::process::ExitStatus>>,
    C: FnOnce(std::process::ChildStdout, u64) -> mpsc::Receiver<Result<SecretBytes, Failure>>,
{
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    if stdout_cap.is_some() {
        command.stdout(Stdio::piped());
    } else {
        command.stdout(Stdio::null());
    }
    for name in ENV_ALLOW_LIST {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        // Its own process group, so the kill below reaches grandchildren that
        // inherited the pipes; a plain `Child::kill` would orphan them.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }
    let mut child = command
        .spawn()
        .map_err(|error| Failure::Spawn(error.kind()))?;
    let pid = child.id() as libc::pid_t;
    let stderr = child.stderr.take().expect("stderr is always piped");
    let (drained, drain) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::BufReader::new(stderr), &mut std::io::sink());
        let _ = drained.send(());
    });
    let stdout = match (child.stdout.take(), stdout_cap) {
        (Some(stdout), Some(cap)) => Some(collect(stdout, cap)),
        _ => None,
    };
    let start = Instant::now();
    let outcome = loop {
        match wait(&mut child) {
            Ok(Some(status)) if !status.success() => break Err(Failure::Exit(status.code())),
            Ok(Some(_)) => {
                // A successful exit says nothing about the collectors: a
                // descendant can still hold either pipe, and then the child's
                // own success must not be reported as a healthy run.
                break match stdout.as_ref() {
                    None => Ok(SecretBytes::default()),
                    Some(received) => received
                        .recv_timeout(STDERR_GRACE)
                        .unwrap_or(Err(Failure::StdoutUnavailable)),
                };
            }
            Ok(None) if start.elapsed() >= timeout => break Err(Failure::TimedOut),
            Ok(None) => std::thread::sleep(POLL_OVERSHOOT),
            Err(_) => break Err(Failure::Exit(None)),
        }
    };
    // Every post-spawn return goes through here. Before this was centralised, a
    // non-zero exit, a wait error and a success whose descendants still held a
    // pipe all returned without touching the group: one leaked process group
    // (and a blocked collector thread) per lookup, which the hook repeated for
    // every rotation attempt. `wait` never reaps, so nothing has released the pid
    // by the time the kill runs.
    finalize(pid, &mut child, stdout.as_ref(), &drain);
    outcome
}

/// Kill anything left in the child's process group, *then* reap the direct child,
/// and give both collectors their bounded chance to finish.
///
/// The kill is unconditional, including after a clean exit: the direct child has
/// exited in every case this runs, so anything still in its group is a
/// descendant that inherited a pipe — the only reason to keep one alive would be
/// to read from it, and nothing here does. Both collectors then end at EOF
/// because the group is gone; the waits are still bounded so a pipe nobody owns
/// cannot hang the caller.
///
/// The kill must precede the reap (see [`peek_exit`]): up to this call the direct
/// child is an unreaped zombie, which is what keeps its pid — and the process
/// group id that is that pid — from being recycled under `kill(-pid)`.
fn finalize(
    pid: libc::pid_t,
    child: &mut Child,
    stdout: Option<&mpsc::Receiver<Result<SecretBytes, Failure>>>,
    stderr_drained: &mpsc::Receiver<()>,
) {
    kill_group(pid, child);
    let _ = stderr_drained.recv_timeout(STDERR_GRACE);
    if let Some(received) = stdout {
        let _ = received.recv_timeout(STDERR_GRACE);
    }
}

/// Collect at most `cap` bytes plus one: the extra byte is what proves the cap
/// was exceeded, and draining the rest keeps a chatty child from blocking on a
/// full pipe until the deadline kills it.
///
/// The drain reuses the owner's storage (`truncate(0)` then read again), so a
/// tail never needs a second buffer, and a tail error still reports the known
/// oversize rather than hiding it. Before the sentinel, though, a hard read
/// error closes the pipe: draining it into unguarded scratch would only keep the
/// child alive to change its exit status, which the supervisor already treats as
/// the observed outcome.
fn read_capped(mut stdout: impl Read, bytes: &mut SecretBytes) -> Result<(), Failure> {
    bytes
        .read_from(&mut stdout)
        .map_err(|_| Failure::StdoutUnavailable)?;
    if !bytes.is_full() {
        return Ok(());
    }
    while bytes.is_full() {
        bytes.truncate(0);
        if bytes.read_from(&mut stdout).is_err() {
            break;
        }
    }
    Err(Failure::Oversized)
}

/// The production collection start: one worker, one owner, one result.
fn collect_capped(
    stdout: std::process::ChildStdout,
    cap: u64,
) -> mpsc::Receiver<Result<SecretBytes, Failure>> {
    capture_from(
        stdout,
        cap,
        SecretBytes::try_with_limit,
        #[cfg(test)]
        None,
    )
}

/// Start the collector worker.
///
/// `reserve` is the allocation strategy (production: [`SecretBytes::try_with_limit`])
/// and, in a test build, `tap` observes this worker's own allocation. The worker
/// closes stdout and drops any failed owner *before* it sends, so a received
/// `Err` is proof its local guard is gone. A received `Ok` transfers the owner,
/// whose lifetime then belongs to the caller — this function claims nothing
/// about it.
fn capture_from(
    stdout: impl Read + Send + 'static,
    cap: u64,
    reserve: impl FnOnce(usize) -> std::io::Result<SecretBytes> + Send + 'static,
    #[cfg(test)] mut tap: Option<WorkerTap>,
) -> mpsc::Receiver<Result<SecretBytes, Failure>> {
    let (sent, received) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let outcome = cap_and_read(
            stdout,
            cap,
            reserve,
            #[cfg(test)]
            tap.as_mut(),
        );
        // Any undeliverable result is dropped here, dropping (and wiping) the
        // owner the caller will never see.
        drop(sent.send(outcome));
        #[cfg(test)]
        if let Some(tap) = tap.as_ref()
            && let Some(done) = tap.done.as_ref()
        {
            let _ = done.send(());
        }
    });
    received
}

fn cap_and_read(
    stdout: impl Read,
    cap: u64,
    reserve: impl FnOnce(usize) -> std::io::Result<SecretBytes>,
    #[cfg(test)] mut tap: Option<&mut WorkerTap>,
) -> Result<SecretBytes, Failure> {
    let limit = checked_read_limit(cap).map_err(|_| Failure::StdoutUnavailable)?;
    let mut bytes = reserve(limit).map_err(|_| Failure::StdoutUnavailable)?;
    #[cfg(test)]
    if let Some(tap) = tap.as_deref_mut() {
        tap.armed(&mut bytes);
    }
    let outcome = read_capped(stdout, &mut bytes);
    #[cfg(test)]
    if let Some(tap) = tap.as_deref() {
        tap.snapshot(&bytes);
    }
    outcome?;
    Ok(bytes)
}

/// Test-only observation of the real collector worker (#809 §8.2).
///
/// The worker arms the owner's own wipe probe after `reserve`, records the
/// initialised storage just before the outcome drops or transfers it, and
/// signals completion only after the send was attempted — so a test can tell a
/// caller's return apart from the worker actually finishing and wiping.
#[cfg(test)]
#[derive(Default)]
struct WorkerTap {
    wipe: Option<mpsc::Sender<mpsc::Receiver<bool>>>,
    snapshot: Option<mpsc::Sender<Vec<u8>>>,
    done: Option<mpsc::Sender<()>>,
}

#[cfg(test)]
impl WorkerTap {
    fn armed(&mut self, owner: &mut SecretBytes) {
        if let Some(send) = self.wipe.as_ref() {
            let _ = send.send(owner.watch_wipe());
        }
    }

    fn snapshot(&self, owner: &SecretBytes) {
        if let Some(send) = self.snapshot.as_ref() {
            let _ = send.send(owner.initialized_bytes().to_vec());
        }
    }
}

fn kill_group(pid: libc::pid_t, child: &mut Child) {
    unsafe {
        if libc::kill(-pid, libc::SIGKILL) == -1
            && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        {
            let _ = child.kill();
        }
    }
    let reap_start = Instant::now();
    while matches!(child.try_wait(), Ok(None)) && reap_start.elapsed() < REAP_CEILING {
        std::thread::sleep(POLL_OVERSHOOT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::secret_bytes::assert_wipes_on_drop;

    fn write_executable_script(path: &Path, body: &str) {
        crate::test_fixtures::write_executable(path, body);
    }

    /// Sleep until a descendant that touches its marker one second after spawn
    /// would have done so, plus slack for the write itself. Marker-based death
    /// checks are only meaningful after the scheduled write time.
    fn wait_past_the_scheduled_marker(since: Instant) {
        std::thread::sleep(
            Duration::from_secs(2)
                .saturating_sub(since.elapsed())
                .saturating_add(Duration::from_millis(500)),
        );
    }

    #[test]
    fn capture_returns_stdout_and_never_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("chatty");
        write_executable_script(
            &script,
            "#!/bin/sh\nprintf 'STDOUT-PAYLOAD'\nprintf 'STDERR-CANARY' >&2\n",
        );
        let bytes = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(bytes.as_bytes()).unwrap(),
            "STDOUT-PAYLOAD"
        );
    }

    #[test]
    fn capture_over_the_cap_is_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("flood");
        write_executable_script(
            &script,
            "#!/bin/sh\nprintf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n",
        );
        let failure = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            16,
        )
        .unwrap_err();
        assert!(matches!(failure, Failure::Oversized), "{failure:?}");
    }

    #[test]
    fn capture_kills_the_group_on_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("slow");
        // The grandchild holds the stdout pipe, which is the case a
        // parent-only kill would leak.
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\n(sleep 1; touch '{}') &\nsleep 30\n",
                marker.display()
            ),
        );
        let start = Instant::now();
        let failure = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_millis(200),
            64,
        )
        .unwrap_err();
        let elapsed = start.elapsed();
        assert!(matches!(failure, Failure::TimedOut), "{failure:?}");
        assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
        std::thread::sleep(
            Duration::from_secs(1).saturating_sub(elapsed) + Duration::from_millis(500),
        );
        assert!(
            !marker.exists(),
            "the whole process group must die with the deadline"
        );
    }

    /// A direct child that exits at once while a descendant keeps the pipe open
    /// never completes the collector. That is `StdoutUnavailable`, and the
    /// descendant must be dead afterwards — an elapsed-time assertion cannot
    /// prove it, so the descendant touches a marker instead.
    #[test]
    fn a_descendant_holding_stdout_after_exit_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("forks");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\n(sleep 1; touch '{}') &\nexit 0\n",
                marker.display()
            ),
        );
        let failure = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap_err();
        assert!(matches!(failure, Failure::StdoutUnavailable), "{failure:?}");
        std::thread::sleep(Duration::from_secs(2));
        assert!(
            !marker.exists(),
            "the descendant holding stdout must be killed"
        );
    }

    #[test]
    fn capture_failure_debug_never_contains_child_output() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("failing");
        write_executable_script(&script, "#!/bin/sh\necho 'SECRET-STDERR' >&2\nexit 1\n");
        let failure = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap_err();
        assert!(matches!(failure, Failure::Exit(Some(1))), "{failure:?}");
        assert!(!format!("{failure:?}").contains("SECRET-STDERR"));
    }

    /// A missing program is a spawn failure, before any group exists.
    #[test]
    fn a_missing_program_is_spawn_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let failure = run_capturing_stdout(
            dir.path().join("absent").to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap_err();
        assert!(
            matches!(failure, Failure::Spawn(std::io::ErrorKind::NotFound)),
            "{failure:?}"
        );
    }

    /// F01: a non-zero exit used to return before the group was touched, so the
    /// descendant outlived the lookup. The status is still reported, output-free.
    #[test]
    fn a_nonzero_exit_still_kills_the_descendants() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("failing");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\n(sleep 1; touch '{}') &\nexit 1\n",
                marker.display()
            ),
        );
        let start = Instant::now();
        let failure = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap_err();
        assert!(matches!(failure, Failure::Exit(Some(1))), "{failure:?}");
        wait_past_the_scheduled_marker(start);
        assert!(
            !marker.exists(),
            "a non-zero exit must still reap the group"
        );
    }

    /// F01: the exit-44 lookup is retried with a bare query, doubling the leak
    /// the non-zero exit used to cause. Both attempts must leave nothing behind.
    #[test]
    fn the_account_then_bare_retry_leaves_no_survivor_either_time() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("miss");
        // One script, two invocations with a marker name each: that is the
        // reader's account-qualified query followed by its bare retry.
        write_executable_script(
            &script,
            "#!/bin/sh\ntouch \"$1\"\n(sleep 1; touch \"$1.descendant\") &\nexit 44\n",
        );
        let first = dir.path().join("first-attempt");
        let second = dir.path().join("second-attempt");
        let start = Instant::now();
        for marker in [&first, &second] {
            let failure = run_capturing_stdout(
                script.to_str().unwrap(),
                &[marker.to_str().unwrap()],
                dir.path(),
                Duration::from_secs(5),
                64,
            )
            .unwrap_err();
            assert!(matches!(failure, Failure::Exit(Some(44))), "{failure:?}");
        }
        wait_past_the_scheduled_marker(start);
        assert!(first.exists() && second.exists(), "both attempts ran");
        assert!(
            !dir.path().join("first-attempt.descendant").exists()
                && !dir.path().join("second-attempt.descendant").exists(),
            "each attempt must reap its own group"
        );
    }

    /// F01, the case A's probe demonstrated: the descendant inherits only
    /// stderr, the parent exits 0, and the success was reported while the
    /// descendant survived. It must die; the result stays a success.
    #[test]
    fn a_descendant_holding_only_stderr_after_a_successful_exit_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("stderr-only");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf 'PAYLOAD'\n( exec 1>/dev/null; sleep 1; touch '{}' ) &\nexit 0\n",
                marker.display()
            ),
        );
        let start = Instant::now();
        let bytes = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        assert_eq!(std::str::from_utf8(bytes.as_bytes()).unwrap(), "PAYLOAD");
        wait_past_the_scheduled_marker(start);
        assert!(
            !marker.exists(),
            "a stalled stderr drain must not be ignored just because stdout arrived"
        );
    }

    /// F01: a descendant that closes both collected pipes before lingering is
    /// invisible to both collectors, so only the group cleanup can kill it.
    #[test]
    fn a_descendant_that_closed_both_pipes_before_lingering_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("closed-pipes");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf 'PAYLOAD'\n( exec 1>/dev/null 2>/dev/null; sleep 1; touch '{}' ) &\nexit 0\n",
                marker.display()
            ),
        );
        let start = Instant::now();
        let bytes = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        assert_eq!(std::str::from_utf8(bytes.as_bytes()).unwrap(), "PAYLOAD");
        wait_past_the_scheduled_marker(start);
        assert!(
            !marker.exists(),
            "a descendant the collectors cannot see must still be killed"
        );
    }

    /// F01: the discarding path is the one OAuth rotation uses, and it used to
    /// return on success without touching the group either.
    #[test]
    fn discard_mode_kills_a_descendant_holding_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("discard");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\n( exec 1>/dev/null; sleep 1; touch '{}' ) &\nexit 0\n",
                marker.display()
            ),
        );
        let start = Instant::now();
        run_discarding_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
        )
        .unwrap();
        wait_past_the_scheduled_marker(start);
        assert!(!marker.exists(), "discard mode must reap its group too");
    }

    /// F01: a wait error is the one path no test can reach through the OS, so it
    /// is driven through the private seam. It must still kill the group.
    #[test]
    fn a_wait_error_still_finalizes_the_group() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("unwaitable");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\n(sleep 1; touch '{}') &\nsleep 30\n",
                marker.display()
            ),
        );
        let start = Instant::now();
        let failure = run_bounded_with(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            Some(64),
            |_child: &mut Child| Err(std::io::Error::other("injected wait error")),
        )
        .unwrap_err();
        assert!(matches!(failure, Failure::Exit(None)), "{failure:?}");
        wait_past_the_scheduled_marker(start);
        assert!(!marker.exists(), "a wait error must still kill the group");
    }

    /// N7: the peel must not reap. An unreaped zombie still holds its pid, and
    /// that pid is the process-group id the kill targets, so nothing can recycle
    /// the number between the exit check and the group kill. A reaping peek (the
    /// previous `Child::try_wait`) fails this: the raw `waitpid` below would
    /// answer `ECHILD` instead of the pid.
    #[test]
    fn peeking_at_the_exit_leaves_the_child_unreaped() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("quick");
        write_executable_script(&script, "#!/bin/sh\nexit 7\n");
        let mut child = Command::new(script.to_str().unwrap())
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let status = loop {
            match peek_exit(&mut child).unwrap() {
                Some(status) => break status,
                None => std::thread::sleep(POLL_OVERSHOOT),
            }
        };
        assert_eq!(status.code(), Some(7));
        let mut raw: libc::c_int = 0;
        let reaped = unsafe { libc::waitpid(pid, &mut raw, libc::WNOHANG) };
        assert_eq!(reaped, pid, "the peek must leave the zombie in place");
    }

    /// The signal half of the `waitid` → `ExitStatus` translation: a child that
    /// died of a signal has no exit code, so it must not be reported as one.
    #[test]
    fn a_signalled_child_has_no_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("signalled");
        write_executable_script(&script, "#!/bin/sh\nkill -9 $$\n");
        let mut child = Command::new(script.to_str().unwrap())
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let status = loop {
            match peek_exit(&mut child).unwrap() {
                Some(status) => break status,
                None => std::thread::sleep(POLL_OVERSHOOT),
            }
        };
        assert!(!status.success());
        assert_eq!(status.code(), None);
        let _ = child.wait();
    }
    // ── #809: capped capture into a wiping owner ──────────────────

    /// A scripted reader: each chunk is delivered (possibly in several reads),
    /// an `Err` kind is a hard read failure, the end of the script is EOF.
    struct Script {
        chunks: std::collections::VecDeque<Result<Vec<u8>, std::io::ErrorKind>>,
    }

    impl Script {
        fn new(chunks: Vec<Result<Vec<u8>, std::io::ErrorKind>>) -> Self {
            Self {
                chunks: chunks.into(),
            }
        }
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.chunks.pop_front() {
                None => Ok(0),
                Some(Ok(chunk)) => {
                    let delivered = chunk.len().min(buf.len());
                    buf[..delivered].copy_from_slice(&chunk[..delivered]);
                    if delivered < chunk.len() {
                        self.chunks.push_front(Ok(chunk[delivered..].to_vec()));
                    }
                    Ok(delivered)
                }
                Some(Err(kind)) => Err(std::io::Error::from(kind)),
            }
        }
    }

    /// One run of the real worker: its channel result, the initialised storage it
    /// snapshotted, its wipe observation, and its completion signal.
    struct WorkerRun {
        result: Result<SecretBytes, Failure>,
        snapshot: Option<Vec<u8>>,
        wipe: Option<mpsc::Receiver<bool>>,
        done: bool,
    }

    fn drive_worker(
        cap: u64,
        chunks: Vec<Result<Vec<u8>, std::io::ErrorKind>>,
        reserve: Option<fn(usize) -> std::io::Result<SecretBytes>>,
    ) -> WorkerRun {
        let (wipe_send, wipe_recv) = mpsc::channel();
        let (snapshot_send, snapshot_recv) = mpsc::channel();
        let (done_send, done_recv) = mpsc::channel();
        let received = capture_from(
            Script::new(chunks),
            cap,
            reserve.unwrap_or(SecretBytes::try_with_limit),
            Some(WorkerTap {
                wipe: Some(wipe_send),
                snapshot: Some(snapshot_send),
                done: Some(done_send),
            }),
        );
        let result = received
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker answers");
        let done = done_recv.recv_timeout(Duration::from_secs(5)).is_ok();
        WorkerRun {
            result,
            snapshot: snapshot_recv.try_recv().ok(),
            wipe: wipe_recv.try_recv().ok(),
            done,
        }
    }

    fn wait_until(path: &Path, timeout: Duration) -> bool {
        let start = Instant::now();
        while !path.exists() {
            if start.elapsed() >= timeout {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    fn wiped(receiver: Option<mpsc::Receiver<bool>>) -> bool {
        receiver.and_then(|receiver| receiver.recv_timeout(Duration::from_secs(5)).ok())
            == Some(true)
    }

    /// The returned stdout owner is a `ZeroizeOnDrop`, holds exactly the stdout
    /// bytes, and wipes them.
    #[test]
    fn captured_stdout_wipes_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("payload");
        write_executable_script(
            &script,
            "#!/bin/sh\nprintf 'STDOUT-PAYLOAD'\nprintf 'STDERR-CANARY' >&2\n",
        );
        let mut bytes = run_capturing_stdout(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            64,
        )
        .unwrap();
        assert_eq!(bytes.as_bytes(), b"STDOUT-PAYLOAD");
        assert_wipes_on_drop(&bytes);
        let wipe = bytes.watch_wipe();
        drop(bytes);
        assert_eq!(wipe.try_recv(), Ok(true));
    }

    /// The tap's channel carries the owner's own wipe receiver.
    fn await_wiped(receiver: mpsc::Receiver<mpsc::Receiver<bool>>) -> bool {
        receiver
            .recv_timeout(Duration::from_secs(5))
            .ok()
            .and_then(|inner| inner.recv_timeout(Duration::from_secs(5)).ok())
            == Some(true)
    }

    /// The worker's own rows: exact bytes on success, the exact failure variants,
    /// and this allocation's wipe — including bytes past the logical length on the
    /// drain rows.
    #[test]
    fn capped_worker_outcomes_and_wipes() {
        // Faultless: the exact bytes, the tail beyond `used` still zeroed, and a
        // wipe once the transferred owner is dropped.
        let run = drive_worker(16, vec![Ok(b"PAYLOAD".to_vec())], None);
        assert!(run.done);
        assert_eq!(
            *run.snapshot.as_ref().unwrap(),
            b"PAYLOAD"
                .as_slice()
                .iter()
                .copied()
                .chain(std::iter::repeat_n(0, 10))
                .collect::<Vec<u8>>()
        );
        let Ok(owner) = run.result else {
            panic!("a faultless capture succeeds")
        };
        assert_eq!(owner.as_bytes(), b"PAYLOAD");
        let wipe = run.wipe.unwrap();
        drop(owner);
        assert_eq!(wipe.recv_timeout(Duration::from_secs(5)), Ok(true));

        // Exactly cap, then EOF: a success, not the sentinel.
        let run = drive_worker(4, vec![Ok(b"ABCD".to_vec())], None);
        let Ok(owner) = run.result else {
            panic!("an exactly-cap stream is not oversized")
        };
        assert_eq!(owner.as_bytes(), b"ABCD");

        // A hard error before the sentinel: the exact variant, the marked prefix
        // in the same allocation, and a wipe of it.
        let run = drive_worker(
            16,
            vec![Ok(b"MARKER-809".to_vec()), Err(std::io::ErrorKind::Other)],
            None,
        );
        assert!(matches!(run.result, Err(Failure::StdoutUnavailable)));
        assert_eq!(&run.snapshot.as_ref().unwrap()[..10], b"MARKER-809");
        assert!(wiped(run.wipe));

        // Sentinel then a shorter tail: oversize, and the snapshot shows the
        // shorter tail overwrote the prefix while the untouched suffix is still
        // the previous stream's bytes — one owner, one allocation, wiped on drop.
        let run = drive_worker(4, vec![Ok(b"AAAAA".to_vec()), Ok(b"BB".to_vec())], None);
        assert!(matches!(run.result, Err(Failure::Oversized)));
        assert_eq!(run.snapshot.as_ref().unwrap(), b"BBAAA");
        assert!(wiped(run.wipe));

        // Sentinel then a tail error: the known oversize wins.
        let run = drive_worker(
            4,
            vec![Ok(b"AAAAA".to_vec()), Err(std::io::ErrorKind::Other)],
            None,
        );
        assert!(matches!(run.result, Err(Failure::Oversized)));
        assert!(wiped(run.wipe));

        // An invalid cap is refused before any allocation: no snapshot, no wipe.
        for cap in [u64::MAX, isize::MAX as u64] {
            let run = drive_worker(cap, vec![Ok(b"x".to_vec())], None);
            assert!(
                matches!(run.result, Err(Failure::StdoutUnavailable)),
                "{cap}"
            );
            assert!(run.snapshot.is_none(), "nothing was allocated for {cap}");
            assert!(run.wipe.is_none(), "nothing was allocated for {cap}");
        }

        // A refused reserve is the same redacted capture failure, with no owner.
        let run = drive_worker(
            16,
            vec![Ok(b"x".to_vec())],
            Some(|_limit| Err(std::io::Error::other("injected reserve fault"))),
        );
        assert!(matches!(run.result, Err(Failure::StdoutUnavailable)));
        assert!(run.snapshot.is_none());
        assert!(run.wipe.is_none());
    }

    /// The same worker results through the real supervisor, with a zero-exit child
    /// and no synthetic sender: the channel result is the only source.
    #[test]
    fn the_supervisor_reports_the_worker_failure_not_a_partial_success() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("quiet");
        write_executable_script(&script, "#!/bin/sh\nexit 0\n");
        let run = |cap: u64, chunks: Vec<Result<Vec<u8>, std::io::ErrorKind>>| {
            run_bounded_core(
                script.to_str().unwrap(),
                &[],
                dir.path(),
                Duration::from_secs(5),
                Some(cap),
                move |_stdout, cap| {
                    capture_from(Script::new(chunks), cap, SecretBytes::try_with_limit, None)
                },
                peek_exit,
            )
        };

        assert!(matches!(
            run(
                16,
                vec![Ok(b"PART".to_vec()), Err(std::io::ErrorKind::Other)]
            ),
            Err(Failure::StdoutUnavailable)
        ));
        assert!(matches!(
            run(4, vec![Ok(b"TOO-MUCH-DATA".to_vec())]),
            Err(Failure::Oversized)
        ));
    }

    /// Exit-status precedence over capture faults: 44 and 0 are the observed
    /// outcomes even when the collector had nothing usable.
    #[test]
    fn an_observed_exit_outranks_the_capture_fault() {
        let dir = tempfile::tempdir().unwrap();
        for (status, expected_exit) in [(44, Some(44)), (0, None)] {
            let script = dir.path().join(format!("exits-{status}"));
            write_executable_script(&script, &format!("#!/bin/sh\nexit {status}\n"));
            let outcome = run_bounded_core(
                script.to_str().unwrap(),
                &[],
                dir.path(),
                Duration::from_secs(5),
                Some(u64::MAX),
                |_stdout, cap| {
                    capture_from(
                        Script::new(vec![Ok(b"x".to_vec())]),
                        cap,
                        SecretBytes::try_with_limit,
                        None,
                    )
                },
                peek_exit,
            );
            match expected_exit {
                Some(code) => assert!(
                    matches!(outcome, Err(Failure::Exit(Some(actual))) if actual == code),
                    "status {status}"
                ),
                None => assert!(
                    matches!(outcome, Err(Failure::StdoutUnavailable)),
                    "a successful exit does not invent bytes"
                ),
            }
        }
    }

    /// The live writing child: `trap '' PIPE` so a closed reader is a write
    /// failure, a marker, a readiness file, then (after release) a checked write
    /// and exit 44. 45 is the fixture's own "the pipe was closed" signal, not a
    /// `security` contract.
    fn live_writer(
        dir: &Path,
        body: &str,
    ) -> (
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let ready = dir.join("ready");
        let release = dir.join("release");
        let done = dir.join("done");
        let script = dir.join("live-writer");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\ntrap '' PIPE\nprintf 'M'\n: > '{ready}'\n\
                 while [ ! -e '{release}' ]; do sleep 0.01; done\n{body}\n: > '{done}'\nexit 44\n",
                ready = ready.display(),
                release = release.display(),
                done = done.display(),
            ),
        );
        (script, ready, release, done)
    }

    #[test]
    fn live_writer_exit_on_capture_fault() {
        // (a) No fault: release after readiness, and the post-release write
        // completes, so the drain kept the child alive and the real exit 44 wins.
        let dir = tempfile::tempdir().unwrap();
        let (script, ready, release, done) = live_writer(dir.path(), "printf 'TAIL' || exit 45");
        let releaser = {
            let ready = ready.clone();
            let release = release.clone();
            std::thread::spawn(move || {
                assert!(
                    wait_until(&ready, Duration::from_secs(5)),
                    "child never wrote"
                );
                std::fs::write(&release, b"").unwrap();
            })
        };
        let (snapshot_send, snapshot_recv) = mpsc::channel();
        let (wipe_send, wipe_recv) = mpsc::channel();
        let outcome = run_bounded_core(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            Some(64),
            move |stdout, cap| {
                capture_from(
                    stdout,
                    cap,
                    SecretBytes::try_with_limit,
                    Some(WorkerTap {
                        wipe: Some(wipe_send),
                        snapshot: Some(snapshot_send),
                        done: None,
                    }),
                )
            },
            peek_exit,
        );
        releaser.join().unwrap();
        assert!(
            matches!(outcome, Err(Failure::Exit(Some(44)))),
            "a real 44 keeps the accountless-retry signal"
        );
        assert!(done.exists(), "the child's post-release write completed");
        assert_eq!(&snapshot_recv.try_recv().unwrap()[..5], b"MTAIL");
        assert!(await_wiped(wipe_recv));

        // (d) Overflow with a live writer: the drain keeps the child alive, so
        // its post-release write completes and the real 44 is still the outcome.
        let dir = tempfile::tempdir().unwrap();
        let (script, ready, release, done) =
            live_writer(dir.path(), "printf '0123456789ABCDEF' || exit 45");
        let releaser = {
            let ready = ready.clone();
            let release = release.clone();
            std::thread::spawn(move || {
                assert!(
                    wait_until(&ready, Duration::from_secs(5)),
                    "child never wrote"
                );
                std::fs::write(&release, b"").unwrap();
            })
        };
        let (wipe_send, wipe_recv) = mpsc::channel();
        let outcome = run_bounded_core(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
            Some(4),
            move |stdout, cap| {
                capture_from(
                    stdout,
                    cap,
                    SecretBytes::try_with_limit,
                    Some(WorkerTap {
                        wipe: Some(wipe_send),
                        ..WorkerTap::default()
                    }),
                )
            },
            peek_exit,
        );
        releaser.join().unwrap();
        assert!(
            matches!(outcome, Err(Failure::Exit(Some(44)))),
            "the observed exit outranks the capture's oversize"
        );
        assert!(done.exists(), "the drain kept the child alive to finish");
        assert!(await_wiped(wipe_recv));

        // (b) Reserve fault early close: the reserve waits for the marker, then
        // fails. The release happens only after the worker finished, so the pipe
        // was closed while the child was live and its next write fails.
        let dir = tempfile::tempdir().unwrap();
        let (script, ready, release, done) = live_writer(dir.path(), "printf 'TAIL' || exit 45");
        let (done_send, done_recv) = mpsc::channel();
        let releaser = {
            let release = release.clone();
            std::thread::spawn(move || {
                assert!(
                    done_recv.recv_timeout(Duration::from_secs(10)).is_ok(),
                    "the worker must finish and signal before the child is released"
                );
                std::fs::write(&release, b"").unwrap();
            })
        };
        let outcome = run_bounded_core(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(10),
            Some(64),
            move |stdout, cap| {
                capture_from(
                    stdout,
                    cap,
                    move |_limit| {
                        if !wait_until(&ready, Duration::from_secs(5)) {
                            return Err(std::io::Error::other("ready timeout"));
                        }
                        Err(std::io::Error::other("injected reserve fault"))
                    },
                    Some(WorkerTap {
                        done: Some(done_send),
                        ..WorkerTap::default()
                    }),
                )
            },
            peek_exit,
        );
        releaser.join().unwrap();
        assert!(matches!(outcome, Err(Failure::Exit(Some(45)))));
        assert!(!done.exists(), "the child's write was refused");

        // (c) One-shot read fault after the real marker: the worker's marked
        // owner wipes and its pipe closes before release, so the child sees 45.
        // The fault fires exactly once and later reads reach the child, so a
        // mutant that drains after a read error keeps the pipe open and is
        // observable here.
        let dir = tempfile::tempdir().unwrap();
        let (script, _ready, release, done) = live_writer(dir.path(), "printf 'TAIL' || exit 45");
        struct MarkerThenOneShotFault {
            inner: std::process::ChildStdout,
            reads: u8,
        }
        impl Read for MarkerThenOneShotFault {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.reads {
                    0 => {
                        self.reads = 1;
                        let end = buf.len().min(1);
                        self.inner.read(&mut buf[..end])
                    }
                    1 => {
                        self.reads = 2;
                        Err(std::io::Error::other("injected read fault"))
                    }
                    _ => self.inner.read(buf),
                }
            }
        }
        let (done_send, done_recv) = mpsc::channel();
        let (snapshot_send, snapshot_recv) = mpsc::channel();
        let (wipe_send, wipe_recv) = mpsc::channel();
        let releaser = {
            let release = release.clone();
            std::thread::spawn(move || {
                assert!(
                    done_recv.recv_timeout(Duration::from_secs(10)).is_ok(),
                    "the worker must finish and signal before the child is released"
                );
                std::fs::write(&release, b"").unwrap();
            })
        };
        let outcome = run_bounded_core(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(10),
            Some(64),
            move |stdout, cap| {
                capture_from(
                    MarkerThenOneShotFault {
                        inner: stdout,
                        reads: 0,
                    },
                    cap,
                    SecretBytes::try_with_limit,
                    Some(WorkerTap {
                        wipe: Some(wipe_send),
                        snapshot: Some(snapshot_send),
                        done: Some(done_send),
                    }),
                )
            },
            peek_exit,
        );
        releaser.join().unwrap();
        assert!(matches!(outcome, Err(Failure::Exit(Some(45)))));
        assert_eq!(&snapshot_recv.try_recv().unwrap()[..1], b"M");
        assert!(await_wiped(wipe_recv));
        assert!(!done.exists(), "the child's write was refused");
    }

    /// A caller's bounded return is not the worker's lifetime: the worker is held
    /// in a gate, the supervisor returns on an injected wait error, and only then
    /// does the worker see EOF and wipe.
    #[test]
    fn detached_capture_finishes_after_return() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("slow-writer");
        write_executable_script(&script, "#!/bin/sh\nprintf 'P'\nexec /bin/sleep 30\n");

        struct GatedReader {
            inner: std::process::ChildStdout,
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
            gated: bool,
        }
        impl Read for GatedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.gated {
                    return self.inner.read(buf);
                }
                let read = self.inner.read(buf)?;
                self.gated = true;
                let _ = self.entered.send(());
                let _ = self.release.recv();
                Ok(read)
            }
        }

        let (entered_send, entered_recv) = mpsc::channel();
        let (injected_send, injected_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel::<()>();
        let (done_send, done_recv) = mpsc::channel();
        let (wipe_send, wipe_recv) = mpsc::channel();
        let (snapshot_send, snapshot_recv) = mpsc::channel();

        let outcome = run_bounded_core(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(30),
            Some(64),
            move |stdout, cap| {
                capture_from(
                    GatedReader {
                        inner: stdout,
                        entered: entered_send,
                        release: release_recv,
                        gated: false,
                    },
                    cap,
                    SecretBytes::try_with_limit,
                    Some(WorkerTap {
                        wipe: Some(wipe_send),
                        snapshot: Some(snapshot_send),
                        done: Some(done_send),
                    }),
                )
            },
            move |_child: &mut Child| {
                assert!(
                    entered_recv.recv_timeout(Duration::from_secs(10)).is_ok(),
                    "the worker never entered the gate"
                );
                let _ = injected_send.send(Instant::now());
                Err(std::io::Error::other("injected wait error"))
            },
        );
        let elapsed = injected_recv
            .recv_timeout(Duration::from_secs(5))
            .expect("the wait error was injected")
            .elapsed();
        assert!(matches!(outcome, Err(Failure::Exit(None))));
        assert!(
            elapsed < REAP_CEILING + STDERR_GRACE * 2 + Duration::from_secs(2),
            "the caller must return boundedly, took {elapsed:?}"
        );
        assert!(
            done_recv.try_recv().is_err(),
            "the worker has not finished at caller return"
        );
        // The worker armed its owner before the first read, so its probe arrived;
        // no wipe has fired yet.
        let wipe = wipe_recv
            .try_recv()
            .expect("the worker armed its owner before the gate");
        assert!(
            wipe.try_recv().is_err(),
            "the worker's owner is still live at caller return"
        );

        // Release after the caller returned: the group is already dead, so the
        // real read sees EOF, the capture succeeds into a receiver nobody holds,
        // and the undeliverable owner is dropped and wiped.
        release_send.send(()).unwrap();
        done_recv
            .recv_timeout(Duration::from_secs(10))
            .expect("the worker finishes after return");
        // The wipe is anchored to the bytes that were actually marked: the
        // worker's own initialised storage, `P` then the reserved zeros up to
        // the cap and its sentinel.
        let mut marked = vec![0u8; 64 + 1];
        marked[0] = b'P';
        assert_eq!(
            snapshot_recv
                .recv_timeout(Duration::from_secs(10))
                .expect("the worker snapshots its marked owner"),
            marked,
            "the wiped owner is the one holding the marked bytes"
        );
        assert_eq!(wipe.recv_timeout(Duration::from_secs(5)), Ok(true));
    }
}
