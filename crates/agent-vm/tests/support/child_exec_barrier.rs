//! The test-only child-exec barrier spike S1 needs (spec R25, ADR-0087).
//!
//! # What the barrier is for
//!
//! A project Dockerfile build hands Docker a **held** context directory: the
//! descriptor the load admitted, entered with `fchdir`, never a lexical route
//! re-opened by name. S1's question is whether that holds against a controller
//! that renames the lexical route between the child's `fchdir` and its `exec`.
//! The barrier puts a synchronisation point exactly there: the child signals
//! after `fchdir` and before `exec`, the controller replaces the lexical route,
//! and only then is the child released.
//!
//! A directory's *contents* are the sentinel, not its path: after
//! `rename(route, held)`, both names can denote the held directory, so a test
//! that compared paths could not tell the two apart. The child prints the
//! `./sentinel` it reads through its working directory **and** the sentinel it
//! reads through the lexical route. `A` then `B` proves the exec'd program ran
//! in the held directory and ran *after* the displacement.
//!
//! # Why `fork`/`exec` rather than `Command`
//!
//! `std::process::Command` reports a successful spawn only after the child
//! execs, so a child that waits for its controller inside `pre_exec` deadlocks
//! the parent that must release it. The barrier therefore forks and execs
//! itself. Between `fork` and `exec` only async-signal-safe calls are legal:
//! argv and the output files are prepared before the fork, and the child calls
//! `fchdir(2)`, one `write(2)`, one blocking `read(2)` and `execvp(2)` (the
//! same `PATH` lookup a launch's `docker` resolution does). `HeldDir::open` is
//! the load's one by-name open; nothing in this module re-opens the route.
//!
//! # What only a real client can prove
//!
//! S1's evidence is the real Docker CLI and buildx on Linux docker-ce and macOS
//! Docker Desktop (spec R25). Fake Docker is regression-only (C17) and is never
//! S1 evidence, so this module runs whatever program it is handed and records
//! nothing about its identity: the caller records the client it ran.

#![allow(dead_code)]

use std::ffi::{CString, OsStr};
use std::io::{self, BufRead as _, Write};
use std::os::fd::{AsFd as _, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;

/// The line the child writes once it is in the held directory.
pub const READY: &str = "exec\n";
/// The controller's release byte: exec.
pub const GO: u8 = b'g';
/// The controller's abort byte: fail closed, never exec.
pub const ABORT: u8 = b'a';
/// What an aborted barrier reports instead of exec'ing the client.
pub const ABORTED: &str = "the child-exec barrier was aborted before exec";

/// A directory descriptor held across a child's lifetime, plus the lexical
/// route it was opened from.
///
/// The lexical path is retained for the controller's displacement only. Nothing
/// here re-opens it after [`HeldDir::open`], which is the property the child's
/// `fchdir` inherits.
pub struct HeldDir {
    fd: Arc<OwnedFd>,
    lexical: PathBuf,
}

impl HeldDir {
    pub fn open(lexical: &Path) -> io::Result<Self> {
        let fd: OwnedFd = std::fs::File::open(lexical)?.into();
        Ok(Self {
            fd: Arc::new(fd),
            lexical: lexical.to_path_buf(),
        })
    }

    pub fn lexical(&self) -> &Path {
        &self.lexical
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// The controller end of one child's exec barrier.
///
/// One barrier per child: the child end is moved into the forked child and
/// closed in the parent by [`ChildExecBarrier::spawn_held_after_fchdir`].
pub struct ChildExecBarrier {
    controller: UnixStream,
    child: Option<UnixStream>,
}

impl ChildExecBarrier {
    pub fn new() -> io::Result<Self> {
        let (controller, child) = UnixStream::pair()?;
        controller.set_read_timeout(Some(Duration::from_secs(60)))?;
        controller.set_write_timeout(Some(Duration::from_secs(60)))?;
        Ok(Self {
            controller,
            child: Some(child),
        })
    }

    /// Wait for the child's post-`fchdir`, pre-`exec` signal.
    pub fn wait_ready(&mut self) -> io::Result<()> {
        let mut line = String::new();
        let mut reader = io::BufReader::new(&self.controller);
        reader.read_line(&mut line)?;
        if line != READY {
            return Err(io::Error::other(format!(
                "the child signalled {line:?} instead of {READY:?}"
            )));
        }
        Ok(())
    }

    pub fn release(&mut self) -> io::Result<()> {
        self.controller.write_all(&[GO])?;
        self.controller.flush()
    }

    pub fn abort(&mut self) -> io::Result<()> {
        self.controller.write_all(&[ABORT])?;
        self.controller.flush()
    }

    /// Fork, enter `held`, signal, wait for the release, then exec `argv`.
    ///
    /// `stdout`/`stderr` are files the child's own output goes to, opened before
    /// the fork. An aborted or unexecutable child reports through
    /// [`BarrierChild::wait`]'s status, never through a resumed parent.
    pub fn spawn_held_after_fchdir(
        &mut self,
        argv: &[&OsStr],
        held: &HeldDir,
        stdout: Option<&Path>,
        stderr: Option<&Path>,
    ) -> io::Result<BarrierChild> {
        let program = argv
            .first()
            .ok_or_else(|| io::Error::other("the barrier needs a program to exec"))?;
        let mut owned: Vec<CString> = Vec::with_capacity(argv.len() + 1);
        for argument in argv {
            owned.push(CString::new(argument.as_bytes())?);
        }
        let mut pointers: Vec<*const libc::c_char> = owned.iter().map(|arg| arg.as_ptr()).collect();
        pointers.push(std::ptr::null());
        let program = CString::new(program.as_bytes())?;
        let stdout = stdout.map(open_output).transpose()?;
        let stderr = stderr.map(open_output).transpose()?;
        let child_socket = self
            .child
            .take()
            .ok_or_else(|| io::Error::other("this barrier already spawned a child"))?;
        let barrier_fd = child_socket.as_raw_fd();
        let context_fd = held.fd().as_raw_fd();
        let stdout_fd = stdout.as_ref().map_or(-1, |file| file.as_raw_fd());
        let stderr_fd = stderr.as_ref().map_or(-1, |file| file.as_raw_fd());

        // SAFETY: the child runs only async-signal-safe calls on descriptors and
        // buffers prepared before the fork — `dup2(2)`, `fchdir(2)`, one
        // `write(2)`, one blocking `read(2)`, `execv(2)` — and exits with 127 on
        // any failure. It allocates nothing, locks nothing and logs nothing. The
        // parent keeps ownership of `owned`/`pointers`, which stay alive until
        // this function returns, and drops its copy of the socket end below.
        let pid = unsafe { libc::fork() };
        match pid {
            -1 => Err(io::Error::last_os_error()),
            0 => {
                // Child. A failure here must not unwind or run parent code.
                let fail = |status: i32| -> ! {
                    // SAFETY: `_exit` is async-signal-safe and never runs the
                    // parent's atexit handlers in the forked child.
                    unsafe { libc::_exit(status) }
                };
                if stdout_fd >= 0 && unsafe { libc::dup2(stdout_fd, libc::STDOUT_FILENO) } < 0 {
                    fail(125);
                }
                if stderr_fd >= 0 && unsafe { libc::dup2(stderr_fd, libc::STDERR_FILENO) } < 0 {
                    fail(125);
                }
                if unsafe { libc::fchdir(context_fd) } != 0 {
                    fail(125);
                }
                if !write_all(barrier_fd, READY.as_bytes()) {
                    fail(125);
                }
                if read_one(barrier_fd) != Some(GO) {
                    fail(126);
                }
                // `execvp`, not `execv`: a launch resolves `docker` on `PATH`,
                // and the barrier must give the client the same lookup.
                unsafe { libc::execvp(program.as_ptr(), pointers.as_ptr()) };
                fail(127)
            }
            pid => {
                // The parent's copy of the child end must go, so a child that
                // dies before signalling is an end-of-stream, not a hang.
                drop(child_socket);
                Ok(BarrierChild { pid, waited: None })
            }
        }
    }
}

fn open_output(path: &Path) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

/// One forked child, waited on once.
pub struct BarrierChild {
    pid: libc::pid_t,
    waited: Option<ExitStatus>,
}

impl BarrierChild {
    pub fn pid(&self) -> u32 {
        self.pid as u32
    }

    /// Wait for the child, once. A second call returns the recorded status.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.waited {
            return Ok(status);
        }
        let mut raw = 0;
        loop {
            // SAFETY: `raw` is a live `c_int` and `self.pid` is a child this
            // process forked and has not yet reaped.
            let reaped = unsafe { libc::waitpid(self.pid, &mut raw, 0) };
            if reaped == self.pid {
                use std::os::unix::process::ExitStatusExt as _;
                let status = ExitStatus::from_raw(raw);
                self.waited = Some(status);
                return Ok(status);
            }
            if reaped < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
        }
    }
}

impl Drop for BarrierChild {
    fn drop(&mut self) {
        if self.waited.is_none() {
            // SAFETY: only signal and reap the child this process forked.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                let mut raw = 0;
                libc::waitpid(self.pid, &mut raw, 0);
            }
        }
    }
}

/// Both helpers below report failure as a value, never as an `io::Error`: they
/// run between `fork` and `exec`, and `io::Error::other` would allocate in a
/// child that may have inherited a held allocator lock from another thread.
fn write_all(fd: i32, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a live slice this call owns, and `fd` is the
        // socket end captured before the fork.
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written <= 0 {
            return false;
        }
        bytes = &bytes[written as usize..];
    }
    true
}

fn read_one(fd: i32) -> Option<u8> {
    let mut byte = 0_u8;
    loop {
        // SAFETY: `byte` is a live `u8`, the length is 1, and `fd` is as above.
        let read = unsafe { libc::read(fd, std::ptr::from_mut(&mut byte).cast(), 1) };
        if read == 1 {
            return Some(byte);
        }
        if read == 0 {
            return None;
        }
        // `last_os_error` maps an errno and allocates nothing.
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
    }
}

/// Write one sentinel file into `dir`.
pub fn write_sentinel(dir: &Path, text: &str) -> io::Result<()> {
    std::fs::write(dir.join("sentinel"), text)
}

/// Replace the lexical route with a fresh directory holding a different
/// sentinel, keeping the original directory at `held`.
///
/// This is the displacement S1 must survive: the descriptor the child holds
/// still names the original directory, and every by-name re-open of `route`
/// now names the replacement.
pub fn displace(route: &Path, held: &Path, replacement: &str) -> io::Result<()> {
    std::fs::rename(route, held)?;
    std::fs::create_dir(route)?;
    write_sentinel(route, replacement)
}
