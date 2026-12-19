//! Process-wide coordination of the host's stdout and stderr descriptors.
//!
//! `dup` shares file-status flags with the original open file description, and
//! `2>&1` can make stdout and stderr the same description. A per-descriptor
//! nonblocking guard would therefore let one writer restore blocking flags while
//! another still needs `O_NONBLOCK`. One refcounted manager owns the saved flags
//! for both descriptors and restores them only when the last guard drops.

use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct StdioFlags {
    refs: usize,
    stdout: Option<i32>,
    stderr: Option<i32>,
}

static MANAGER: Mutex<StdioFlags> = Mutex::new(StdioFlags {
    refs: 0,
    stdout: None,
    stderr: None,
});

static STDERR_WRITE: Mutex<()> = Mutex::new(());

fn get_flags(fd: RawFd) -> io::Result<i32> {
    // SAFETY: `fcntl(F_GETFL)` only reads descriptor flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(flags)
    }
}

fn set_flags(fd: RawFd, flags: i32) -> io::Result<()> {
    // SAFETY: `fcntl(F_SETFL)` only updates descriptor flags.
    let result = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Keeps host stdout and stderr nonblocking while any guard is alive.
pub(crate) struct NonBlockingGuard {
    _private: (),
}

impl NonBlockingGuard {
    pub(crate) fn acquire() -> io::Result<Self> {
        let mut manager = MANAGER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if manager.refs == 0 {
            let stdout = match get_flags(libc::STDOUT_FILENO) {
                Ok(flags) => Some(flags),
                Err(error) if error.raw_os_error() == Some(libc::EBADF) => None,
                Err(error) => return Err(error),
            };
            let stderr = match get_flags(libc::STDERR_FILENO) {
                Ok(flags) => Some(flags),
                Err(error) if error.raw_os_error() == Some(libc::EBADF) => None,
                Err(error) => return Err(error),
            };
            if let Some(flags) = stdout {
                set_flags(libc::STDOUT_FILENO, flags | libc::O_NONBLOCK)?;
            }
            if let Some(flags) = stderr
                && let Err(error) = set_flags(libc::STDERR_FILENO, flags | libc::O_NONBLOCK)
            {
                if let Some(flags) = manager.stdout.or(stdout) {
                    let _ = set_flags(libc::STDOUT_FILENO, flags);
                }
                return Err(error);
            }
            manager.stdout = stdout;
            manager.stderr = stderr;
        }
        manager.refs += 1;
        Ok(Self { _private: () })
    }
}

impl Drop for NonBlockingGuard {
    fn drop(&mut self) {
        let mut manager = MANAGER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        manager.refs = manager.refs.saturating_sub(1);
        if manager.refs == 0 {
            if let Some(flags) = manager.stdout.take() {
                let _ = set_flags(libc::STDOUT_FILENO, flags);
            }
            if let Some(flags) = manager.stderr.take() {
                let _ = set_flags(libc::STDERR_FILENO, flags);
            }
        }
    }
}

fn poll_writable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut polled = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `polled` is a live one-element array of `pollfd` naming `fd`.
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
    if polled.revents & (libc::POLLOUT | libc::POLLHUP) != 0 {
        return Ok(true);
    }
    Ok(false)
}

/// Waits up to `timeout` for `fd` to become writable. Returns `true` when ready.
pub(crate) fn wait_writable(fd: RawFd, timeout: Duration) -> bool {
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    matches!(poll_writable(fd, timeout_ms), Ok(true))
}

/// Writes all of `bytes` to `fd`, retrying `WouldBlock` through poll. `Ok(None)`
/// means `cancelled` became true before completion.
pub(crate) fn write_all_fd(
    fd: RawFd,
    mut bytes: &[u8],
    deadline: Option<Instant>,
    cancelled: Option<&AtomicBool>,
    poll_slice: Duration,
) -> io::Result<Option<usize>> {
    let mut total = 0usize;
    while !bytes.is_empty() {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok(None);
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "write deadline expired",
            ));
        }
        // SAFETY: `fd` names an open descriptor and `bytes` is a live readable slice.
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == io::ErrorKind::WouldBlock {
                let timeout = match deadline {
                    Some(deadline) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        remaining.min(poll_slice).as_millis().min(i32::MAX as u128) as i32
                    }
                    None => poll_slice.as_millis().min(i32::MAX as u128) as i32,
                };
                if !poll_writable(fd, timeout)? {
                    continue;
                }
                continue;
            }
            return Err(error);
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let count = written as usize;
        total += count;
        bytes = &bytes[count..];
    }
    Ok(Some(total))
}

/// Managed stderr sink for launcher notices, tracing and session notices.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StderrWriter;

impl StderrWriter {
    pub(crate) fn new() -> Self {
        Self
    }
}

impl std::io::Write for StderrWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _serial = STDERR_WRITE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = NonBlockingGuard::acquire()?;
        match write_all_fd(
            libc::STDERR_FILENO,
            buf,
            None,
            None,
            Duration::from_millis(50),
        )? {
            Some(written) => Ok(written),
            None => Ok(0),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

unsafe impl Send for StderrWriter {}
unsafe impl Sync for StderrWriter {}

/// Regular-file and failed-descriptor capable async sink over one host stream.
enum StreamBackend {
    Async(tokio::io::unix::AsyncFd<OwnedFd>),
    /// Regular files reject epoll/kqueue registration on some platforms (Linux
    /// epoll returns EPERM); they never block, so direct writes preserve the
    /// stream without a reactor registration.
    Direct(OwnedFd),
    /// Setup failed for a closed/invalid descriptor. The error surfaces through
    /// the ordinary sink-failure policy on the first write/flush rather than
    /// panicking at construction.
    Failed {
        kind: io::ErrorKind,
        raw: Option<i32>,
    },
}

/// Registration errors that mean "this valid descriptor is not pollable", not
/// "this descriptor is broken". Linux epoll returns EPERM for regular files and
/// devices such as `/dev/null`; kqueue can return EINVAL/ENOTSUP for special
/// devices. Those sinks are always writable and use direct writes.
fn poll_registration_declines_polling(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(raw)
            if raw == libc::EPERM || raw == libc::EINVAL || raw == libc::ENOTSUP
    )
}

struct StreamSink {
    backend: StreamBackend,
    _guard: Option<NonBlockingGuard>,
}

impl StreamSink {
    fn new(fd: RawFd) -> io::Result<Self> {
        let guard = match NonBlockingGuard::acquire() {
            Ok(guard) => Some(guard),
            Err(error) if error.raw_os_error() == Some(libc::EBADF) => None,
            Err(error) => return Err(error),
        };
        let owned = match duplicate_fd(fd) {
            Ok(owned) => owned,
            Err(error) => {
                return Ok(Self {
                    backend: StreamBackend::Failed {
                        kind: error.kind(),
                        raw: error.raw_os_error(),
                    },
                    _guard: guard,
                });
            }
        };
        let raw = owned.as_raw_fd();
        let regular = {
            // SAFETY: fstat only writes into the live local stat value.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            let result = unsafe { libc::fstat(raw, &mut stat) };
            result == 0 && (stat.st_mode & libc::S_IFMT) == libc::S_IFREG
        };
        if regular {
            return Ok(Self {
                backend: StreamBackend::Direct(owned),
                _guard: guard,
            });
        }
        // SAFETY: `owned` is a live duplicated descriptor; it stays inside the
        // AsyncFd (or is recovered from the registration error) for its lifetime.
        #[allow(clippy::undocumented_unsafe_blocks)]
        let registered = unsafe { tokio::io::unix::AsyncFd::register(owned) };
        match registered {
            Ok(async_fd) => Ok(Self {
                backend: StreamBackend::Async(async_fd),
                _guard: guard,
            }),
            Err(error) => {
                let (owned, cause) = error.into_parts();
                if poll_registration_declines_polling(&cause) {
                    // Devices such as /dev/null reject epoll registration with
                    // EPERM on Linux but are valid always-writable sinks; a
                    // direct write preserves streaming without a reactor.
                    Ok(Self {
                        backend: StreamBackend::Direct(owned),
                        _guard: guard,
                    })
                } else {
                    Ok(Self {
                        backend: StreamBackend::Failed {
                            kind: cause.kind(),
                            raw: cause.raw_os_error(),
                        },
                        _guard: guard,
                    })
                }
            }
        }
    }

    fn failed_error(kind: io::ErrorKind, raw: Option<i32>) -> io::Error {
        match raw {
            Some(raw) => io::Error::from_raw_os_error(raw),
            None => io::Error::from(kind),
        }
    }

    fn poll_write_backend(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::Poll;
        match &mut self.backend {
            StreamBackend::Async(fd) => poll_write_managed(fd, cx, buf),
            StreamBackend::Direct(fd) => loop {
                let raw = fd.as_raw_fd();
                // SAFETY: raw is the owned descriptor and buf is a live slice.
                let written = unsafe { libc::write(raw, buf.as_ptr().cast(), buf.len()) };
                if written >= 0 {
                    return Poll::Ready(Ok(written as usize));
                }
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    _ => return Poll::Ready(Err(error)),
                }
            },
            StreamBackend::Failed { kind, raw } => {
                Poll::Ready(Err(Self::failed_error(*kind, *raw)))
            }
        }
    }
}

/// Async writer over the managed host stdout, keeping a guard for its lifetime.
pub(crate) struct StreamStdout {
    sink: StreamSink,
}

/// Async writer over the managed host stderr, keeping a guard for its lifetime.
pub(crate) struct StreamStderr {
    sink: StreamSink,
}

fn duplicate_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open descriptor with CLOEXEC.
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duplicated` is a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

impl StreamStdout {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            sink: StreamSink::new(libc::STDOUT_FILENO)?,
        })
    }
}

impl StreamStderr {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            sink: StreamSink::new(libc::STDERR_FILENO)?,
        })
    }
}

#[allow(deprecated)]
fn poll_write_managed(
    fd: &tokio::io::unix::AsyncFd<OwnedFd>,
    cx: &mut std::task::Context<'_>,
    buf: &[u8],
) -> std::task::Poll<io::Result<usize>> {
    use std::task::Poll;
    loop {
        let raw = fd.get_ref().as_raw_fd();
        // SAFETY: `raw` is the owned descriptor inside `AsyncFd`.
        let written = unsafe { libc::write(raw, buf.as_ptr().cast(), buf.len()) };
        if written >= 0 {
            return Poll::Ready(Ok(written as usize));
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => match fd.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(mut guard)) => {
                    guard.clear_ready();
                    continue;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            },
            _ => return Poll::Ready(Err(error)),
        }
    }
}

fn poll_write_impl<F>(
    cx: &mut std::task::Context<'_>,
    buf: &[u8],
    write: F,
) -> std::task::Poll<io::Result<usize>>
where
    F: FnOnce(&mut std::task::Context<'_>, &[u8]) -> std::task::Poll<io::Result<usize>>,
{
    if buf.is_empty() {
        return std::task::Poll::Ready(Ok(0));
    }
    write(cx, buf)
}

impl tokio::io::AsyncWrite for StreamStdout {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_write_impl(cx, buf, |cx, buf| this.sink.poll_write_backend(cx, buf))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for StreamStderr {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_write_impl(cx, buf, |cx, buf| this.sink.poll_write_backend(cx, buf))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll_write_once(sink: &mut StreamSink, bytes: &[u8]) -> std::task::Poll<io::Result<usize>> {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        sink.poll_write_backend(&mut cx, bytes)
    }

    #[test]
    fn regular_file_stream_sink_writes_without_a_reactor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.log");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let mut sink = StreamSink::new(file.as_raw_fd()).expect("a regular file sink");
        assert!(matches!(sink.backend, StreamBackend::Direct(_)));
        match poll_write_once(&mut sink, b"hello log") {
            std::task::Poll::Ready(Ok(9)) => {}
            other => panic!("regular file write must complete: {other:?}"),
        }
        drop(sink);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello log");
    }

    #[tokio::test]
    async fn dev_null_stream_sink_is_writable_and_never_failed() {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(std::path::Path::new("/dev/null"))
            .unwrap();
        let mut sink = StreamSink::new(file.as_raw_fd()).expect("dev null sink");
        assert!(
            !matches!(sink.backend, StreamBackend::Failed { .. }),
            "a valid device must not become a permanent sink failure"
        );
        match poll_write_once(&mut sink, b"devnull") {
            std::task::Poll::Ready(Ok(7)) => {}
            other => panic!("/dev/null write must complete: {other:?}"),
        }
    }

    #[test]
    fn non_pollable_registration_errors_fall_back_to_direct() {
        for errno in [libc::EPERM, libc::EINVAL, libc::ENOTSUP] {
            assert!(poll_registration_declines_polling(
                &io::Error::from_raw_os_error(errno)
            ));
        }
        assert!(!poll_registration_declines_polling(
            &io::Error::from_raw_os_error(libc::EBADF)
        ));
        assert!(!poll_registration_declines_polling(
            &io::Error::from_raw_os_error(libc::EMFILE)
        ));
    }

    #[test]
    fn closed_descriptor_stream_sink_surfaces_an_error_instead_of_panicking() {
        // A descriptor number this process does not hold: duplicate fails with
        // EBADF and the sink keeps that failure for the ordinary write policy.
        let mut sink = StreamSink::new(1_000_000).expect("construction is not a panic");
        assert!(matches!(sink.backend, StreamBackend::Failed { .. }));
        assert!(matches!(
            poll_write_once(&mut sink, b"x"),
            std::task::Poll::Ready(Err(_))
        ));
    }

    #[test]
    fn nested_nonblocking_guards_restore_only_at_refcount_zero() {
        let original_out = get_flags(libc::STDOUT_FILENO).unwrap();
        let original_err = get_flags(libc::STDERR_FILENO).unwrap();
        let outer = NonBlockingGuard::acquire().unwrap();
        assert_ne!(
            get_flags(libc::STDOUT_FILENO).unwrap() & libc::O_NONBLOCK,
            0
        );
        assert_ne!(
            get_flags(libc::STDERR_FILENO).unwrap() & libc::O_NONBLOCK,
            0
        );
        {
            let inner = NonBlockingGuard::acquire().unwrap();
            drop(inner);
        }
        assert_ne!(
            get_flags(libc::STDOUT_FILENO).unwrap() & libc::O_NONBLOCK,
            0,
            "inner drop keeps the outer guard active"
        );
        drop(outer);
        assert_eq!(get_flags(libc::STDOUT_FILENO).unwrap(), original_out);
        assert_eq!(get_flags(libc::STDERR_FILENO).unwrap(), original_err);
    }
}
