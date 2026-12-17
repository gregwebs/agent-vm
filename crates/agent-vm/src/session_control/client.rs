//! The synchronous control-socket client used by `agent-vm access` (#879).
//!
//! `access` is a config-free, Tokio-free route: the launcher's server half
//! stays async, but the CLI side speaks the same NDJSON protocol over a
//! `std::os::unix::net::UnixStream` with bounded connect and exchange deadlines.

use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

/// Concurrent socket probes are bounded by a worker count so a large session
/// directory cannot exhaust the OS thread table (or panic `access`).
const MAX_PROBE_WORKERS: usize = 8;

/// One discovery pass is bounded, including probes that wait on a hung peer.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Connecting has its own cap, separate from the reply or receipt budget.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// Which budget a deadline represents, so timeout diagnostics do not depend on
/// observing the clock again after the wait returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TimeoutKind {
    Connect,
    Exchange,
    Write,
    Receipt,
    Ignores,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Deadline {
    at: Instant,
    kind: TimeoutKind,
}

impl Deadline {
    pub(super) fn after(duration: Duration, kind: TimeoutKind) -> Self {
        Self {
            at: Instant::now() + duration,
            kind,
        }
    }

    pub(super) fn at(at: Instant, kind: TimeoutKind) -> Self {
        Self { at, kind }
    }

    pub(super) fn earlier(self, other: Self) -> Self {
        if self.at <= other.at { self } else { other }
    }

    pub(super) fn remaining(self) -> Option<Duration> {
        let remaining = self.at.saturating_duration_since(Instant::now());
        (!remaining.is_zero()).then_some(remaining)
    }

    pub(super) fn timeout_error(self, path: &Path) -> anyhow::Error {
        let path = crate::one_line::path(path);
        match self.kind {
            TimeoutKind::Connect => anyhow::anyhow!("connecting to {path} timed out"),
            TimeoutKind::Write => anyhow::anyhow!("sending the request to {path} timed out"),
            TimeoutKind::Exchange | TimeoutKind::Receipt => {
                anyhow::anyhow!("{path} did not answer in time")
            }
            TimeoutKind::Ignores => {
                anyhow::anyhow!("{path} did not finish its ignores listing in time")
            }
        }
    }
}

fn poll_timeout_ms(remaining: Duration) -> i32 {
    let millis = remaining.as_millis();
    let rounded = if remaining.subsec_nanos().is_multiple_of(1_000_000) {
        millis
    } else {
        millis.saturating_add(1)
    };
    rounded.min(i32::MAX as u128) as i32
}

use super::mutations::{MUTATION_TIMEOUT, PROTOCOL_VERSION};
use super::{
    CLIENT_READ_VERSION, Discovery, DiscoveryMode, EGRESS_VERSION, EXCHANGE_TIMEOUT,
    IGNORES_READ_TIMEOUT, IGNORES_VERSION, MAX_IGNORE_PAGES, MAX_REPLY_BYTES, Reply,
    SESSION_IGNORE_VERSION, resolved_unresponsive,
};

fn speaks_past_egress_version(supported: Option<&[u32]>) -> bool {
    supported
        .and_then(|versions| versions.iter().copied().max())
        .is_some_and(|highest| highest > EGRESS_VERSION)
}

fn unsupported_answer(supported: Option<&[u32]>, target: u32) -> IgnoresAnswer {
    let Some(versions) = supported else {
        return IgnoresAnswer::Unsupported;
    };
    if versions.contains(&target) {
        return IgnoresAnswer::Unsupported;
    }
    match versions.iter().copied().max() {
        Some(highest) if highest < target => IgnoresAnswer::Older,
        Some(highest) if highest > target => IgnoresAnswer::Newer,
        _ => IgnoresAnswer::Unsupported,
    }
}

/// Connect with a bounded deadline without constructing a Tokio runtime. The
/// socket stays nonblocking after connecting so every write and read also
/// enforces its remaining absolute budget.
pub(super) fn connect(path: &Path, deadline: Deadline) -> Result<UnixStream> {
    if deadline.remaining().is_none() {
        return Err(deadline.timeout_error(path));
    }
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `sockaddr_un` is a plain C struct; zeroing it initializes the
    // padding and unused bytes before we copy the path into `sun_path`.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() {
        bail!(
            "connecting to {}: path too long",
            crate::one_line::path(path)
        );
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let address_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: plain POSIX socket call with valid constants.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(anyhow::Error::new(std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` is the descriptor just created by `socket`.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: `fd` is still owned here and has not been wrapped yet.
        unsafe { libc::close(fd) };
        return Err(anyhow::Error::new(error));
    }
    // SAFETY: `fd` is a fresh owned descriptor; `from_raw_fd` takes ownership
    // so every error return closes it.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    stream.set_nonblocking(true)?;
    // SAFETY: `address` is a valid initialized `sockaddr_un` for `address_len`.
    let result = unsafe {
        libc::connect(
            fd,
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            address_len,
        )
    };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        let in_progress = error.kind() == std::io::ErrorKind::WouldBlock
            || error.raw_os_error() == Some(libc::EINPROGRESS);
        if !in_progress {
            return Err(anyhow::Error::new(error));
        }
        wait_fd(path, fd, libc::POLLOUT, deadline)?;
        let mut socket_error: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: valid getsockopt arguments for SO_ERROR on this socket.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut socket_error as *mut libc::c_int as *mut libc::c_void,
                &mut length,
            )
        };
        if rc != 0 {
            return Err(anyhow::Error::new(std::io::Error::last_os_error()));
        }
        if socket_error != 0 {
            return Err(anyhow::Error::new(std::io::Error::from_raw_os_error(
                socket_error,
            )));
        }
    }
    Ok(stream)
}

fn wait_fd(path: &Path, fd: libc::c_int, events: libc::c_short, deadline: Deadline) -> Result<()> {
    loop {
        let Some(remaining) = deadline.remaining() else {
            return Err(deadline.timeout_error(path));
        };
        let mut pollfd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: one valid pollfd entry for the owned socket descriptor.
        let ready = unsafe { libc::poll(&mut pollfd, 1, poll_timeout_ms(remaining)) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow::Error::new(error));
        }
        if ready == 0 {
            if Instant::now() >= deadline.at {
                return Err(deadline.timeout_error(path));
            }
            continue;
        }
        if pollfd.revents & libc::POLLNVAL != 0 {
            return Err(anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "poll reported an invalid descriptor",
            )));
        }
        return Ok(());
    }
}

/// Read one `\n`-terminated reply bounded by [`MAX_REPLY_BYTES`] and one
/// absolute deadline. Every wait uses the remaining budget, so a peer trickling
/// bytes cannot extend the exchange.
pub(super) fn read_reply_line_sync(
    path: &Path,
    stream: &mut UnixStream,
    deadline: Deadline,
) -> Result<Option<String>> {
    let mut line: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        wait_fd(path, stream.as_raw_fd(), libc::POLLIN, deadline)?;
        let read = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => {
                return Err(anyhow::Error::new(error)
                    .context(format!("reading {}'s answer", crate::one_line::path(path))));
            }
        };
        let available = &chunk[..read];
        let newline = available.iter().position(|byte| *byte == b'\n');
        let end = newline.map_or(available.len(), |index| index + 1);
        if line.len() + end > MAX_REPLY_BYTES {
            return Err(anyhow::anyhow!(
                "{} answered with a reply larger than {MAX_REPLY_BYTES} bytes, which this agent-vm does not read; its content is not shown",
                crate::one_line::path(path)
            ));
        }
        line.extend_from_slice(&available[..end]);
        if newline.is_some() {
            break;
        }
    }
    if line.is_empty() {
        return Ok(None);
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("reading {}'s answer", crate::one_line::path(path)))
}

fn read_answer_sync(path: &Path, stream: &mut UnixStream, deadline: Deadline) -> Result<String> {
    let reply = read_reply_line_sync(path, stream, deadline)?;
    reply.ok_or_else(|| anyhow::anyhow!("{} closed without answering", crate::one_line::path(path)))
}

pub(super) fn send_line(
    path: &Path,
    stream: &mut UnixStream,
    line: &[u8],
    deadline: Deadline,
) -> Result<()> {
    let mut offset = 0usize;
    while offset < line.len() {
        wait_fd(path, stream.as_raw_fd(), libc::POLLOUT, deadline)?;
        match stream.write(&line[offset..]) {
            Ok(0) => {
                return Err(anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write the whole request",
                ))
                .context("sending the request"));
            }
            Ok(written) => offset += written,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                return Err(anyhow::Error::new(error).context("sending the request"));
            }
        }
    }
    Ok(())
}

/// One read exchange: connect under the 1 s cap, write and read under one
/// complete-reply deadline.
fn exchange_read_until(
    path: &Path,
    request: serde_json::Value,
    reply_deadline: Deadline,
) -> Result<Reply> {
    let connect_deadline = Deadline {
        at: Instant::now() + CONNECT_TIMEOUT,
        kind: TimeoutKind::Connect,
    }
    .earlier(reply_deadline);
    let mut stream = connect(path, connect_deadline)?;
    let mut line = serde_json::to_vec(&request).context("encoding the request")?;
    line.push(b'\n');
    send_line(path, &mut stream, &line, reply_deadline)?;
    let answer = read_answer_sync(path, &mut stream, reply_deadline)?;
    super::parse_reply(path, &answer)
}

/// One mutation exchange: connect under its cap, write under its own bound,
/// then give the receipt the full post-write mutation budget.
fn exchange_mutation_with(
    path: &Path,
    request: serde_json::Value,
    connect_timeout: Duration,
    write_timeout: Duration,
    receipt_timeout: Duration,
) -> Result<Reply> {
    let connect_deadline = Deadline::after(connect_timeout, TimeoutKind::Connect);
    let mut stream = connect(path, connect_deadline)?;
    let mut line = serde_json::to_vec(&request).context("encoding the request")?;
    line.push(b'\n');
    let write_deadline = Deadline::after(write_timeout, TimeoutKind::Write);
    send_line(path, &mut stream, &line, write_deadline)?;
    let receipt_deadline = Deadline::after(receipt_timeout, TimeoutKind::Receipt);
    let answer = read_answer_sync(path, &mut stream, receipt_deadline)?;
    super::parse_reply(path, &answer)
}

fn exchange_mutation(path: &Path, request: serde_json::Value) -> Result<Reply> {
    exchange_mutation_with(
        path,
        request,
        CONNECT_TIMEOUT,
        EXCHANGE_TIMEOUT,
        MUTATION_TIMEOUT,
    )
}

#[cfg(test)]
fn exchange_until(path: &Path, request: serde_json::Value, deadline: Instant) -> Result<Reply> {
    exchange_read_until(path, request, Deadline::at(deadline, TimeoutKind::Exchange))
}

/// Ask one session for its snapshot, keeping the reply's version.
#[cfg(test)]
pub(crate) fn list_reply(path: &Path) -> Result<(u32, super::SessionSnapshot)> {
    list_reply_until(path, Instant::now() + EXCHANGE_TIMEOUT)
}

fn list_reply_until(path: &Path, deadline: Instant) -> Result<(u32, super::SessionSnapshot)> {
    let deadline = deadline.min(Instant::now() + EXCHANGE_TIMEOUT);
    match exchange_read_until(
        path,
        serde_json::json!({"v": CLIENT_READ_VERSION, "op": "list"}),
        Deadline::at(deadline, TimeoutKind::Exchange),
    )? {
        Reply::Session { v, session } => Ok((v, session)),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of a session",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// Ask one session for its snapshot.
#[cfg(test)]
pub(crate) fn list(path: &Path) -> Result<super::SessionSnapshot> {
    list_reply(path).map(|(_, session)| session)
}

fn list_until(path: &Path, deadline: Instant) -> Result<super::SessionSnapshot> {
    list_reply_until(path, deadline).map(|(_, session)| session)
}

/// What a session answered to `egress`.
pub(crate) enum EgressAnswer {
    Egress(crate::effective_egress::EffectiveEgress),
    PredatesEgress,
    NewerLauncher,
}

fn egress_reply(path: &Path) -> Result<Reply> {
    let request = serde_json::json!({"v": EGRESS_VERSION, "op": "egress"});
    exchange_read_until(
        path,
        request,
        Deadline::after(EXCHANGE_TIMEOUT, TimeoutKind::Exchange),
    )
}

/// Ask one session for its effective egress.
pub(crate) fn egress(path: &Path) -> Result<EgressAnswer> {
    match egress_reply(path)? {
        Reply::Egress { egress, .. } => Ok(EgressAnswer::Egress(egress)),
        Reply::Error {
            code, supported, ..
        } if code == "unsupported-version" => {
            Ok(if speaks_past_egress_version(supported.as_deref()) {
                EgressAnswer::NewerLauncher
            } else {
                EgressAnswer::PredatesEgress
            })
        }
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of its effective egress",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// The coverage half of `access ignores`: an exact `v: 3` answer, or nothing.
pub(crate) fn ignore_coverage(path: &Path) -> Result<crate::effective_egress::EffectiveEgress> {
    match egress_reply(path)? {
        Reply::Egress { v, egress } if v == EGRESS_VERSION => Ok(egress),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of its effective egress",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// What a session answered to `ignores`.
#[derive(Debug)]
pub(crate) enum IgnoresAnswer {
    Adopted(Vec<crate::ignores::AdoptedIgnore>),
    Older,
    Newer,
    Unsupported,
}

/// The whole ignores read, continuation pages included, under one deadline.
pub(crate) fn ignores(path: &Path, expected: &super::SessionId) -> Result<IgnoresAnswer> {
    ignores_pages(path, expected)
}

fn ignores_pages(path: &Path, expected: &super::SessionId) -> Result<IgnoresAnswer> {
    ignores_pages_until(path, expected, Instant::now() + IGNORES_READ_TIMEOUT)
}

fn ignores_pages_until(
    path: &Path,
    expected: &super::SessionId,
    deadline: Instant,
) -> Result<IgnoresAnswer> {
    let mut version = SESSION_IGNORE_VERSION;
    let mut pages = 0usize;
    let mut restarted = false;
    'attempt: loop {
        let mut rows: Vec<crate::ignores::AdoptedIgnore> = Vec::new();
        let mut after: Option<crate::ignores::IgnoredName> = None;
        let mut generation: Option<u64> = None;
        let mut capabilities: Option<Vec<String>> = None;
        loop {
            if pages == MAX_IGNORE_PAGES {
                bail!(
                    "{} returned more ignore pages than this agent-vm reads",
                    crate::one_line::path(path)
                );
            }
            pages += 1;
            let mut request = serde_json::json!({"v": version, "op": "ignores"});
            if let Some(cursor) = &after {
                request["after"] = serde_json::Value::String(cursor.as_str().to_owned());
            }
            let outer = Deadline::at(deadline, TimeoutKind::Ignores);
            if outer.remaining().is_none() {
                bail!(
                    "{} did not finish its ignores listing in time",
                    crate::one_line::path(path)
                );
            }
            let page_exchange = Deadline::after(EXCHANGE_TIMEOUT, TimeoutKind::Exchange);
            let page_deadline = outer.earlier(page_exchange);
            let reply = exchange_read_until(path, request, page_deadline)?;
            let page = match reply {
                Reply::Ignores { v, page } if v == version => page,
                Reply::Error {
                    code, supported, ..
                } if code == "unsupported-version" => {
                    let answer = unsupported_answer(supported.as_deref(), version);
                    if matches!(answer, IgnoresAnswer::Older) && version == SESSION_IGNORE_VERSION {
                        version = IGNORES_VERSION;
                        pages = 0;
                        restarted = false;
                        continue 'attempt;
                    }
                    return Ok(answer);
                }
                other => {
                    return Err(anyhow::anyhow!(
                        "{} answered {} instead of its ignored destinations",
                        crate::one_line::path(path),
                        other.kind()
                    ));
                }
            };
            match (generation, capabilities.as_ref()) {
                (None, None) => {
                    generation = Some(page.generation);
                    capabilities = Some(page.capabilities.clone());
                }
                (Some(seen), Some(seen_capabilities))
                    if seen == page.generation && seen_capabilities == &page.capabilities => {}
                _ => {
                    if restarted {
                        bail!(
                            "{} kept changing its ignores while they were read",
                            crate::one_line::path(path)
                        );
                    }
                    if pages == MAX_IGNORE_PAGES {
                        bail!(
                            "{} changed its ignores on the last page this agent-vm reads",
                            crate::one_line::path(path)
                        );
                    }
                    restarted = true;
                    continue 'attempt;
                }
            }
            let (mut page_rows, more) = page.checked(expected, after.as_ref(), version)?;
            if page_rows.is_empty() && after.is_some() {
                bail!(
                    "{} returned an empty ignores continuation",
                    crate::one_line::path(path)
                );
            }
            if let Some(last) = page_rows.last() {
                after = Some(last.name().clone());
            }
            rows.append(&mut page_rows);
            if !more {
                return Ok(IgnoresAnswer::Adopted(rows));
            }
        }
    }
}

/// Client classification for one v5 session ignore mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MutationAnswer<T> {
    Reached(T),
    Older,
    Newer,
    Unsupported,
    Unreachable,
    Unknown,
}

pub(crate) type SessionIgnoreAnswer = MutationAnswer<crate::ignores::SessionIgnoreResult>;
pub(crate) type SessionUnignoreAnswer = MutationAnswer<crate::ignores::SessionUnignoreResult>;

enum MutationExchangeFailure {
    Connect,
    AfterWrite,
}

/// One mutation line: connect failure before any write is `Connect`; anything
/// after the connect (write, EOF, timeout, malformed/wrong reply) is
/// `AfterWrite`. Only a well-formed pre-apply error reply is definitive.
fn mutation_exchange(
    path: &Path,
    request: serde_json::Value,
) -> Result<std::result::Result<Reply, MutationExchangeFailure>> {
    let connect_deadline = Deadline::after(CONNECT_TIMEOUT, TimeoutKind::Connect);
    let mut stream = match connect(path, connect_deadline) {
        Ok(stream) => stream,
        Err(_) => return Ok(Err(MutationExchangeFailure::Connect)),
    };
    let mut line = serde_json::to_vec(&request).context("encoding the request")?;
    line.push(b'\n');
    let deadline = Deadline::after(MUTATION_TIMEOUT, TimeoutKind::Receipt);
    if send_line(path, &mut stream, &line, deadline).is_err() {
        return Ok(Err(MutationExchangeFailure::AfterWrite));
    }
    let answer = match read_answer_sync(path, &mut stream, deadline) {
        Ok(answer) => answer,
        Err(_) => return Ok(Err(MutationExchangeFailure::AfterWrite)),
    };
    match super::parse_reply(path, &answer) {
        Ok(reply) => Ok(Ok(reply)),
        Err(_) => Ok(Err(MutationExchangeFailure::AfterWrite)),
    }
}

/// An `unsupported-version` reply carries the answering launcher's own
/// protocol version in `v`, so it is classified from `supported` regardless of
/// `v`. A `bad-request` is the v5 operation's rejection and needs `v: 5`.
fn classify_pre_apply_error(
    v: u32,
    code: &str,
    supported: Option<&[u32]>,
) -> Option<PreApplyClassification> {
    if code == "bad-request" {
        return (v == SESSION_IGNORE_VERSION).then_some(PreApplyClassification::Unsupported);
    }
    if code != "unsupported-version" {
        return None;
    }
    Some(
        match unsupported_answer(supported, SESSION_IGNORE_VERSION) {
            IgnoresAnswer::Older => PreApplyClassification::Older,
            IgnoresAnswer::Newer => PreApplyClassification::Newer,
            _ => PreApplyClassification::Unsupported,
        },
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreApplyClassification {
    Older,
    Newer,
    Unsupported,
}

fn mutation_answer<T>(
    path: &Path,
    request: serde_json::Value,
    reached: impl FnOnce(Reply) -> Option<T>,
) -> Result<MutationAnswer<T>> {
    let reply = match mutation_exchange(path, request)? {
        Ok(reply) => reply,
        Err(MutationExchangeFailure::Connect) => return Ok(MutationAnswer::Unreachable),
        Err(MutationExchangeFailure::AfterWrite) => return Ok(MutationAnswer::Unknown),
    };
    Ok(match reply {
        Reply::Error {
            v, code, supported, ..
        } => match classify_pre_apply_error(v, &code, supported.as_deref()) {
            Some(PreApplyClassification::Older) => MutationAnswer::Older,
            Some(PreApplyClassification::Newer) => MutationAnswer::Newer,
            Some(PreApplyClassification::Unsupported) => MutationAnswer::Unsupported,
            None => MutationAnswer::Unknown,
        },
        other => match reached(other) {
            Some(result) => MutationAnswer::Reached(result),
            None => MutationAnswer::Unknown,
        },
    })
}

pub(crate) fn ignore_destination(
    path: &Path,
    row_id: &crate::refusal::RefusalId,
    name: &crate::ignores::IgnoredName,
    record_id: &crate::ignores::RecordId,
) -> Result<SessionIgnoreAnswer> {
    let request = serde_json::json!({
        "v": SESSION_IGNORE_VERSION,
        "op": "ignore",
        "id": row_id.as_str(),
        "destination": name.as_str(),
        "record_id": record_id.as_str(),
    });
    mutation_answer(path, request, |reply| match reply {
        Reply::Ignore { v, result } if v == SESSION_IGNORE_VERSION => Some(result),
        _ => None,
    })
}

pub(crate) fn unignore_destination(
    path: &Path,
    name: &crate::ignores::IgnoredName,
    record_id: &crate::ignores::RecordId,
) -> Result<SessionUnignoreAnswer> {
    let request = serde_json::json!({
        "v": SESSION_IGNORE_VERSION,
        "op": "unignore",
        "destination": name.as_str(),
        "record_id": record_id.as_str(),
    });
    mutation_answer(path, request, |reply| match reply {
        Reply::Unignore { v, result } if v == SESSION_IGNORE_VERSION => Some(result),
        _ => None,
    })
}

/// Ask one session to apply a live grant.
pub(crate) fn grant(
    path: &Path,
    destination: Option<&str>,
    scope: crate::allowances::AllowanceScope,
) -> Result<crate::allowances::GrantResult> {
    let request = serde_json::json!({
        "v": PROTOCOL_VERSION,
        "op": "grant",
        "destination": destination,
        "scope": scope.to_string(),
    });
    match exchange_mutation(path, request)? {
        Reply::Grant { result, .. } => Ok(result),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of a grant",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// Ask one session to revoke a destination.
#[allow(dead_code)]
pub(crate) fn revoke(
    path: &Path,
    destination: &str,
    scope: crate::allowances::AllowanceScope,
) -> Result<crate::allowances::RevokeResult> {
    let request = serde_json::json!({
        "v": PROTOCOL_VERSION,
        "op": "revoke",
        "destination": destination,
        "scope": scope.to_string(),
    });
    match exchange_mutation(path, request)? {
        Reply::Revoke { result, .. } => Ok(result),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of a revoke",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

fn allowances_until(
    path: &Path,
    deadline: Instant,
) -> Result<crate::allowances::SessionAllowancesSnapshot> {
    let request = serde_json::json!({"v": PROTOCOL_VERSION, "op": "allowances"});
    let deadline = deadline.min(Instant::now() + EXCHANGE_TIMEOUT);
    match exchange_read_until(path, request, Deadline::at(deadline, TimeoutKind::Exchange))? {
        Reply::Allowances { allowances, .. } => Ok(allowances),
        other => Err(anyhow::anyhow!(
            "{} answered {} instead of its allowances",
            crate::one_line::path(path),
            other.kind()
        )),
    }
}

/// Run one bounded worker pool over the candidate sockets and return results in
/// candidate order. A thread that cannot be created falls back to probing on
/// the calling thread; a deadline that expires leaves the remaining slots
/// `None` for the caller to report as unavailable/unresponsive.
fn probe_pool<T, F>(
    candidates: &[(std::path::PathBuf, super::SessionId)],
    deadline: Instant,
    max_workers: usize,
    fail_spawns: bool,
    probe: F,
) -> Vec<Option<T>>
where
    T: Send,
    F: Fn(&Path, &super::SessionId) -> T + Sync,
{
    let len = candidates.len();
    let collected: std::sync::Mutex<Vec<Option<T>>> =
        std::sync::Mutex::new((0..len).map(|_| None).collect());
    if len == 0 {
        return collected
            .into_inner()
            .unwrap_or_else(|error| error.into_inner());
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = max_workers.min(len);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for index in 0..workers {
            if fail_spawns {
                break;
            }
            let next_ref = &next;
            let collected_ref = &collected;
            let probe_ref = &probe;
            let handle = std::thread::Builder::new()
                .name(format!("agent-vm-probe-{index}"))
                .spawn_scoped(scope, move || {
                    loop {
                        if Instant::now() >= deadline {
                            break;
                        }
                        let candidate = next_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if candidate >= candidates.len() {
                            break;
                        }
                        let (path, id) = &candidates[candidate];
                        let result = probe_ref(path, id);
                        if let Ok(mut guard) = collected_ref.lock() {
                            guard[candidate] = Some(result);
                        }
                    }
                });
            match handle {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        for handle in handles {
            let _ = handle.join();
        }
    });
    let mut results = collected
        .into_inner()
        .unwrap_or_else(|error| error.into_inner());
    // No worker could be created (resource exhaustion or a zero budget), or a
    // worker panicked and left gaps: process what is missing sequentially under
    // the same deadline rather than panicking the recovery command.
    for (index, slot) in results.iter_mut().enumerate() {
        if slot.is_some() {
            continue;
        }
        if Instant::now() >= deadline {
            break;
        }
        let (path, id) = &candidates[index];
        *slot = Some(probe(path, id));
    }
    results
}

/// List the directory and ask every session that is still listening.
pub(crate) fn discover(dir: &super::SessionsDir, now_ms: i64) -> Discovery {
    discover_with(dir, now_ms, DiscoveryMode::Legacy)
}

/// The strict observation `access ignores` needs.
pub(crate) fn discover_ignores(dir: &super::SessionsDir, now_ms: i64) -> Discovery {
    discover_with(dir, now_ms, DiscoveryMode::Ignores)
}

pub(super) fn discover_with(
    dir: &super::SessionsDir,
    now_ms: i64,
    mode: DiscoveryMode,
) -> Discovery {
    discover_with_pool(
        dir,
        now_ms,
        mode,
        MAX_PROBE_WORKERS,
        false,
        DISCOVERY_TIMEOUT,
    )
}

fn discover_with_pool(
    dir: &super::SessionsDir,
    _now_ms: i64,
    mode: DiscoveryMode,
    max_workers: usize,
    fail_spawns: bool,
    discovery_timeout: Duration,
) -> Discovery {
    let strict = mode == DiscoveryMode::Ignores;
    let mut warnings = Vec::new();
    let mut candidates: Vec<(std::path::PathBuf, super::SessionId)> = Vec::new();
    let mut directory = super::DirectoryObservation::Enumerated;
    let mut directory_notice: Option<String> = None;
    let mut saw_record = false;
    match std::fs::read_dir(dir.path()) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        if strict {
                            directory = super::DirectoryObservation::Partial;
                            directory_notice.get_or_insert_with(|| {
                                format!(
                                    "could not read an entry of {}: {error}",
                                    crate::one_line::path(dir.path())
                                )
                            });
                        }
                        continue;
                    }
                };
                if entry.path() == dir.record() {
                    saw_record = true;
                }
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Some(stem) = name.strip_suffix(".sock") else {
                    continue;
                };
                let Some(id) = super::SessionId::parse(stem) else {
                    continue;
                };
                #[cfg(test)]
                super::DISCOVER_BEFORE_METADATA_HOOK.with(|slot| {
                    if let Some(hook) = *slot.borrow() {
                        hook(&entry.path());
                    }
                });
                let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
                    if strict {
                        directory = super::DirectoryObservation::Partial;
                        directory_notice.get_or_insert_with(|| {
                            format!(
                                "could not examine an entry of {}",
                                crate::one_line::path(dir.path())
                            )
                        });
                    }
                    continue;
                };
                use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
                if !metadata.file_type().is_socket()
                    || metadata.uid() != crate::host_paths::current_euid()
                {
                    continue;
                }
                candidates.push((entry.path(), id));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if strict {
                directory = super::DirectoryObservation::ReadFailed;
                directory_notice = Some(format!(
                    "could not read {}: {error}",
                    crate::one_line::path(dir.path())
                ));
            }
        }
        Err(error) => {
            if strict {
                directory = super::DirectoryObservation::ReadFailed;
                directory_notice = Some(format!(
                    "could not read {}: {error}",
                    crate::one_line::path(dir.path())
                ));
            } else {
                warnings.push(format!(
                    "could not read {}: {error}",
                    crate::one_line::path(dir.path())
                ));
            }
        }
    }
    #[cfg(test)]
    dir.run_before_record_stat();

    let deadline = Instant::now() + discovery_timeout;
    let mut live = Vec::new();
    let mut unresponsive = Vec::new();
    let mut live_allowances = Vec::new();
    let mut unresolved: Vec<(super::SessionId, super::ProbeIssue)> = Vec::new();
    if strict {
        let mut results = probe_pool(
            &candidates,
            deadline,
            max_workers,
            fail_spawns,
            |path, _id| list_reply_until(path, deadline),
        );
        for (index, (_path, id)) in candidates.iter().enumerate() {
            match results[index].take() {
                Some(Ok((version, session))) => {
                    if version != CLIENT_READ_VERSION {
                        unresolved.push((id.clone(), super::ProbeIssue::WrongVersion));
                    } else if session.info.id != *id {
                        unresolved.push((id.clone(), super::ProbeIssue::WrongSession));
                    } else {
                        live.push(session);
                    }
                }
                Some(Err(error)) => {
                    unresolved.push((
                        id.clone(),
                        if super::is_refused(&error) {
                            super::ProbeIssue::Refused
                        } else {
                            super::ProbeIssue::Unavailable
                        },
                    ));
                }
                None => unresolved.push((id.clone(), super::ProbeIssue::Unavailable)),
            }
        }
        unresponsive = resolved_unresponsive(&candidates, &unresolved);
    } else {
        let mut results = probe_pool(
            &candidates,
            deadline,
            max_workers,
            fail_spawns,
            |path, _id| {
                let result = list_until(path, deadline);
                let allowances = result
                    .as_ref()
                    .ok()
                    .map(|_| allowances_until(path, deadline));
                (result, allowances)
            },
        );
        for (index, (path, id)) in candidates.iter().enumerate() {
            match results[index].take() {
                Some((Ok(session), allowances)) => {
                    if let Some(Ok(snapshot)) = allowances {
                        live_allowances.push((id.clone(), snapshot));
                    }
                    live.push(session);
                }
                Some((Err(error), _)) => {
                    if super::is_refused(&error) {
                        let _ = std::fs::remove_file(path);
                    } else {
                        unresponsive.push(id.clone());
                    }
                }
                None => unresponsive.push(id.clone()),
            }
        }
    }

    let mut log_observation = super::LogObservation::Readable;
    let (logged, evicted_sessions) = if strict {
        match dir.read_for_ignores() {
            Ok(crate::refusal::log::ObservedLog::MissingAtStat) if !saw_record => {
                log_observation = super::LogObservation::InitiallyAbsent;
                (Vec::new(), 0)
            }
            Ok(crate::refusal::log::ObservedLog::MissingAtStat)
            | Ok(crate::refusal::log::ObservedLog::Vanished) => {
                log_observation = super::LogObservation::Vanished;
                warnings.push(format!(
                    "refusal log {} disappeared during discovery; socketless sessions may be \
                     missing",
                    crate::one_line::path(&dir.record())
                ));
                (Vec::new(), 0)
            }
            Ok(crate::refusal::log::ObservedLog::Present(log)) => {
                if log.written_by_a_newer_version() {
                    log_observation = super::LogObservation::Newer;
                    warnings.push(super::newer_log_warning(dir));
                }
                if let Some(damage) = &log.damaged {
                    log_observation = super::LogObservation::Damaged;
                    warnings.push(super::damaged_log_warning(dir, damage));
                }
                (log.sessions, log.evicted_sessions)
            }
            Err(error) => {
                log_observation = super::LogObservation::Unreadable;
                warnings.push(format!("could not read the refusal log: {error:#}"));
                (Vec::new(), 0)
            }
        }
    } else {
        match dir.read() {
            Ok(log) => {
                if log.written_by_a_newer_version() {
                    warnings.push(super::newer_log_warning(dir));
                }
                if let Some(damage) = &log.damaged {
                    warnings.push(super::damaged_log_warning(dir, damage));
                }
                (log.sessions, log.evicted_sessions)
            }
            Err(error) => {
                warnings.push(format!("could not read the refusal log: {error:#}"));
                (Vec::new(), 0)
            }
        }
    };
    Discovery {
        live,
        logged,
        unresponsive,
        live_allowances,
        evicted_sessions,
        warnings,
        directory,
        log: log_observation,
        unresolved,
        directory_notice,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead as _;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn tiny_session_reply() -> String {
        serde_json::json!({
            "reply": "session",
            "v": 1,
            "session": {
                "info": {"id": "0a1b2c3d", "pid": 1, "started_ms": 0, "socket": true},
                "rev": 1,
                "ended_ms": null,
                "heartbeat_ms": null,
                "suppressed": 0,
                "lost": 0,
                "gap": false,
                "entries": []
            }
        })
        .to_string()
    }

    fn ignores_page_json(page: usize, more: bool) -> String {
        let prefix = if page == 0 { 'a' } else { 'b' };
        let rows: Vec<serde_json::Value> = (0..512)
            .map(|index| {
                serde_json::json!({
                    "name": format!("{prefix}{index:04}.example"),
                    "sources": [{"kind": "tool", "label": "agy", "clipped": false}],
                })
            })
            .collect();
        serde_json::json!({
            "reply": "ignores",
            "v": 5,
            "page": {
                "session": "0a1b2c3d",
                "generation": 0,
                "capabilities": [],
                "rows": rows,
                "more": more,
            }
        })
        .to_string()
    }

    fn spawn_trickle_listener<F>(
        serve: F,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        Arc<AtomicBool>,
        std::thread::JoinHandle<()>,
    )
    where
        F: Fn(&mut std::os::unix::net::UnixStream, usize) + Send + 'static,
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trickle.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut served = 0usize;
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = std::io::BufReader::new(&stream);
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line);
                        serve(&mut stream, served);
                        served += 1;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        (dir, path, stop, handle)
    }

    #[test]
    fn exchange_deadline_is_absolute_against_a_trickling_peer() {
        let reply = format!("{}\n", tiny_session_reply());
        let (_dir, path, stop, handle) = spawn_trickle_listener(move |stream, _| {
            for byte in reply.as_bytes() {
                std::thread::sleep(Duration::from_millis(20));
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                let _ = stream.flush();
            }
        });
        let started = Instant::now();
        let error = exchange_until(
            &path,
            serde_json::json!({"v": 1, "op": "list"}),
            started + Duration::from_millis(250),
        )
        .expect_err("a trickling reply cannot outlast its absolute deadline");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "the whole exchange is bounded, not each read: {elapsed:?}"
        );
        assert!(
            format!("{error:#}").contains("did not answer in time"),
            "{error:#}"
        );
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    #[test]
    fn ignores_outer_deadline_caps_trickling_pagination() {
        let page0 = format!("{}\n", ignores_page_json(0, true));
        let page1 = format!("{}\n", ignores_page_json(1, true));
        let (_dir, path, stop, handle) = spawn_trickle_listener(move |stream, served| {
            if served == 0 {
                let _ = stream.write_all(page0.as_bytes());
                let _ = stream.flush();
            } else {
                for chunk in page1.as_bytes().chunks(4096) {
                    std::thread::sleep(Duration::from_millis(50));
                    if stream.write_all(chunk).is_err() {
                        break;
                    }
                    let _ = stream.flush();
                }
            }
        });
        let started = Instant::now();
        let expected = super::super::SessionId::parse("0a1b2c3d").unwrap();
        let error = ignores_pages_until(&path, &expected, started + Duration::from_millis(500))
            .expect_err("the outer ignores deadline caps the whole pagination");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1_300),
            "the outer deadline interrupts a trickling page: {elapsed:?}"
        );
        assert!(
            format!("{error:#}").contains("did not finish its ignores listing in time"),
            "the outer deadline diagnostic is preserved: {error:#}"
        );
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    #[test]
    fn delayed_write_times_out_without_a_blocking_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("write.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        held.push(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let mut stream = connect(
            &path,
            Deadline::after(Duration::from_secs(1), TimeoutKind::Connect),
        )
        .unwrap();
        // Larger than the socket buffers, so the write cannot finish while the
        // accepted peer never reads.
        let payload = vec![b'x'; 8 * 1024 * 1024];
        let started = Instant::now();
        let error = send_line(
            &path,
            &mut stream,
            &payload,
            Deadline::after(Duration::from_millis(150), TimeoutKind::Write),
        )
        .expect_err("the write deadline bounds a peer that never reads");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "the write must not block past its deadline: {elapsed:?}"
        );
        assert!(
            format!("{error:#}").contains("sending the request")
                && format!("{error:#}").contains("timed out"),
            "{error:#}"
        );
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    #[test]
    fn mutation_receipt_budget_starts_after_a_delayed_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delayed.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let reply = serde_json::json!({
            "reply": "grant",
            "v": 2,
            "result": {"Applied": {
                "destination": "tcp://[203.0.113.10/32]:443",
                "revision": 1,
                "recorded_ms": 0,
            }}
        })
        .to_string()
            + "\n";
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        // Hold the request until the client's large write has
                        // blocked, drain it, then let the receipt arrive after
                        // more than the post-write budget from exchange start.
                        std::thread::sleep(Duration::from_millis(800));
                        let mut reader = std::io::BufReader::new(&stream);
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line);
                        std::thread::sleep(Duration::from_millis(250));
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let request = serde_json::json!({
            "v": 2,
            "op": "grant",
            "pad": "x".repeat(4 * 1024 * 1024),
        });
        let started = Instant::now();
        let reply = exchange_mutation_with(
            &path,
            request,
            Duration::from_secs(1),
            Duration::from_secs(3),
            Duration::from_millis(600),
        )
        .expect("the receipt budget starts after the delayed write finishes");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(900),
            "the test must cross the receipt budget from exchange start: {elapsed:?}"
        );
        assert!(matches!(reply, Reply::Grant { .. }));
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    #[test]
    fn mutation_receipt_deadline_bounds_a_delayed_reply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("receipt.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = std::io::BufReader::new(&stream);
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line);
                        std::thread::sleep(Duration::from_millis(700));
                        let _ = stream.write_all(b"{}\n");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let request = serde_json::json!({"v": 2, "op": "grant", "destination": null});
        let started = Instant::now();
        let error = exchange_mutation_with(
            &path,
            request,
            Duration::from_secs(1),
            Duration::from_millis(500),
            Duration::from_millis(200),
        )
        .expect_err("the receipt deadline bounds a slow mutation reply");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(600),
            "the receipt deadline fires before the peer replies: {elapsed:?}"
        );
        assert!(
            format!("{error:#}").contains("did not answer in time"),
            "{error:#}"
        );
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }

    fn candidates(count: usize) -> Vec<(PathBuf, super::super::SessionId)> {
        (0..count)
            .map(|index| {
                (
                    PathBuf::from(format!("/virtual/{index:08x}.sock")),
                    super::super::SessionId::parse(&format!("{:08x}", 0x1000_0000 + index))
                        .unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn probe_pool_bounds_workers_and_preserves_candidate_order() {
        let candidates = candidates(20);
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let active_probe = Arc::clone(&active);
        let peak_probe = Arc::clone(&peak);
        let results = probe_pool(
            &candidates,
            Instant::now() + Duration::from_secs(5),
            3,
            false,
            |path, _id| {
                let now = active_probe.fetch_add(1, Ordering::SeqCst) + 1;
                peak_probe.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(15));
                active_probe.fetch_sub(1, Ordering::SeqCst);
                path.to_path_buf()
            },
        );
        assert_eq!(results.len(), candidates.len());
        for (index, result) in results.into_iter().enumerate() {
            assert_eq!(
                result.as_ref(),
                Some(&candidates[index].0),
                "results stay in candidate order"
            );
        }
        assert!(
            peak.load(Ordering::SeqCst) <= 3,
            "more workers ran than the bound: {}",
            peak.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn probe_pool_falls_back_when_no_worker_spawns() {
        let candidates = candidates(6);
        let results = probe_pool(
            &candidates,
            Instant::now() + Duration::from_secs(5),
            3,
            true,
            |path, _id| path.to_path_buf(),
        );
        assert_eq!(results.len(), candidates.len());
        for (index, result) in results.into_iter().enumerate() {
            assert_eq!(result, Some(candidates[index].0.clone()));
        }
    }

    struct SessionSocket {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for SessionSocket {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn spawn_session_socket(path: PathBuf, id: String) -> SessionSocket {
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = std::io::BufReader::new(&stream);
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line);
                        let reply = if line.contains("\"op\":\"list\"") {
                            serde_json::json!({
                                "reply": "session", "v": 1,
                                "session": {
                                    "info": {"id": id, "pid": 1, "started_ms": 0, "socket": true},
                                    "rev": 1, "ended_ms": null, "heartbeat_ms": null,
                                    "suppressed": 0, "lost": 0, "gap": false, "entries": []
                                }
                            })
                            .to_string()
                        } else {
                            "{\"reply\":\"allowances\",\"v\":2,\"allowances\":{\"session\":[],\"project\":[]}}".to_owned()
                        };
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.write_all(b"\n");
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        SessionSocket {
            stop,
            handle: Some(handle),
        }
    }

    #[test]
    fn discovery_schedules_more_candidates_than_workers_and_survives_spawn_failure() {
        let root = tempfile::tempdir().unwrap();
        let sessions = root.path().join("ab12cd34ef56.sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = crate::refusal::log::SessionsDir::open(&sessions)
            .unwrap()
            .expect("sessions dir");
        let mut sockets = Vec::new();
        for index in 0..10u32 {
            let id = format!("{:08x}", 0x1000_0000 + index);
            sockets.push(spawn_session_socket(
                dir.socket_path(&super::super::SessionId::parse(&id).unwrap()),
                id,
            ));
        }
        for fail_spawns in [false, true] {
            let legacy = discover_with_pool(
                &dir,
                crate::refusal::feed::now_ms(),
                DiscoveryMode::Legacy,
                2,
                fail_spawns,
                Duration::from_secs(5),
            );
            assert_eq!(legacy.live.len(), 10, "legacy fail_spawns={fail_spawns}");
            assert!(legacy.live_allowances.len() == 10);
            assert!(legacy.unresponsive.is_empty());
            let strict = discover_with_pool(
                &dir,
                crate::refusal::feed::now_ms(),
                DiscoveryMode::Ignores,
                2,
                fail_spawns,
                Duration::from_secs(5),
            );
            assert_eq!(strict.live.len(), 10, "strict fail_spawns={fail_spawns}");
            assert!(strict.unresolved.is_empty());
        }
        drop(sockets);
    }

    #[test]
    fn probe_pool_reports_partial_results_when_the_discovery_deadline_expires() {
        let candidates = candidates(10);
        let results = probe_pool(
            &candidates,
            Instant::now() + Duration::from_millis(60),
            1,
            false,
            |path, _id| {
                std::thread::sleep(Duration::from_millis(25));
                path.to_path_buf()
            },
        );
        assert!(
            results.iter().any(Option::is_none),
            "the deadline must leave unfinished candidates unprobed"
        );
        let probed: Vec<_> = results
            .iter()
            .enumerate()
            .filter(|(_, result)| result.is_some())
            .map(|(index, _)| index)
            .collect();
        let expected: Vec<_> = (0..probed.len()).collect();
        assert_eq!(probed, expected, "candidates are probed in order");
    }
}
