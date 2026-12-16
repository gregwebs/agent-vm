//! The project refusal log: one bounded, host-only file per project.
//!
//! The runtime's own `network.log` dies with its sandbox, so the launcher keeps
//! its own copy of what a project's sessions refused — that copy is what
//! `agent-vm access` reads after a session ends.
//!
//! The store follows ADR-0047/0063's shape (flock plus atomic replace) with one
//! deliberate difference: it may self-heal. A damaged *display* log is set aside
//! and rewritten, because nothing is authorized by it; an authority store must
//! refuse instead. ADR-0064 records why.
//!
//! Writers are serialized by one exclusive `flock` on `refusals.lock`, and each
//! write is a whole read-modify-write, so two sessions in one project can never
//! lose each other's update to a race. Readers take no lock: the atomic rename
//! always leaves a complete file, which is why a reader cannot observe a
//! half-written log.

use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use super::{SessionId, SessionSnapshot, SnapshotFields};
use crate::host_paths::{self, FlockWait};

/// The log's own schema version. A file with a greater one is a newer build's
/// and is never overwritten: this build cannot know what it would destroy.
///
/// An additive field that decodes when absent (an `Option`, or one with
/// `#[serde(default)]`) does not bump it: an older file still decodes and an older
/// build still writes it.
const LOG_VERSION: u32 = 1;
/// Entry and byte bounds for the whole log (AC12). A session is bounded at
/// [`MAX_ENTRIES_PER_SESSION`] on its own, so these bound the number of
/// *sessions* that can be retained.
const MAX_LOG_ENTRIES: usize = 2048;
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// A session with no activity for this long is history, not state.
const RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// A session with no control socket is `running` only while its heartbeat is
/// this fresh (§5).
pub(crate) const HEARTBEAT_STALE_MS: i64 = 90_000;
/// One bounded wait for the writer lock. A session whose log cannot be written
/// within this has no log; that degrades the feed and never fails the launch.
const LOCK_WAIT: Duration = Duration::from_secs(1);
/// Attempts at a session ID whose socket we can actually bind.
const RESERVE_TRIES: usize = 4;

/// The directory holding one project's refusal artefacts.
///
/// Opening it is a decision, not a lookup: it must be a real directory (never a
/// symlink), owned by this euid, with mode exactly 0700. Anything else is not
/// adopted — one notice names it and the session runs without a feed — because a
/// directory with another owner or a looser mode is not a host-only store, and
/// silently using it would put refusal records where the guest may read or
/// rewrite them.
#[derive(Clone, Debug)]
pub(crate) struct SessionsDir {
    path: PathBuf,
    /// The seams `access ignores`'s race tests open. `None` in production, and
    /// per-instance so a hook can never leak into another reader.
    #[cfg(test)]
    hooks: Hooks,
}

/// Test-only observation points in one read of the record.
///
/// `before_record_stat` fires after the directory listing and before the stat, so
/// a test can remove a record the listing just saw. `before_record_open` fires
/// after the stat classified the file and immediately before the bounded open, so
/// a test can remove it in the one window the stat cannot see. Both are plain
/// function pointers: no global flag, no sleep, and no synthetic `Discovery`.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
struct Hooks {
    before_record_stat: Option<fn(&Path)>,
    before_record_open: Option<fn(&Path)>,
}

impl SessionsDir {
    /// Open, creating the directory (mode 0700) when it is absent.
    pub(crate) fn open_or_create(path: &Path) -> Result<Self> {
        match std::fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("creating {}", crate::one_line::path(path)));
            }
        }
        Self::open(path)?.ok_or_else(|| anyhow!("{} vanished", crate::one_line::path(path)))
    }

    /// Open an existing directory, never creating one. `Ok(None)` when absent,
    /// which is what a read-only command needs: asking what a project's sessions
    /// refused must not create the store that would answer.
    pub(crate) fn open(path: &Path) -> Result<Option<Self>> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("stating {}", crate::one_line::path(path)));
            }
        };
        if !metadata.is_dir() {
            bail!(
                "{} is not a directory; agent-vm keeps refusal records in a plain \
                 directory it owns",
                crate::one_line::path(path)
            );
        }
        let euid = host_paths::current_euid();
        if metadata.uid() != euid {
            bail!(
                "{} is owned by uid {}, not by this user (uid {euid}); agent-vm will not \
                 adopt another user's directory",
                crate::one_line::path(path),
                metadata.uid()
            );
        }
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o700 {
            bail!(
                "{} has mode {mode:04o}, not 0700; agent-vm will not adopt a directory other \
                 users can reach",
                crate::one_line::path(path)
            );
        }
        Ok(Some(Self {
            path: path.to_path_buf(),
            #[cfg(test)]
            hooks: Hooks::default(),
        }))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn record(&self) -> PathBuf {
        self.path.join("refusals.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.path.join("refusals.lock")
    }

    pub(crate) fn socket_path(&self, session: &SessionId) -> PathBuf {
        self.path.join(format!("{}.sock", session.as_str()))
    }

    /// The log as it stands. No lock, no creation, and **no mutation**: the
    /// atomic replace always leaves a complete file, so a reader cannot see a
    /// partial one, and repairing it here would be a write dressed as a read.
    ///
    /// Deliberately so: a damaged record exists; a writer takes the lock, sets it
    /// aside and atomically writes a good one; a reader holding the bytes it read
    /// before the writer ran would otherwise rename that *good* file to
    /// `.damaged` and destroy every session's history. [`Self::write`] is the one
    /// place that sets damage aside, and it re-reads under the lock to do it.
    ///
    /// A record this build cannot use is reported as an empty log carrying its
    /// [`Damage`], so a reader can say why rather than pretend the project never
    /// refused anything. A transient failure to open or read the file is not
    /// damage and is returned as an error.
    pub(crate) fn read(&self) -> Result<Log> {
        Ok(self.load()?.into_log())
    }

    /// The same single read, keeping the two kinds of absence apart (#904 R3).
    ///
    /// `read` returns an empty log for both, which is right for a caller that only
    /// wants the rows and wrong for one that must tell "this project never wrote a
    /// record" from "the record it had is gone". Classifications are unchanged: no
    /// second stat, no reread.
    pub(crate) fn read_for_ignores(&self) -> Result<ObservedLog> {
        Ok(match self.load()? {
            Loaded::Absent(Absence::AtStat) => ObservedLog::MissingAtStat,
            Loaded::Absent(Absence::AfterStat) => ObservedLog::Vanished,
            loaded => ObservedLog::Present(loaded.into_log()),
        })
    }

    /// The test seam for R3's second window: after the listing, before the stat.
    #[cfg(test)]
    pub(crate) fn with_before_record_stat_for_test(mut self, hook: fn(&Path)) -> Self {
        self.hooks.before_record_stat = Some(hook);
        self
    }

    /// The test seam for the post-stat, pre-open window.
    #[cfg(test)]
    pub(crate) fn with_before_record_open_for_test(mut self, hook: fn(&Path)) -> Self {
        self.hooks.before_record_open = Some(hook);
        self
    }

    #[cfg(test)]
    pub(crate) fn run_before_record_stat(&self) {
        if let Some(hook) = self.hooks.before_record_stat {
            hook(&self.record());
        }
    }

    /// Decode the record without touching it.
    ///
    /// The version is read first and on its own, so a file a newer build wrote is
    /// recognised from `v` alone — deciding from a full decode would mean a
    /// changed snapshot shape makes a newer file look damaged, and a damaged file
    /// is one this build replaces (AC12: a newer version is never overwritten).
    ///
    /// `Err` is a transient failure to open or read the file: EMFILE, EACCES, EIO.
    /// It is not damage, and treating it as damage would set aside a log that is
    /// perfectly good.
    fn load(&self) -> Result<Loaded> {
        let record = self.record();
        match std::fs::symlink_metadata(&record) {
            Ok(metadata) if !metadata.is_file() => {
                return Ok(Loaded::Damaged(Damage::NotAFile(metadata.file_type())));
            }
            Ok(metadata) if metadata.len() > MAX_LOG_BYTES => {
                return Ok(Loaded::Damaged(Damage::TooLarge));
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Loaded::Absent(Absence::AtStat));
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("stating {}", crate::one_line::path(&record)));
            }
        }
        // The metadata above classified a file; this is the one window between
        // that classification and the open, and a test can open it.
        #[cfg(test)]
        if let Some(hook) = self.hooks.before_record_open {
            hook(&record);
        }
        let bytes = match host_paths::read_optional_bounded_regular_file_no_follow(
            &record,
            MAX_LOG_BYTES,
        ) {
            Ok(Some(bytes)) => bytes,
            // It vanished between the stat and the open, or a transient failure
            // interrupted the read: neither is damage.
            Ok(None) => return Ok(Loaded::Absent(Absence::AfterStat)),
            Err(error) => return Err(error),
        };
        let v = match serde_json::from_slice::<Version>(&bytes) {
            Ok(version) => version.v,
            Err(_) => return Ok(Loaded::Damaged(Damage::Undecodable)),
        };
        if v > LOG_VERSION {
            return Ok(Loaded::Newer(decode_newer(&bytes)));
        }
        if v < LOG_VERSION {
            return Ok(Loaded::Damaged(Damage::OlderVersion(v)));
        }
        match serde_json::from_slice::<LogFileRead>(&bytes) {
            Ok(file) => Ok(Loaded::Current(Log {
                evicted_sessions: file.evicted_sessions,
                sessions: file.sessions.into_iter().map(Into::into).collect(),
                writable: true,
                damaged: None,
            })),
            Err(_) => Ok(Loaded::Damaged(Damage::Undecodable)),
        }
    }

    /// Move a damaged record out of the way so the next write can start over.
    ///
    /// `rename` is atomic, so a concurrent reader sees either the damaged file or
    /// none; the suffix keeps the evidence instead of deleting it. Only
    /// [`Self::write`] and [`Self::reserve`] call this, and only under the log
    /// lock and after re-reading: a reader must never rename a file a writer has
    /// already replaced.
    fn set_aside(&self) {
        let damaged = self.path.join("refusals.json.damaged");
        if let Err(error) = std::fs::rename(self.record(), &damaged) {
            tracing::warn!(
                "could not set aside the damaged refusal log {}: {error}",
                crate::one_line::path(&self.record())
            );
        }
    }

    /// Upsert `own`, prune, evict, and replace the record atomically.
    ///
    /// `own` is this process's session, and it is never pruned or evicted: the
    /// session that is writing is the one a reader is watching.
    pub(crate) fn write(&self, own: &SessionSnapshot, now_ms: i64) -> Result<WriteReport> {
        let lock = host_paths::open_lock_file(&self.lock_path())?;
        if host_paths::flock_exclusive_within(&lock, LOCK_WAIT, |_| {})? == FlockWait::TimedOut {
            bail!("the refusal log is locked by another session");
        }
        let mut log = match self.load()? {
            Loaded::Absent(_) => Log::empty(),
            Loaded::Current(log) => log,
            // A newer build's log may hold fields this one would silently drop.
            Loaded::Newer(log) => log,
            Loaded::Damaged(damage) => {
                // The one place damage is set aside, and it is under the lock, so
                // no reader can have renamed the file this decision is about.
                self.set_aside();
                Log {
                    damaged: Some(damage),
                    ..Log::empty()
                }
            }
        };
        if !log.writable {
            // One warning, and never an overwrite.
            return Ok(WriteReport {
                evicted_sessions: log.evicted_sessions,
                warning: Some(format!(
                    "{} was written by a newer agent-vm; not updating it",
                    crate::one_line::path(&self.record())
                )),
            });
        }
        let repaired = log.damaged.take().map(|damage| {
            format!(
                "the refusal log could not be used ({damage}); it was kept as {} and replaced",
                crate::one_line::path(&self.path.join("refusals.json.damaged"))
            )
        });

        log.upsert(own);
        log.prune(now_ms, own.info.id.as_str(), &self.path);
        let evicted = log.evict(own.info.id.as_str());
        log.evicted_sessions = log.evicted_sessions.saturating_add(evicted);

        let bytes = log.encode()?;
        if bytes.len() as u64 > MAX_LOG_BYTES {
            // The writer's own session is bounded at 1 MiB, so reaching this
            // means the accounting above is wrong and a larger file would be a
            // silent truncation for a reader.
            bail!("the refusal log would exceed {MAX_LOG_BYTES} bytes");
        }
        host_paths::atomic_write(&self.record(), &bytes, 0o600)
            .with_context(|| format!("writing {}", crate::one_line::path(&self.record())))?;
        Ok(WriteReport {
            evicted_sessions: log.evicted_sessions,
            warning: repaired,
        })
    }

    /// Reserve a session ID and write the empty session, all under the log lock.
    ///
    /// Reserving under the lock is what makes "unique within a project" true
    /// rather than likely: two launchers starting at the same instant contend on
    /// the same lock, so the second sees the first's write. `bind` gets each
    /// candidate and may refuse it (the socket name is taken by a live session
    /// whose log entry is gone); a candidate that collides is redrawn.
    ///
    /// `Ok(None)` when the lock could not be taken: the session then has no log,
    /// and one notice says so. It never fails the launch (AC14).
    pub(crate) fn reserve<T>(
        &self,
        now_ms: i64,
        pid: u32,
        socket: bool,
        bind: impl FnMut(&SessionId) -> std::io::Result<T>,
    ) -> Result<Option<Reserved<T>>> {
        self.reserve_drawn(now_ms, pid, socket, SessionId::generate, bind)
    }

    /// Test-only adapter to [`Self::reserve_drawn`], keeping the production
    /// helper private while letting a deterministic collision test force draws.
    #[cfg(test)]
    pub(crate) fn reserve_drawn_for_tests<T>(
        &self,
        now_ms: i64,
        pid: u32,
        socket: bool,
        draw: impl FnMut() -> SessionId,
        bind: impl FnMut(&SessionId) -> std::io::Result<T>,
    ) -> Result<Option<Reserved<T>>> {
        self.reserve_drawn(now_ms, pid, socket, draw, bind)
    }

    /// [`Self::reserve`] with the draw injected, so a test can force the two
    /// collision candidates — an ID the log already holds and an ID whose socket
    /// name is taken — that the draw is otherwise free to skip.
    fn reserve_drawn<T>(
        &self,
        now_ms: i64,
        pid: u32,
        socket: bool,
        mut draw: impl FnMut() -> SessionId,
        mut bind: impl FnMut(&SessionId) -> std::io::Result<T>,
    ) -> Result<Option<Reserved<T>>> {
        let lock = host_paths::open_lock_file(&self.lock_path())?;
        if host_paths::flock_exclusive_within(&lock, LOCK_WAIT, |_| {})? == FlockWait::TimedOut {
            return Ok(None);
        }
        let mut log = match self.load()? {
            Loaded::Absent(_) => Log::empty(),
            Loaded::Newer(_) => return Ok(None),
            Loaded::Damaged(damage) => {
                self.set_aside();
                Log {
                    damaged: Some(damage),
                    ..Log::empty()
                }
            }
            Loaded::Current(log) => log,
        };
        for _ in 0..RESERVE_TRIES {
            let id = draw();
            if log.contains(id.as_str()) || self.socket_path(&id).exists() {
                continue;
            }
            let bound = match bind(&id) {
                Ok(bound) => bound,
                // Another process took the socket name between the check and
                // the bind: redraw rather than adopt a name that is not ours.
                Err(error) if error.kind() == ErrorKind::AddrInUse => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("binding {}", crate::one_line::path(&self.socket_path(&id)))
                    });
                }
            };
            let snapshot = SessionSnapshot::new(super::SessionInfo {
                id,
                pid,
                started_ms: now_ms,
                socket,
            });
            log.upsert(&snapshot);
            log.prune(now_ms, snapshot.info.id.as_str(), &self.path);
            let bytes = log.encode()?;
            host_paths::atomic_write(&self.record(), &bytes, 0o600)
                .with_context(|| format!("writing {}", crate::one_line::path(&self.record())))?;
            return Ok(Some(Reserved { snapshot, bound }));
        }
        bail!("could not reserve a session ID free of a live socket")
    }
}

/// A reserved session and whatever `reserve` bound for it.
pub(crate) struct Reserved<T> {
    pub(crate) snapshot: SessionSnapshot,
    pub(crate) bound: T,
}

/// What one write changed, for the notice the launcher may print.
pub(crate) struct WriteReport {
    pub(crate) evicted_sessions: u64,
    pub(crate) warning: Option<String>,
}

/// The log's content, decoded.
#[derive(Debug)]
pub(crate) struct Log {
    pub(crate) evicted_sessions: u64,
    pub(crate) sessions: Vec<SessionSnapshot>,
    writable: bool,
    /// Why this build could not use the record, when it could not. A reader
    /// reports it; the writer that repairs it reports it in [`WriteReport`].
    pub(crate) damaged: Option<Damage>,
}

impl Log {
    /// True when the file was written by a build newer than this one — the only
    /// reason a log is not writable back. Its rows are read; the file itself is
    /// never replaced ([`SessionsDir::write`]), so a reader has to say so.
    pub(crate) fn written_by_a_newer_version(&self) -> bool {
        !self.writable
    }

    fn empty() -> Self {
        Self {
            evicted_sessions: 0,
            sessions: Vec::new(),
            writable: true,
            damaged: None,
        }
    }

    /// Only the eviction tests build a log without a file: the ordering rule is
    /// what they are about, and a file would only add I/O.
    #[cfg(test)]
    fn new(evicted_sessions: u64, sessions: Vec<SessionSnapshot>) -> Self {
        Self {
            evicted_sessions,
            sessions,
            ..Self::empty()
        }
    }

    fn contains(&self, sid: &str) -> bool {
        self.sessions
            .iter()
            .any(|session| session.info.id.as_str() == sid)
    }

    fn upsert(&mut self, own: &SessionSnapshot) {
        match self
            .sessions
            .iter_mut()
            .find(|session| session.info.id == own.info.id)
        {
            Some(slot) => *slot = own.clone(),
            None => self.sessions.push(own.clone()),
        }
    }

    /// Drop sessions that are history or that no longer exist.
    ///
    /// `own` is never pruned. The idle rule is the retention bound AC12 states;
    /// the other three drop an entry that says nothing a reader could act on: an
    /// ended session with no refusals, a socketless session whose heartbeat
    /// stopped, and a session whose socket file is gone.
    fn prune(&mut self, now_ms: i64, own: &str, dir: &Path) {
        self.sessions.retain(|session| {
            if session.info.id.as_str() == own {
                return true;
            }
            let idle = now_ms.saturating_sub(activity_ms(session));
            if idle > RETENTION_MS {
                return false;
            }
            if !session.entries.is_empty() {
                return true;
            }
            if session.ended_ms.is_some() {
                return false;
            }
            if session.info.socket && socket_gone(dir, session.info.id.as_str()) {
                // It claimed a socket, the socket is gone, and it refused
                // nothing: either it never got as far as serving (every
                // pre-create failure looks like this) or it was killed while
                // empty. Either way there is nothing a reader could act on, and
                // keeping it spends the 2 MiB bound on 30 days of empty record.
                return false;
            }
            match (session.info.socket, session.heartbeat_ms) {
                (true, _) => true,
                (false, Some(beat)) => now_ms.saturating_sub(beat) <= HEARTBEAT_STALE_MS,
                (false, None) => false,
            }
        });
    }

    /// Evict whole other sessions until the log fits, most-disposable first.
    ///
    /// Deterministic: one ordering, computed once, then taken from the front. An
    /// evicted *live* session is restored whole by its owner's next write, which
    /// is why evicting it is safe at all (AC12).
    ///
    /// Only a victim that can never come back is counted. Five full live sessions
    /// do not fit at once, so every write evicts one and its owner's next write
    /// puts it back: counting those made `evicted_sessions` climb without bound on
    /// an ordinary project, and the footer — which says a record is *gone* — said
    /// so about records that were all still there. A session that has not ended may
    /// still be writing, so its eviction is not counted; the cost is a session
    /// whose launcher died and whose record was evicted being uncounted, against an
    /// unbounded overcount on every healthy project.
    fn evict(&mut self, own: &str) -> u64 {
        let mut evicted = 0;
        loop {
            let over_entries = self.total_entries() > MAX_LOG_ENTRIES;
            let over_bytes = self.encoded_len() > MAX_LOG_BYTES;
            if !over_entries && !over_bytes {
                return evicted;
            }
            let Some(victim) = self
                .sessions
                .iter()
                .enumerate()
                .filter(|(_, session)| session.info.id.as_str() != own)
                .min_by(|(_, a), (_, b)| eviction_order(a, b))
                .map(|(position, _)| position)
            else {
                return evicted;
            };
            let removed = self.sessions.remove(victim);
            if removed.ended_ms.is_some() {
                evicted += 1;
            }
        }
    }

    fn total_entries(&self) -> usize {
        self.sessions.iter().map(|s| s.entries.len()).sum()
    }

    fn encoded_len(&self) -> u64 {
        self.encode()
            .map(|bytes| bytes.len() as u64)
            .unwrap_or(u64::MAX)
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let file = LogFile {
            v: LOG_VERSION,
            evicted_sessions: self.evicted_sessions,
            sessions: self.sessions.clone(),
        };
        serde_json::to_vec(&file).context("encoding the refusal log")
    }
}

/// Whether `<sid>.sock` is gone from `dir`.
///
/// The hidden name counts too: a session binds `<sid>.sock.tmp` and renames it
/// into place, so between its reservation's write and that rename its visible
/// socket does not exist yet. Without this, another session writing in that
/// window would prune the reservation as an empty session with no socket.
///
/// Only a `NotFound` answer counts: the rule prunes a session whose socket is
/// *gone*, so a directory that cannot be read keeps the record rather than
/// dropping one that may still be reachable.
fn socket_gone(dir: &Path, sid: &str) -> bool {
    [format!("{sid}.sock"), format!("{sid}.sock.tmp")]
        .into_iter()
        .all(|name| match std::fs::symlink_metadata(dir.join(name)) {
            Ok(_) => false,
            Err(error) => error.kind() == ErrorKind::NotFound,
        })
}

/// When this session was last doing anything at all.
pub(crate) fn activity_ms(session: &SessionSnapshot) -> i64 {
    let entries = session
        .entries
        .iter()
        .map(|entry| entry.last_ms)
        .max()
        .unwrap_or(session.info.started_ms);
    entries
        .max(session.info.started_ms)
        .max(session.heartbeat_ms.unwrap_or(i64::MIN))
        .max(session.ended_ms.unwrap_or(i64::MIN))
}

/// `(disposability rank, activity)` for eviction: ended first, then a session
/// that ended without telling anyone, then a live one; oldest activity first.
fn eviction_key(session: &SessionSnapshot) -> (u8, i64) {
    let rank = if session.ended_ms.is_some() {
        // Ended and said so: nothing can still be listening.
        0
    } else if !session.info.socket {
        // No control socket: whether it is `running (no control socket)` or
        // `ended (unclean)` depends on a heartbeat that only gets staler, so it
        // goes before any session that can still answer.
        1
    } else {
        2
    };
    (rank, activity_ms(session))
}

fn eviction_order(a: &SessionSnapshot, b: &SessionSnapshot) -> std::cmp::Ordering {
    eviction_key(a)
        .cmp(&eviction_key(b))
        // Ties are broken by ID so two runs over the same log agree.
        .then_with(|| a.info.id.as_str().cmp(b.info.id.as_str()))
}

/// The on-disk shape. `v` decides whether this build may write the file.
#[derive(Serialize)]
struct LogFile {
    v: u32,
    #[serde(default)]
    evicted_sessions: u64,
    #[serde(default)]
    sessions: Vec<SessionSnapshot>,
}

/// The same shape as **read**. Its sessions decode with the raw mark decoder: this
/// is a directly driven parser, and a raw capture is a textual skip, so a mark this
/// build cannot read — a number outside the float range, or any depth of nesting —
/// costs the mark and never the file (ADR-0088 B4). The socket wire cannot do that:
/// its tagged envelope buffers the payload first, so it walks the value instead.
#[derive(Deserialize)]
struct LogFileRead {
    #[allow(dead_code)]
    v: u32,
    #[serde(default)]
    evicted_sessions: u64,
    #[serde(default)]
    sessions: Vec<SnapshotFields<crate::ignores::RawMark>>,
}

/// Just the version, so a newer file is recognised from `v` alone.
#[derive(Deserialize)]
struct Version {
    v: u32,
}

/// Why a read found no file.
///
/// The two are not the same fact: `AtStat` is a project that has never written a
/// record, and `AfterStat` is one whose record was there when the listing saw it
/// and gone when the open reached it. Nothing is inferred by a second stat or a
/// reread: the open's own `Ok(None)` is the evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Absence {
    AtStat,
    AfterStat,
}

/// What one strict read found, with the absence kinds kept apart (#904 R3).
pub(crate) enum ObservedLog {
    /// The stat found no record.
    MissingAtStat,
    /// The record was there, and the bounded open found it gone.
    Vanished,
    /// A record this build can use, or one it can only partly read; `into_log`
    /// already applied the newer/damaged classification.
    Present(Log),
}

/// What one read of the record found.
enum Loaded {
    Absent(Absence),
    /// This build's version, decoded whole.
    Current(Log),
    /// A newer build's version. Carries whatever of it still decodes, and is
    /// never written over.
    Newer(Log),
    /// Not a log this build can use. Nothing has been done about it: only a
    /// writer, under the lock, may set it aside.
    Damaged(Damage),
}

impl Loaded {
    /// The log a reader sees for this result, with the classifications `read` has
    /// always applied. Shared with [`SessionsDir::read_for_ignores`] so the two
    /// entry points cannot disagree about a newer or damaged record.
    fn into_log(self) -> Log {
        match self {
            Loaded::Absent(_) => Log::empty(),
            Loaded::Current(log) => log,
            Loaded::Newer(log) => Log {
                writable: false,
                ..log
            },
            Loaded::Damaged(damage) => Log {
                damaged: Some(damage),
                ..Log::empty()
            },
        }
    }
}

/// Why the record is not a log this build can use.
///
/// The list is the whole of what counts as damage. A *transient* failure —
/// EMFILE, EACCES, EIO — is not on it: a log nobody could open this instant is
/// not a log to rename away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Damage {
    /// A symlink, a directory, a socket or anything else that is not a plain
    /// file. Following one would read a file this build does not own.
    NotAFile(std::fs::FileType),
    /// Past [`MAX_LOG_BYTES`]: not a log this build wrote, and reading it would
    /// cost unbounded memory.
    TooLarge,
    /// Not JSON, or JSON without a version this build can read.
    Undecodable,
    /// A version below this build's. Reported as damage rather than migrated: no
    /// earlier on-disk version of this log ever existed, so a lower `v` is not
    /// something this build can interpret.
    OlderVersion(u32),
}

impl std::fmt::Display for Damage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAFile(kind) => write!(f, "it is not a regular file ({kind:?})"),
            Self::TooLarge => write!(f, "it is larger than {MAX_LOG_BYTES} bytes"),
            Self::Undecodable => f.write_str("it is not a refusal log this version can read"),
            Self::OlderVersion(v) => {
                write!(
                    f,
                    "it declares version {v}, and this version writes {LOG_VERSION}"
                )
            }
        }
    }
}

/// A newer build's log, decoded as far as this build can.
///
/// Best effort by design: the point of reading `v` first is that a changed
/// snapshot shape no longer turns a newer file into "damaged" and therefore into
/// a file this build replaces. Whatever does not decode is dropped from the
/// *display*, never from the file.
fn decode_newer(bytes: &[u8]) -> Log {
    // Two decodes rather than one, so a session whose shape changed costs the
    // session list and not the eviction count as well.
    #[derive(Deserialize, Default)]
    struct Counters {
        #[serde(default)]
        evicted_sessions: u64,
    }
    #[derive(Deserialize, Default)]
    struct Sessions {
        #[serde(default)]
        sessions: Vec<crate::refusal::SnapshotFields<crate::ignores::RawMark>>,
    }
    let counters = serde_json::from_slice::<Counters>(bytes).unwrap_or_default();
    let sessions = serde_json::from_slice::<Sessions>(bytes).unwrap_or_default();
    Log {
        evicted_sessions: counters.evicted_sessions,
        sessions: sessions.sessions.into_iter().map(Into::into).collect(),
        writable: false,
        damaged: None,
    }
}

#[cfg(test)]
mod tests;
