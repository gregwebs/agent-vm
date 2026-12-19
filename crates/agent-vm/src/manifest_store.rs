//! The container and write kernel shared by project manifest stores.
//!
//! `allowances.json` and `ignores.json` are different authorities with different
//! schemas, labels and record identities, but their file contract is one: a
//! nonblocking no-follow open, trust before version, version before size,
//! bounded decode, and a read-lock-recheck-replace writer under a separate lock.
//! Those decisions and their sentences were two copies; this module is the one
//! copy. Each store owns only its schema, record identity and user-facing labels.

use std::{
    fs::FileType,
    io::ErrorKind,
    marker::PhantomData,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use crate::authority_manifest::{
    self, Attempt, ManifestDamage, ManifestPolicy, ManifestProblem, Measured, error_line,
    not_a_file_clause,
};
use crate::config;
use crate::config_authority::{AuthorityRefusal, DirFacts, raw_mode_u32};
use crate::host_paths::{
    FlockWait, atomic_write, current_euid, flock_exclusive_within, open_lock_file,
    open_regular_no_follow_checkpointed,
};

pub(crate) const MAX_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_RECORDS: usize = 4096;
pub(crate) const VERSION: u32 = 1;
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// What a store owns: its file names, wording, bounds and schema codec.
pub(crate) trait StoreSpec: Clone + std::fmt::Debug + 'static {
    type Record;

    const FILE: &'static str;
    const LOCK_FILE: &'static str;
    /// The noun used in every write refusal, e.g. `project allowance store`.
    const LABEL: &'static str;
    /// The prefix of the stopped-write line.
    const STOPPED_LABEL: &'static str;
    /// The prefix of the host lookup failure notice.
    const NOT_READ_LABEL: &'static str;
    const MAX_BYTES: u64;
    const MAX_RECORDS: usize;
    const POLICY: ManifestPolicy;

    fn decode(bytes: &[u8], mode: u32) -> Read<Self::Record>;
    fn encode(records: &[Self::Record]) -> Result<Vec<u8>, WriteError<Self>>;
}

/// One store's classification of the file it found.
pub(crate) enum Read<R> {
    Absent,
    Current { records: Vec<R>, mode: u32 },
    Newer { v: u32, records: Vec<R> },
    NotUsed(Problem),
}

/// Why a file that exists is not in force.
#[derive(Debug)]
pub(crate) enum Problem {
    Damaged(Damage),
    Untrusted(AuthorityRefusal),
    Unreadable(String),
    Unsettled,
}

impl Problem {
    pub(crate) fn into_write_error<S: StoreSpec>(self) -> WriteError<S> {
        match self {
            Self::Untrusted(refusal) => WriteError::Untrusted(refusal),
            Self::Damaged(damage) => WriteError::Damaged(damage),
            Self::Unreadable(error) => WriteError::Unreadable(error),
            Self::Unsettled => WriteError::Unsettled,
        }
    }
}

impl From<ManifestProblem> for Problem {
    fn from(problem: ManifestProblem) -> Self {
        match problem {
            ManifestProblem::Untrusted(refusal) => Self::Untrusted(refusal),
            ManifestProblem::Damaged(damage) => Self::Damaged(damage.into()),
            ManifestProblem::Unreadable(error) => Self::Unreadable(error),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Damage {
    NotAFile(FileType),
    TooLarge,
    Undecodable,
    OlderVersion(u32),
    Invalid(&'static str),
}

impl Damage {
    pub(crate) fn clause(&self) -> String {
        match self {
            Self::NotAFile(kind) => not_a_file_clause(kind.is_dir()),
            Self::TooLarge => ManifestDamage::TooLarge.clause(MAX_BYTES),
            Self::Undecodable => ManifestDamage::Undecodable.clause(MAX_BYTES),
            Self::OlderVersion(v) => ManifestDamage::OlderVersion(*v).clause(MAX_BYTES),
            Self::Invalid(reason) => (*reason).to_owned(),
        }
    }
}

impl From<ManifestDamage> for Damage {
    fn from(damage: ManifestDamage) -> Self {
        match damage {
            ManifestDamage::TooLarge => Self::TooLarge,
            ManifestDamage::Undecodable => Self::Undecodable,
            ManifestDamage::OlderVersion(v) => Self::OlderVersion(v),
        }
    }
}

/// What a writer decided to do with the records it read.
pub(crate) enum Decision<D> {
    Unchanged(D),
    Replace(D),
}

/// The trust decision's euid and the three checkpoints one write exposes to its
/// tests, in one value.
pub(crate) struct WriteProbe<C, U, A> {
    pub(crate) euid: u32,
    pub(crate) on_contention: C,
    pub(crate) under_lock: U,
    pub(crate) after_open: A,
}

fn no_op_contention(_: std::time::Duration) {}
fn no_op() {}

impl Default for WriteProbe<fn(std::time::Duration), fn(), fn()> {
    fn default() -> Self {
        Self {
            euid: current_euid(),
            on_contention: no_op_contention,
            under_lock: no_op,
            after_open: no_op,
        }
    }
}

/// Why a write did not happen. Every store refusal but `Full` leaves the file
/// exactly as it was; `Full` decides before touching it. `Stopped` is the one
/// outcome that did not come from the store, so the file's state is unobserved.
#[derive(Debug)]
pub(crate) enum WriteError<S: StoreSpec> {
    NoHome(String),
    NoStore,
    NonUtf8ProjectPath,
    NonAbsoluteProjectPath,
    ProjectIdentityMismatch,
    Untrusted(AuthorityRefusal),
    Damaged(Damage),
    Newer {
        v: u32,
    },
    Unreadable(String),
    Unsettled,
    LockBusy(String),
    LockUnopenable(String),
    Full,
    Stopped(String),
    #[doc(hidden)]
    #[allow(dead_code)]
    _Schema(PhantomData<S>),
}

impl<S: StoreSpec> WriteError<S> {
    /// One escaped line, for a terminal. The caller owns the framing.
    pub(crate) fn line(&self) -> String {
        let label = S::LABEL;
        let text = match self {
            Self::NoHome(error) => format!("no {label}: {error}"),
            Self::NoStore => format!("this command has no {label}"),
            Self::NonUtf8ProjectPath => {
                "the project path is not valid UTF-8, so it cannot name a record".to_owned()
            }
            Self::NonAbsoluteProjectPath => {
                "the project path is not absolute, so it cannot name a record".to_owned()
            }
            Self::ProjectIdentityMismatch => {
                "the project identity is not the SHA-256 of its path".to_owned()
            }
            Self::Untrusted(refusal) => format!(
                "the {label} is not trusted: {}",
                crate::authority_manifest::refusal_clause(refusal)
            ),
            Self::Damaged(damage) => format!(
                "the {label} could not be used ({}); this version does not repair it — move it aside to start over",
                damage.clause()
            ),
            Self::Newer { v } => format!(
                "the {label} was written by a newer agent-vm (version {v}) and is not replaced by this version"
            ),
            Self::Unreadable(error) => format!("the {label} could not be read ({error})"),
            Self::Unsettled => {
                format!("the {label} kept changing while it was read; nothing was written")
            }
            Self::LockBusy(error) => {
                format!("the {label} is busy ({error}); nothing was written")
            }
            Self::LockUnopenable(error) => {
                let lock_file = S::LOCK_FILE;
                format!(
                    "the {label}'s lock file {lock_file} could not be opened ({error}); nothing was written — waiting will not help, so check that directory's permissions and that {lock_file} is a regular file this user owns"
                )
            }
            Self::Full => format!(
                "the {label} is full (limit {} records or {} bytes); nothing was written",
                S::MAX_RECORDS,
                S::MAX_BYTES
            ),
            Self::Stopped(error) => format!("{}: {error}", S::STOPPED_LABEL),
            Self::_Schema(_) => unreachable!(),
        };
        crate::one_line::text(&text).to_string()
    }
}

impl<S: StoreSpec> std::fmt::Display for WriteError<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.line())
    }
}

/// One directory-probe failure. `ENOTDIR` is the directory refusal for both
/// verbs; every other failure is the host refusing the probe.
fn classify_dir_error<S: StoreSpec>(error: &std::io::Error) -> WriteError<S> {
    if error.kind() == ErrorKind::NotADirectory {
        WriteError::Untrusted(AuthorityRefusal::DirNotDirectory)
    } else {
        WriteError::Unreadable(error_line(error))
    }
}

/// A project path as the record's `path` column spells it, or the writer's
/// refusal. The check runs before a lock is opened, so the refusal creates
/// nothing.
pub(crate) fn utf8_project_path<S: StoreSpec>(path: &Path) -> Result<&str, WriteError<S>> {
    path.to_str().ok_or(WriteError::NonUtf8ProjectPath)
}

/// The shared store container: one resolved directory and every read/write step
/// whose order is a security property.
#[derive(Clone, Debug)]
pub(crate) struct StoreCore<S: StoreSpec> {
    dir: PathBuf,
    #[cfg(test)]
    writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    _schema: PhantomData<S>,
}

impl<S: StoreSpec> StoreCore<S> {
    pub(crate) fn host() -> anyhow::Result<Option<Self>> {
        Ok(config::host_home_dir()?
            .map(|home| Self::in_dir(home.join(config::USER_CONFIG_DIR_RELATIVE))))
    }

    fn in_dir(dir: PathBuf) -> Self {
        Self {
            dir,
            #[cfg(test)]
            writes: Default::default(),
            _schema: PhantomData,
        }
    }

    #[cfg(test)]
    pub(crate) fn at(dir: &Path) -> Self {
        Self::in_dir(dir.to_owned())
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn file(&self) -> PathBuf {
        self.dir.join(S::FILE)
    }

    pub(crate) fn lock_path(&self) -> PathBuf {
        self.dir.join(S::LOCK_FILE)
    }

    pub(crate) fn read(&self) -> Read<S::Record> {
        self.read_with(current_euid(), || {})
    }

    /// [`Self::read`] with the trust decision's euid and the reopen rule's
    /// checkpoint injected.
    pub(crate) fn read_with(&self, euid: u32, mut after_open: impl FnMut()) -> Read<S::Record> {
        let file = self.file();
        authority_manifest::read_settled(|| {
            // `lstat` first, so the kinds a `stat` would follow or a read would
            // block on — a symlink, a directory, a FIFO, a socket — are decided
            // without opening anything. A FIFO is never opened.
            let stated = match std::fs::symlink_metadata(&file) {
                Ok(stated) => stated,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Attempt::Done(Read::Absent);
                }
                Err(error) => {
                    return Attempt::Done(Read::NotUsed(Problem::Unreadable(error_line(&error))));
                }
            };
            if stated.file_type().is_symlink() {
                return Attempt::Done(Read::NotUsed(Problem::Untrusted(
                    AuthorityRefusal::ThroughSymlink,
                )));
            }
            if !stated.is_file() {
                return Attempt::Done(Read::NotUsed(Problem::Damaged(Damage::NotAFile(
                    stated.file_type(),
                ))));
            }
            // Open, then classify in the order the distinctions require:
            // an unlinked descriptor is a rename (retried, AC7), then trust,
            // then version, then size, then the strict decode.
            let opened = match open_regular_no_follow_checkpointed(&file, &mut after_open) {
                Ok(Some(opened)) => opened,
                Ok(None) => {
                    return Attempt::Done(Read::NotUsed(Problem::Untrusted(
                        AuthorityRefusal::ThroughSymlink,
                    )));
                }
                Err(error) => {
                    return Attempt::Done(Read::NotUsed(Problem::Unreadable(error_line(&error))));
                }
            };
            let dir = || {
                std::fs::metadata(&self.dir)
                    .map(|dir| DirFacts {
                        is_dir: dir.is_dir(),
                        uid: dir.uid(),
                        mode: dir.mode(),
                    })
                    .map_err(|error| ManifestProblem::Unreadable(error_line(&error)))
            };
            authority_manifest::classify_opened(opened, dir, euid, &S::POLICY).map(|result| {
                match result {
                    Ok(Measured::Bytes { bytes, facts }) => {
                        S::decode(&bytes, raw_mode_u32(facts.mode) & 0o777)
                    }
                    Ok(Measured::OversizedNewer { v }) => Read::Newer {
                        v,
                        records: Vec::new(),
                    },
                    Err(problem) => Read::NotUsed(problem.into()),
                }
            })
        })
        .unwrap_or(Read::NotUsed(Problem::Unsettled))
    }

    /// Create the store's own directory at 0700 if it is absent. A read never
    /// creates it.
    pub(crate) fn ensure_directory(&self) -> Result<(), WriteError<S>> {
        match std::fs::metadata(&self.dir) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&self.dir)
                    .map_err(|error| classify_dir_error::<S>(&error))
            }
            Err(error) => Err(classify_dir_error::<S>(&error)),
        }
    }

    /// Whether the directory exists, classifying a non-directory path as the
    /// directory refusal rather than "no store to change".
    pub(crate) fn directory_present(&self) -> Result<bool, WriteError<S>> {
        match std::fs::metadata(&self.dir) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(classify_dir_error::<S>(&error)),
        }
    }

    /// One writer's whole sequence, and the only copy of it.
    ///
    /// The order is the security property (ADR-0065 Constraint 1): verify the
    /// directory, lock, verify again under the lock, read the store through the
    /// reader's own state machine, let the caller decide, and only then replace
    /// the file atomically.
    pub(crate) fn with_records_locked<D, C, U, A>(
        &self,
        probe: WriteProbe<C, U, A>,
        decide: impl FnOnce(&mut Vec<S::Record>) -> Decision<D>,
    ) -> Result<D, WriteError<S>>
    where
        C: FnMut(std::time::Duration),
        U: FnOnce(),
        A: FnMut(),
    {
        let WriteProbe {
            euid,
            mut on_contention,
            under_lock,
            mut after_open,
        } = probe;
        self.verify_directory(euid)?;
        let lock = self.lock(&mut on_contention)?;
        under_lock();
        // Under the lock, because the directory could have been replaced while
        // we waited: the check that matters is the one on the inode we now hold.
        self.verify_directory(euid)?;
        let mut records = match self.read_with(euid, &mut after_open) {
            Read::Absent => Vec::new(),
            Read::Current { records, .. } => records,
            Read::Newer { v, .. } => return Err(WriteError::Newer { v }),
            Read::NotUsed(problem) => return Err(problem.into_write_error()),
        };
        match decide(&mut records) {
            Decision::Unchanged(outcome) => {
                drop(lock);
                Ok(outcome)
            }
            Decision::Replace(outcome) => {
                let bytes = S::encode(&records)?;
                atomic_write(&self.file(), &bytes, 0o600)
                    .map_err(|error| WriteError::Unreadable(error_line(&error)))?;
                drop(lock);
                Ok(outcome)
            }
        }
    }

    fn verify_directory(&self, euid: u32) -> Result<(), WriteError<S>> {
        let metadata =
            std::fs::metadata(&self.dir).map_err(|error| classify_dir_error::<S>(&error))?;
        match crate::config_authority::authority_dir_refusal(
            DirFacts {
                is_dir: metadata.is_dir(),
                uid: metadata.uid(),
                mode: metadata.mode(),
            },
            euid,
        ) {
            Some(refusal) => Err(WriteError::Untrusted(refusal)),
            None => Ok(()),
        }
    }

    fn lock(
        &self,
        mut on_contention: impl FnMut(std::time::Duration),
    ) -> Result<std::fs::File, WriteError<S>> {
        let lock = open_lock_file(&self.lock_path())
            .map_err(|error| WriteError::LockUnopenable(error_line(&error)))?;
        match flock_exclusive_within(&lock, LOCK_WAIT, &mut on_contention)
            .map_err(|error| WriteError::LockBusy(error_line(&error)))?
        {
            FlockWait::Acquired => Ok(lock),
            FlockWait::TimedOut => Err(WriteError::LockBusy(format!(
                "timed out after {}s waiting for {}",
                LOCK_WAIT.as_secs(),
                S::LOCK_FILE
            ))),
        }
    }

    #[cfg(test)]
    pub(crate) fn note_record_attempt(&self) {
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn record_attempts(&self) -> usize {
        self.writes.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A resolved store directory, or why none was available. Shared so both views
/// turn the same host outcome into the same handle and notice.
pub(crate) struct HostLookup<S: StoreSpec> {
    store: Option<StoreCore<S>>,
    handle: StoreHandle<S>,
    notice: Option<String>,
}

impl<S: StoreSpec> HostLookup<S> {
    pub(crate) fn resolve() -> Self {
        match StoreCore::<S>::host() {
            Ok(Some(store)) => {
                let handle = StoreHandle::of(&store);
                Self {
                    store: Some(store),
                    handle,
                    notice: None,
                }
            }
            Ok(None) => Self {
                store: None,
                handle: StoreHandle::home_unset(),
                notice: None,
            },
            Err(error) => Self {
                store: None,
                handle: StoreHandle::invalid_home(&error),
                notice: Some(host_notice::<S>(&error)),
            },
        }
    }

    pub(crate) fn take_store(&mut self) -> Option<StoreCore<S>> {
        self.store.take()
    }

    pub(crate) fn handle(&self) -> &StoreHandle<S> {
        &self.handle
    }

    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }
}

pub(crate) fn host_notice<S: StoreSpec>(error: &impl std::fmt::Display) -> String {
    format!(
        "{}: {}",
        S::NOT_READ_LABEL,
        crate::one_line::text(&format!("{error:#}"))
    )
}

/// The writer's handle: a resolved directory, or why there is none.
#[derive(Clone, Debug)]
pub(crate) struct StoreHandle<S: StoreSpec>(StoreHandleInner<S>);

#[derive(Clone, Debug)]
enum StoreHandleInner<S: StoreSpec> {
    Ready(StoreCore<S>),
    NoStore,
    HomeUnset,
    InvalidHome(String),
}

impl<S: StoreSpec> StoreHandle<S> {
    #[cfg(test)]
    pub(crate) fn host() -> Self {
        match StoreCore::<S>::host() {
            Ok(Some(store)) => Self(StoreHandleInner::Ready(store)),
            Ok(None) => Self::home_unset(),
            Err(error) => Self::invalid_home(&error),
        }
    }

    pub(crate) fn home_unset() -> Self {
        Self(StoreHandleInner::HomeUnset)
    }

    pub(crate) fn invalid_home(error: &impl std::fmt::Display) -> Self {
        Self(StoreHandleInner::InvalidHome(error_line(error)))
    }

    #[cfg(test)]
    pub(crate) fn at_for_tests(dir: &Path) -> Self {
        Self(StoreHandleInner::Ready(StoreCore::at(dir)))
    }

    pub(crate) fn of(store: &StoreCore<S>) -> Self {
        Self(StoreHandleInner::Ready(store.clone()))
    }

    pub(crate) fn without_a_store() -> Self {
        Self(StoreHandleInner::NoStore)
    }

    pub(crate) fn map_ready<T>(
        &self,
        f: impl FnOnce(&StoreCore<S>) -> Result<T, WriteError<S>>,
    ) -> Result<T, WriteError<S>> {
        match &self.0 {
            StoreHandleInner::Ready(store) => f(store),
            StoreHandleInner::NoStore => Err(WriteError::NoStore),
            StoreHandleInner::HomeUnset => Err(WriteError::NoHome("$HOME is not set".into())),
            StoreHandleInner::InvalidHome(error) => Err(WriteError::NoHome(error.clone())),
        }
    }

    pub(crate) fn dir(&self) -> Option<&Path> {
        match &self.0 {
            StoreHandleInner::Ready(store) => Some(store.dir()),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn record_attempts(&self) -> usize {
        match &self.0 {
            StoreHandleInner::Ready(store) => store.record_attempts(),
            _ => 0,
        }
    }
}
