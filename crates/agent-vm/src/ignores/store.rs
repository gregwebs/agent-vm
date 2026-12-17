//! The project ignore store: `$HOME/.config/agent-vm/ignores.json`.
//!
//! Project ignores are display-side records, not authority (ADR-0088 decision
//! 5): they decide only whether a refusal is announced, never whether egress is
//! allowed. The store still follows ADR-0065's contract for the file's
//! container and replacement so a damaged or foreign file is never rewritten:
//! a nonblocking no-follow open, version before size, bounded decode, trust
//! measured on the descriptor and directory, and a read under a separate
//! `ignores.lock` before every atomic replacement. `authority_manifest` supplies
//! only the after-open classification half (its policy and proved kernel).

use std::{
    fs::FileType,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::IgnoredName;
use super::session::RecordId;
use crate::authority_manifest::{
    self, Attempt, Growth, KEY_V, ManifestDamage, ManifestPolicy, ManifestProblem, Measured, Probe,
    error_line, not_a_file_clause,
};
use crate::config;
use crate::config_authority::{AuthorityRefusal, DirFacts, authority_dir_refusal};
use crate::host_paths::{
    FlockWait, atomic_write, current_euid, flock_exclusive_within, open_lock_file,
    open_regular_no_follow_checkpointed,
};

pub(crate) const FILE: &str = "ignores.json";
pub(crate) const LOCK_FILE: &str = "ignores.lock";
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
const VERSION: u32 = 1;
const MAX_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_RECORDS: usize = 4096;

const POLICY: ManifestPolicy = ManifestPolicy {
    max_bytes: MAX_BYTES,
    probe: Probe::Strict { key: KEY_V },
    versions: VERSION..=VERSION,
    growth: Growth::Unreadable,
    unreadable: error_line,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IgnoreFile {
    v: u32,
    records: Vec<RecordLine>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecordLine {
    project: String,
    path: String,
    destination: String,
    record_id: String,
    recorded_ms: i64,
}

#[derive(Deserialize)]
struct Version {
    v: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredRecord {
    pub(super) project: String,
    pub(super) path: String,
    pub(super) destination: IgnoredName,
    pub(super) record_id: RecordId,
    pub(super) recorded_ms: i64,
}

impl StoredRecord {
    pub(crate) fn record_id(&self) -> &RecordId {
        &self.record_id
    }

    #[allow(dead_code)]
    pub(crate) fn recorded_ms(&self) -> i64 {
        self.recorded_ms
    }
}

/// One read's classification, matching the allowance store's states so the
/// same damaged/foreign/newer distinctions hold for both files.
pub(super) enum Read {
    Absent,
    Current { records: Vec<StoredRecord> },
    Newer { v: u32 },
    NotUsed(Problem),
}

#[derive(Debug)]
pub(super) enum Problem {
    Damaged(Damage),
    Untrusted(AuthorityRefusal),
    Unreadable(String),
    Unsettled,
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
    pub(super) fn clause(&self) -> String {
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

#[derive(Clone, Debug)]
pub(super) struct Store {
    dir: PathBuf,
}

impl Store {
    pub(super) fn host() -> anyhow::Result<Option<Self>> {
        Ok(config::host_home_dir()?.map(|home| Self {
            dir: home.join(config::USER_CONFIG_DIR_RELATIVE),
        }))
    }

    #[cfg(test)]
    pub(super) fn at(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }

    pub(super) fn file(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    pub(super) fn read(&self) -> Read {
        self.read_with(current_euid(), || {})
    }

    fn read_with(&self, euid: u32, mut after_open: impl FnMut()) -> Read {
        let file = self.file();
        authority_manifest::read_settled(|| {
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
            authority_manifest::classify_opened(opened, dir, euid, &POLICY).map(|result| {
                match result {
                    Ok(Measured::Bytes { bytes, .. }) => decode(&bytes),
                    Ok(Measured::OversizedNewer { v }) => Read::Newer { v },
                    Err(problem) => Read::NotUsed(problem.into()),
                }
            })
        })
        .unwrap_or(Read::NotUsed(Problem::Unsettled))
    }
}

pub(super) struct WriteProbe<C, U, A> {
    pub(super) euid: u32,
    pub(super) on_contention: C,
    pub(super) under_lock: U,
    pub(super) after_open: A,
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

enum Decision<D> {
    Unchanged(D),
    Replace(D),
}

fn classify_dir_error(error: &std::io::Error) -> WriteError {
    if error.kind() == ErrorKind::NotADirectory {
        WriteError::Untrusted(AuthorityRefusal::DirNotDirectory)
    } else {
        WriteError::Unreadable(error_line(error))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RecordOutcome {
    Recorded(StoredRecord),
    AlreadyRecorded(StoredRecord),
}

impl RecordOutcome {
    pub(crate) fn record(&self) -> &StoredRecord {
        match self {
            Self::Recorded(record) | Self::AlreadyRecorded(record) => record,
        }
    }

    pub(crate) fn was_recorded(&self) -> bool {
        matches!(self, Self::Recorded(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ForgetOutcome {
    Removed(StoredRecord),
    Unchanged,
}

#[derive(Debug)]
pub(crate) enum WriteError {
    NoHome(String),
    NoStore,
    NonUtf8ProjectPath,
    NonAbsoluteProjectPath,
    ProjectIdentityMismatch,
    Untrusted(AuthorityRefusal),
    Damaged(Damage),
    Newer { v: u32 },
    Unreadable(String),
    Unsettled,
    LockBusy(String),
    LockUnopenable(String),
    Full,
}

impl WriteError {
    pub(crate) fn line(&self) -> String {
        let text = match self {
            Self::NoHome(error) => format!("no project ignore store: {error}"),
            Self::NoStore => "this command has no project ignore store".to_owned(),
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
                "the project ignore store is not trusted: {}",
                crate::authority_manifest::refusal_clause(refusal)
            ),
            Self::Damaged(damage) => format!(
                "the project ignore store could not be used ({}); this version does not repair it — move it aside to start over",
                damage.clause()
            ),
            Self::Newer { v } => format!(
                "the project ignore store was written by a newer agent-vm (version {v}) and is not replaced by this version"
            ),
            Self::Unreadable(error) => {
                format!("the project ignore store could not be read ({error})")
            }
            Self::Unsettled => {
                "the project ignore store kept changing while it was read; nothing was written"
                    .to_owned()
            }
            Self::LockBusy(error) => {
                format!("the project ignore store is busy ({error}); nothing was written")
            }
            Self::LockUnopenable(error) => format!(
                "the project ignore store's lock file {LOCK_FILE} could not be opened ({error}); nothing was written — waiting will not help, so check that directory's permissions and that {LOCK_FILE} is a regular file this user owns"
            ),
            Self::Full => format!(
                "the project ignore store is full (limit {MAX_RECORDS} records or {MAX_BYTES} bytes); nothing was written"
            ),
        };
        crate::one_line::text(&text).to_string()
    }
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.line())
    }
}

impl Problem {
    fn into_write_error(self) -> WriteError {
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

pub(crate) fn utf8_project_path(path: &Path) -> Result<&str, WriteError> {
    path.to_str().ok_or(WriteError::NonUtf8ProjectPath)
}

fn matches_record(record: &StoredRecord, project: &str, destination: &IgnoredName) -> bool {
    record.project == project && &record.destination == destination
}

impl Store {
    fn lock_path(&self) -> PathBuf {
        self.dir.join(LOCK_FILE)
    }

    pub(super) fn record(
        &self,
        project: &str,
        path: &str,
        destination: &IgnoredName,
        record_id: &RecordId,
        recorded_ms: i64,
    ) -> Result<RecordOutcome, WriteError> {
        self.record_with(
            project,
            path,
            destination,
            record_id,
            recorded_ms,
            WriteProbe::default(),
        )
    }

    pub(super) fn record_path(
        &self,
        project: &str,
        path: &Path,
        destination: &IgnoredName,
        record_id: &RecordId,
        recorded_ms: i64,
    ) -> Result<RecordOutcome, WriteError> {
        self.record(
            project,
            utf8_project_path(path)?,
            destination,
            record_id,
            recorded_ms,
        )
    }

    fn record_with(
        &self,
        project: &str,
        path: &str,
        destination: &IgnoredName,
        record_id: &RecordId,
        recorded_ms: i64,
        probe: WriteProbe<impl FnMut(std::time::Duration), impl FnOnce(), impl FnMut()>,
    ) -> Result<RecordOutcome, WriteError> {
        let path_buf = Path::new(path);
        if !path_buf.is_absolute() {
            return Err(WriteError::NonAbsoluteProjectPath);
        }
        if project != crate::project::digest_hex_of(path_buf) {
            return Err(WriteError::ProjectIdentityMismatch);
        }
        self.ensure_directory()?;
        self.with_records_locked(probe, |records| {
            if let Some(existing) = records
                .iter()
                .find(|record| matches_record(record, project, destination))
            {
                return Decision::Unchanged(RecordOutcome::AlreadyRecorded(existing.clone()));
            }
            let stored = StoredRecord {
                project: project.to_owned(),
                path: path.to_owned(),
                destination: destination.clone(),
                record_id: record_id.clone(),
                recorded_ms,
            };
            records.push(stored.clone());
            Decision::Replace(RecordOutcome::Recorded(stored))
        })
    }

    pub(super) fn forget(
        &self,
        project: &str,
        destination: &IgnoredName,
    ) -> Result<ForgetOutcome, WriteError> {
        self.forget_with(project, destination, WriteProbe::default())
    }

    fn forget_with(
        &self,
        project: &str,
        destination: &IgnoredName,
        probe: WriteProbe<impl FnMut(std::time::Duration), impl FnOnce(), impl FnMut()>,
    ) -> Result<ForgetOutcome, WriteError> {
        match std::fs::metadata(&self.dir) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(ForgetOutcome::Unchanged);
            }
            Err(error) => return Err(classify_dir_error(&error)),
        }
        self.with_records_locked(probe, |records| {
            let mut removed = None;
            records.retain(|record| {
                if removed.is_none() && matches_record(record, project, destination) {
                    removed = Some(record.clone());
                    false
                } else {
                    true
                }
            });
            match removed {
                Some(record) => Decision::Replace(ForgetOutcome::Removed(record)),
                None => Decision::Unchanged(ForgetOutcome::Unchanged),
            }
        })
    }

    fn with_records_locked<D, C, U, A>(
        &self,
        probe: WriteProbe<C, U, A>,
        decide: impl FnOnce(&mut Vec<StoredRecord>) -> Decision<D>,
    ) -> Result<D, WriteError>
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
        self.verify_directory(euid)?;
        let mut records = match self.read_with(euid, &mut after_open) {
            Read::Absent => Vec::new(),
            Read::Current { records } => records,
            Read::Newer { v } => return Err(WriteError::Newer { v }),
            Read::NotUsed(problem) => return Err(problem.into_write_error()),
        };
        match decide(&mut records) {
            Decision::Unchanged(outcome) => {
                drop(lock);
                Ok(outcome)
            }
            Decision::Replace(outcome) => {
                let bytes = encode(&records)?;
                atomic_write(&self.file(), &bytes, 0o600)
                    .map_err(|error| WriteError::Unreadable(error_line(&error)))?;
                drop(lock);
                Ok(outcome)
            }
        }
    }

    fn ensure_directory(&self) -> Result<(), WriteError> {
        match std::fs::metadata(&self.dir) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&self.dir)
                    .map_err(|error| classify_dir_error(&error))
            }
            Err(error) => Err(classify_dir_error(&error)),
        }
    }

    fn verify_directory(&self, euid: u32) -> Result<(), WriteError> {
        let metadata = std::fs::metadata(&self.dir).map_err(|error| classify_dir_error(&error))?;
        match authority_dir_refusal(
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
    ) -> Result<std::fs::File, WriteError> {
        let lock = open_lock_file(&self.lock_path())
            .map_err(|error| WriteError::LockUnopenable(error_line(&error)))?;
        match flock_exclusive_within(&lock, LOCK_WAIT, &mut on_contention)
            .map_err(|error| WriteError::LockBusy(error_line(&error)))?
        {
            FlockWait::Acquired => Ok(lock),
            FlockWait::TimedOut => Err(WriteError::LockBusy(format!(
                "timed out after {}s waiting for {LOCK_FILE}",
                LOCK_WAIT.as_secs()
            ))),
        }
    }
}

fn encode(records: &[StoredRecord]) -> Result<Vec<u8>, WriteError> {
    if records.len() > MAX_RECORDS {
        return Err(WriteError::Full);
    }
    // Keep only the fields the schema defines; the decoded order is preserved so
    // an atomic replacement changes only the records the caller touched.
    let lines: Vec<RecordLine> = records
        .iter()
        .map(|record| RecordLine {
            project: record.project.clone(),
            path: record.path.clone(),
            destination: record.destination.as_str().to_owned(),
            record_id: record.record_id.as_str().to_owned(),
            recorded_ms: record.recorded_ms,
        })
        .collect();
    let bytes = serde_json::to_vec(&IgnoreFile {
        v: VERSION,
        records: lines,
    })
    .map_err(|error| WriteError::Unreadable(error_line(&error)))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(WriteError::Full);
    }
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Read {
    let version: Version = match serde_json::from_slice(bytes) {
        Ok(version) => version,
        Err(_) => return Read::NotUsed(Problem::Damaged(Damage::Undecodable)),
    };
    if version.v > VERSION {
        return Read::Newer { v: version.v };
    }
    if version.v < VERSION {
        return Read::NotUsed(Problem::Damaged(Damage::OlderVersion(version.v)));
    }
    let file: IgnoreFile = match serde_json::from_slice(bytes) {
        Ok(file) => file,
        Err(_) => return Read::NotUsed(Problem::Damaged(Damage::Undecodable)),
    };
    if file.v != VERSION {
        return Read::NotUsed(Problem::Damaged(Damage::Undecodable));
    }
    if file.records.len() > MAX_RECORDS {
        return Read::NotUsed(Problem::Damaged(Damage::Invalid("more than 4096 records")));
    }
    let mut records = Vec::with_capacity(file.records.len());
    for line in file.records {
        match check_record(line) {
            Ok(record) => records.push(record),
            Err(reason) => return Read::NotUsed(Problem::Damaged(Damage::Invalid(reason))),
        }
    }
    if !unique(&records) {
        return Read::NotUsed(Problem::Damaged(Damage::Invalid(
            "two records name the same project and destination",
        )));
    }
    Read::Current { records }
}

fn check_record(line: RecordLine) -> Result<StoredRecord, &'static str> {
    let path = Path::new(&line.path);
    if !path.is_absolute() {
        return Err("a record's path is not absolute");
    }
    if line.project != crate::project::digest_hex_of(path) {
        return Err("a record's project is not the SHA-256 of its path");
    }
    let destination = IgnoredName::parse(&line.destination)
        .map_err(|_| "a record's destination is not a hostname this build ignores")?;
    if destination.as_str() != line.destination {
        return Err("a record's destination is not canonical");
    }
    if line.record_id.len() != 32 {
        return Err("a record's record_id is not 32 lowercase hex bytes");
    }
    let record_id = RecordId::parse(&line.record_id)
        .ok_or("a record's record_id is not 32 lowercase hex bytes")?;
    if line.recorded_ms < 0 {
        return Err("a record's recorded_ms is negative");
    }
    Ok(StoredRecord {
        project: line.project,
        path: line.path,
        destination,
        record_id,
        recorded_ms: line.recorded_ms,
    })
}

fn unique(records: &[StoredRecord]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(records.len());
    records
        .iter()
        .all(|record| seen.insert((record.project.as_str(), record.destination.as_str())))
}

// ---------------------------------------------------------------------------
// Read view for a launch and the CLI
// ---------------------------------------------------------------------------

/// One adopted project ignore: its canonical name, its fence identity and when
/// it was recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectIgnoreRecord {
    destination: IgnoredName,
    record_id: RecordId,
    source: String,
}

impl ProjectIgnoreRecord {
    #[allow(dead_code)]
    pub(crate) fn destination(&self) -> &IgnoredName {
        &self.destination
    }

    pub(crate) fn record_id(&self) -> &RecordId {
        &self.record_id
    }

    pub(crate) fn source(&self) -> &str {
        &self.source
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ViewState {
    /// No store was configured for this command (the test seam, or a caller
    /// that does not read the store). The project join is not applicable.
    NotConfigured,
    /// The host has no `$HOME`, so no user store is read (ADR-0038).
    NoHome,
    /// The store path was resolved and the file is absent.
    Absent,
    /// The file was decoded and trusted; `records()` are this project's rows.
    Current,
    /// The file exists but is not in force (damaged, newer, untrusted, ...).
    Unavailable,
}

#[derive(Clone, Debug)]
pub(crate) struct ProjectIgnoreView {
    handle: Handle,
    records: std::collections::BTreeMap<IgnoredName, ProjectIgnoreRecord>,
    state: ViewState,
    notice: Option<String>,
}

impl ProjectIgnoreView {
    pub(crate) fn empty() -> Self {
        Self {
            handle: Handle::without_a_store(),
            records: Default::default(),
            state: ViewState::NotConfigured,
            notice: None,
        }
    }

    pub(crate) fn handle(&self) -> &Handle {
        &self.handle
    }

    pub(crate) fn state(&self) -> ViewState {
        self.state
    }

    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    pub(crate) fn records(&self) -> impl Iterator<Item = &ProjectIgnoreRecord> {
        self.records.values()
    }

    pub(crate) fn get(&self, name: &IgnoredName) -> Option<&ProjectIgnoreRecord> {
        self.records.get(name)
    }
}

/// The writer's handle: a resolved directory, or why there is none.
#[derive(Clone, Debug)]
pub(crate) struct Handle(HandleInner);

#[derive(Clone, Debug)]
enum HandleInner {
    Ready(Store),
    NoStore,
    HomeUnset,
    InvalidHome(String),
}

impl Handle {
    pub(super) fn home_unset() -> Self {
        Self(HandleInner::HomeUnset)
    }

    pub(super) fn invalid_home(error: &impl std::fmt::Display) -> Self {
        Self(HandleInner::InvalidHome(error_line(error)))
    }

    pub(super) fn without_a_store() -> Self {
        Self(HandleInner::NoStore)
    }

    #[cfg(test)]
    pub(crate) fn at_for_tests(dir: &Path) -> Self {
        Self(HandleInner::Ready(Store::at(dir)))
    }

    pub(crate) fn record_path(
        &self,
        project: &str,
        path: &Path,
        destination: &IgnoredName,
        record_id: &RecordId,
        recorded_ms: i64,
    ) -> Result<RecordOutcome, WriteError> {
        match &self.0 {
            HandleInner::Ready(store) => {
                store.record_path(project, path, destination, record_id, recorded_ms)
            }
            HandleInner::NoStore => Err(WriteError::NoStore),
            HandleInner::HomeUnset => Err(WriteError::NoHome("$HOME is not set".into())),
            HandleInner::InvalidHome(error) => Err(WriteError::NoHome(error.clone())),
        }
    }

    pub(crate) fn forget(
        &self,
        project: &str,
        destination: &IgnoredName,
    ) -> Result<ForgetOutcome, WriteError> {
        match &self.0 {
            HandleInner::Ready(store) => store.forget(project, destination),
            HandleInner::NoStore => Err(WriteError::NoStore),
            HandleInner::HomeUnset => Err(WriteError::NoHome("$HOME is not set".into())),
            HandleInner::InvalidHome(error) => Err(WriteError::NoHome(error.clone())),
        }
    }
}

/// Read the host store for one project. A read never creates the directory or
/// the file.
pub(crate) fn for_launch(project: &crate::project::ProjectDir) -> ProjectIgnoreView {
    host_view(&crate::image_pin::ProjectId::of(project))
}

pub(crate) fn host_view(project: &crate::image_pin::ProjectId) -> ProjectIgnoreView {
    let (store, host_error) = match Store::host() {
        Ok(store) => (store, None),
        Err(error) => (None, Some(error)),
    };
    let Some(store) = store else {
        let (handle, notice) = match host_error {
            None => (Handle::home_unset(), None),
            Some(error) => (
                Handle::invalid_home(&error),
                Some(format!(
                    "project ignores not read: {}",
                    crate::one_line::text(&format!("{error:#}"))
                )),
            ),
        };
        return ProjectIgnoreView {
            handle,
            records: Default::default(),
            state: if notice.is_some() {
                ViewState::Unavailable
            } else {
                ViewState::NoHome
            },
            notice,
        };
    };
    let file = store.file();
    let mut view = from_read(store.read(), file, project);
    view.handle = Handle(HandleInner::Ready(store));
    view
}

/// Test seam: a view and writer handle at an arbitrary directory.
#[cfg(test)]
pub(crate) fn view_at_for_tests(
    dir: &Path,
    project: &crate::image_pin::ProjectId,
) -> ProjectIgnoreView {
    let store = Store::at(dir);
    let mut view = from_read(store.read(), store.file(), project);
    view.handle = Handle::at_for_tests(dir);
    view
}

fn from_read(
    read: Read,
    file: PathBuf,
    project: &crate::image_pin::ProjectId,
) -> ProjectIgnoreView {
    let source = file.to_string_lossy().into_owned();
    let (records, state, notice) = match read {
        Read::Absent => (Default::default(), ViewState::Absent, None),
        Read::Current { records } => {
            let mut selected = std::collections::BTreeMap::new();
            for record in records
                .into_iter()
                .filter(|record| record.project == project.as_str())
            {
                selected.insert(
                    record.destination.clone(),
                    ProjectIgnoreRecord {
                        destination: record.destination,
                        record_id: record.record_id,
                        source: source.to_string(),
                    },
                );
            }
            (selected, ViewState::Current, None)
        }
        Read::Newer { v } => (
            Default::default(),
            ViewState::Unavailable,
            Some(format!(
                "project ignores not applied: {} was written by a newer agent-vm (version {v}); this version applies none of it",
                crate::one_line::quoted_path(&file)
            )),
        ),
        Read::NotUsed(problem) => (
            Default::default(),
            ViewState::Unavailable,
            Some(problem_notice(&file, &problem)),
        ),
    };
    let _ = project;
    ProjectIgnoreView {
        handle: Handle::without_a_store(),
        records,
        state,
        notice,
    }
}

fn problem_notice(file: &Path, problem: &Problem) -> String {
    let file = crate::one_line::quoted_path(file);
    match problem {
        Problem::Damaged(damage) => format!(
            "project ignores not applied: {file} could not be used ({}); this version does not repair it — move it aside to start over",
            damage.clause()
        ),
        Problem::Untrusted(refusal) => format!(
            "project ignores not applied: {file} {}; a guest or another account may have written it, so review it before removing it",
            crate::authority_manifest::refusal_clause(refusal)
        ),
        Problem::Unreadable(error) => {
            format!("project ignores not applied: {file} could not be read ({error})")
        }
        Problem::Unsettled => format!(
            "project ignores not applied: {file} changed while being read; the next launch reads it again"
        ),
    }
}

#[cfg(test)]
mod tests;
