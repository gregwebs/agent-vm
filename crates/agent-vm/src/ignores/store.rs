//! The project ignore store: `$HOME/.config/agent-vm/ignores.json`.
//!
//! Project ignores are display-side records, not authority (ADR-0088 decision
//! 5): they decide only whether a refusal is announced, never whether egress is
//! allowed. The store still follows ADR-0065's contract for the file's
//! container and replacement through the shared `manifest_store` kernel, so a
//! damaged or foreign file is never rewritten; this module owns only the ignore
//! schema, record identity and its wording.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::IgnoredName;
use super::session::RecordId;
use crate::authority_manifest::{Growth, KEY_V, ManifestPolicy, Probe, error_line};
use crate::manifest_store;

pub(crate) const FILE: &str = "ignores.json";
pub(crate) const LOCK_FILE: &str = "ignores.lock";
pub(crate) use manifest_store::Damage;
pub(super) use manifest_store::Problem;
pub(super) use manifest_store::WriteProbe;
pub(crate) use manifest_store::{MAX_BYTES, MAX_RECORDS, VERSION};
pub(crate) type WriteError = manifest_store::WriteError<IgnoreSpec>;
pub(super) type Read = manifest_store::Read<StoredRecord>;
use manifest_store::Decision;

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

/// The schema marker that binds this store to the shared container kernel.
#[derive(Clone, Debug)]
pub(crate) struct IgnoreSpec;

impl manifest_store::StoreSpec for IgnoreSpec {
    type Record = StoredRecord;

    const FILE: &'static str = crate::ignores::store::FILE;
    const LOCK_FILE: &'static str = crate::ignores::store::LOCK_FILE;
    const LABEL: &'static str = "project ignore store";
    const STOPPED_LABEL: &'static str = "the project ignore write stopped";
    const NOT_READ_LABEL: &'static str = "project ignores not read";
    const MAX_BYTES: u64 = manifest_store::MAX_BYTES;
    const MAX_RECORDS: usize = manifest_store::MAX_RECORDS;
    const POLICY: ManifestPolicy = crate::ignores::store::POLICY;

    fn decode(bytes: &[u8], mode: u32) -> Read {
        decode(bytes, mode)
    }

    fn encode(records: &[StoredRecord]) -> Result<Vec<u8>, WriteError> {
        encode(records)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Store(manifest_store::StoreCore<IgnoreSpec>);

impl Store {
    #[cfg(test)]
    pub(super) fn at(dir: &Path) -> Self {
        Self(manifest_store::StoreCore::at(dir))
    }

    pub(super) fn file(&self) -> PathBuf {
        self.0.file()
    }

    pub(super) fn read(&self) -> Read {
        self.0.read()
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
        self.0.ensure_directory()?;
        self.0.with_records_locked(probe, |records| {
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
        // A forget creates nothing: with no directory there is no store, and so
        // no record to delete. `ENOTDIR` is the directory refusal for both verbs.
        if !self.0.directory_present()? {
            return Ok(ForgetOutcome::Unchanged);
        }
        self.0.with_records_locked(probe, |records| {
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

pub(crate) fn utf8_project_path(path: &Path) -> Result<&str, WriteError> {
    manifest_store::utf8_project_path(path)
}

fn matches_record(record: &StoredRecord, project: &str, destination: &IgnoredName) -> bool {
    record.project == project && &record.destination == destination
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

fn decode(bytes: &[u8], mode: u32) -> Read {
    let version: Version = match serde_json::from_slice(bytes) {
        Ok(version) => version,
        Err(_) => return Read::NotUsed(Problem::Damaged(Damage::Undecodable)),
    };
    if version.v > VERSION {
        return Read::Newer {
            v: version.v,
            records: Vec::new(),
        };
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
    Read::Current { records, mode }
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
pub(crate) struct Handle(manifest_store::StoreHandle<IgnoreSpec>);

impl Handle {
    pub(super) fn without_a_store() -> Self {
        Self(manifest_store::StoreHandle::without_a_store())
    }

    #[cfg(test)]
    pub(crate) fn at_for_tests(dir: &Path) -> Self {
        Self(manifest_store::StoreHandle::at_for_tests(dir))
    }

    pub(crate) fn file_path(&self) -> Option<PathBuf> {
        self.0.dir().map(|dir| dir.join(FILE))
    }

    pub(crate) fn record_path(
        &self,
        project: &str,
        path: &Path,
        destination: &IgnoredName,
        record_id: &RecordId,
        recorded_ms: i64,
    ) -> Result<RecordOutcome, WriteError> {
        self.0.map_ready(|core| {
            Store(core.clone()).record_path(project, path, destination, record_id, recorded_ms)
        })
    }

    pub(crate) fn forget(
        &self,
        project: &str,
        destination: &IgnoredName,
    ) -> Result<ForgetOutcome, WriteError> {
        self.0
            .map_ready(|core| Store(core.clone()).forget(project, destination))
    }
}

/// Read the host store for one project. A read never creates the directory or
/// the file.
pub(crate) fn for_launch(project: &crate::project::ProjectDir) -> ProjectIgnoreView {
    host_view(&crate::image_pin::ProjectId::of(project))
}

pub(crate) fn host_view(project: &crate::image_pin::ProjectId) -> ProjectIgnoreView {
    let mut lookup = manifest_store::HostLookup::<IgnoreSpec>::resolve();
    let Some(core) = lookup.take_store() else {
        let notice = lookup.notice().map(str::to_owned);
        return ProjectIgnoreView {
            handle: Handle(lookup.handle().clone()),
            records: Default::default(),
            state: if notice.is_some() {
                ViewState::Unavailable
            } else {
                ViewState::NoHome
            },
            notice,
        };
    };
    let store = Store(core);
    let file = store.file();
    let mut view = from_read(store.read(), file, project);
    view.handle = Handle(manifest_store::StoreHandle::of(&store.0));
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
        Read::Current { records, .. } => {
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
        Read::Newer { v, .. } => (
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
