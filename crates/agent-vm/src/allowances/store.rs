//! The project allowance record's read path: one file, measured, then decoded.
//!
//! `$HOME/.config/agent-vm/allowances.json` grants egress, so it is an
//! **authority** store: ADR-0065 trusts it only through ADR-0040's proved kernel
//! and never repairs it. Contrast `refusal::log`, the display store that heals.
//!
//! The container, trust measurement, reopen rule, lock, recheck and atomic
//! replacement are the shared manifest-store kernel in `manifest_store`; this
//! module owns only the allowance schema, record identity and its wording.
//!
//! **Nothing here writes on the read path.** No lock, no create, no rename, no
//! truncate: a read path that creates its own store would let "ask what this
//! project allows" manufacture authority (ADR-0065 R1/R5).
//!
//! The schema types are private to this module (`pub(super)` at most), so the
//! facade above is the only door: a caller cannot hold a record that has not
//! passed [`check_record`], and cannot decode a file this build would refuse.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::authority_manifest::{Growth, KEY_V, ManifestPolicy, Probe, error_line};
use crate::manifest_store;

#[cfg(test)]
use crate::config_authority::{AuthorityRefusal, DirFacts, raw_mode_u32};
#[cfg(test)]
use crate::host_paths::current_euid;
#[cfg(test)]
use std::os::unix::fs::MetadataExt as _;

pub(crate) const FILE: &str = "allowances.json";
/// The coordination lock beside it. Opened create-if-missing and never unlinked,
/// so two writers always contend on one inode (ADR-0065 Constraint 1).
pub(crate) const LOCK_FILE: &str = "allowances.lock";
pub(crate) use manifest_store::Damage;
pub(super) use manifest_store::Problem;
pub(super) use manifest_store::WriteProbe;
pub(crate) use manifest_store::{MAX_BYTES, MAX_RECORDS, VERSION};
pub(crate) type WriteError = manifest_store::WriteError<AllowanceSpec>;
pub(super) type Read = manifest_store::Read<StoredRecord>;
use manifest_store::Decision;

/// This store's manifest policy: the shared read, with the bound, the strict
/// version key and the growth verdict allowances has always used (#863 B03).
const POLICY: ManifestPolicy = ManifestPolicy {
    max_bytes: MAX_BYTES,
    probe: Probe::Strict { key: KEY_V },
    versions: VERSION..=VERSION,
    growth: Growth::Unreadable,
    unreadable: error_line,
};
/// Longer than this is not a canonical allowance spelling.
const MAX_DESTINATION_BYTES: usize = 512;

/// The whole file, strictly. An unknown field is refused, because a restricting
/// field this build silently ignored would widen authority (ADR-0065 P1).
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AllowanceFile {
    /// First field, always: the reader's bounded version probe relies on it.
    v: u32,
    records: Vec<RecordLine>,
}

/// One record line, strictly.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecordLine {
    project: String,
    path: String,
    destination: String,
    recorded_ms: i64,
}

/// The version probe: `{"v":n}` and nothing else examined.
///
/// Deliberately lenient — no `deny_unknown_fields` — because this decode happens
/// *before* the version is known, and a newer file's extra top-level field must
/// still let the reader classify it as `Newer` rather than as damage.
#[derive(Deserialize)]
struct Version {
    v: u32,
}

/// A record that passed every schema check. The parent module reads these
/// fields; nothing else can.
pub(crate) struct StoredRecord {
    pub(super) project: String,
    pub(super) path: String,
    pub(super) destination: String,
    pub(super) recorded_ms: i64,
}

/// The schema marker that binds this store to the shared container kernel.
#[derive(Clone, Debug)]
pub(crate) struct AllowanceSpec;

impl manifest_store::StoreSpec for AllowanceSpec {
    type Record = StoredRecord;

    const FILE: &'static str = crate::allowances::store::FILE;
    const LOCK_FILE: &'static str = crate::allowances::store::LOCK_FILE;
    const LABEL: &'static str = "project allowance store";
    const STOPPED_LABEL: &'static str = "the project allowance write stopped";
    const NOT_READ_LABEL: &'static str = "project allowances not read";
    const MAX_BYTES: u64 = manifest_store::MAX_BYTES;
    const MAX_RECORDS: usize = manifest_store::MAX_RECORDS;
    const POLICY: ManifestPolicy = crate::allowances::store::POLICY;

    fn decode(bytes: &[u8], mode: u32) -> Read {
        decode(bytes, mode)
    }

    fn encode(records: &[StoredRecord]) -> Result<Vec<u8>, WriteError> {
        encode(records)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Store(manifest_store::StoreCore<AllowanceSpec>);

impl Store {
    /// `$HOME/.config/agent-vm`, or `None` when `$HOME` is unset: with no
    /// `$HOME` no user config is read at all (ADR-0038), so there is no store to
    /// report either. An `Err` means `$HOME` is set but unusable.
    pub(super) fn host() -> anyhow::Result<Option<Self>> {
        Ok(manifest_store::StoreCore::<AllowanceSpec>::host()?.map(Self))
    }

    /// A store at an arbitrary directory: a test's seam for every read state.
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

    /// [`Self::read`] with the trust decision's euid and the reopen rule's
    /// checkpoint injected, so a test can make the file foreign while the
    /// directory stays trusted, and can replace the path at exactly the moment
    /// between `open` and `fstat` (ADR-0065 AC7).
    #[cfg(test)]
    fn read_with(&self, euid: u32, after_open: impl FnMut()) -> Read {
        self.0.read_with(euid, after_open)
    }

    /// The lock path beside the record file.
    #[cfg(test)]
    pub(super) fn lock_path(&self) -> PathBuf {
        self.0.lock_path()
    }

    /// Store one (project, destination) record, or report that it is already
    /// there. Idempotent by bytes, inode and mtime.
    pub(super) fn record(
        &self,
        project: &str,
        path: &str,
        destination: &crate::egress_policy::Allowance,
        recorded_ms: i64,
    ) -> Result<RecordOutcome, WriteError> {
        self.record_with(
            project,
            path,
            destination,
            recorded_ms,
            WriteProbe::default(),
        )
    }

    /// Record one destination for a project **path**, refusing a path that cannot
    /// be the record's `path` column before anything is created or locked (R8).
    ///
    /// The writer goes through this, not through [`Self::record`]: the gate
    /// belongs to the writer's entry point, so no caller can be missing it and no
    /// test can pass while it is missing.
    pub(super) fn record_path(
        &self,
        project: &str,
        path: &Path,
        destination: &crate::egress_policy::Allowance,
        recorded_ms: i64,
    ) -> Result<RecordOutcome, WriteError> {
        self.record(project, utf8_project_path(path)?, destination, recorded_ms)
    }

    /// Delete one (project, destination) record, or report it was absent.
    pub(super) fn forget(
        &self,
        project: &str,
        destination: &crate::egress_policy::Allowance,
    ) -> Result<ForgetOutcome, WriteError> {
        self.forget_with(project, destination, WriteProbe::default())
    }

    fn record_with(
        &self,
        project: &str,
        path: &str,
        destination: &crate::egress_policy::Allowance,
        recorded_ms: i64,
        probe: WriteProbe<impl FnMut(std::time::Duration), impl FnOnce(), impl FnMut()>,
    ) -> Result<RecordOutcome, WriteError> {
        #[cfg(test)]
        self.0.note_record_attempt();
        let canonical = destination.to_string();
        // The write's own directory may be created, but only as 0700: the store
        // is authority, so its container never admits another writer.
        self.0.ensure_directory()?;
        self.0.with_records_locked(probe, |records| {
            if let Some(existing) = records
                .iter()
                .find(|record| matches_record(record, project, destination, &canonical))
            {
                return Decision::Unchanged(RecordOutcome::AlreadyRecorded {
                    recorded_ms: existing.recorded_ms,
                });
            }
            records.push(StoredRecord {
                project: project.to_owned(),
                path: path.to_owned(),
                destination: canonical.clone(),
                recorded_ms,
            });
            Decision::Replace(RecordOutcome::Recorded { recorded_ms })
        })
    }

    /// [`Self::forget`] with the same three seams as [`Self::record_with`].
    fn forget_with(
        &self,
        project: &str,
        destination: &crate::egress_policy::Allowance,
        probe: WriteProbe<impl FnMut(std::time::Duration), impl FnOnce(), impl FnMut()>,
    ) -> Result<ForgetOutcome, WriteError> {
        let canonical = destination.to_string();
        // A forget creates nothing: with no directory there is no store, and so
        // no record to delete. `ENOTDIR` is not that case — the path *does* carry
        // a store this writer may not speak for — so it is the directory refusal.
        if !self.0.directory_present()? {
            return Ok(ForgetOutcome::Unchanged);
        }
        self.0.with_records_locked(probe, |records| {
            let before = records.len();
            records.retain(|record| !matches_record(record, project, destination, &canonical));
            if records.len() == before {
                Decision::Unchanged(ForgetOutcome::Unchanged)
            } else {
                Decision::Replace(ForgetOutcome::Removed)
            }
        })
    }
}

/// What a `record` did. `AlreadyRecorded` is the idempotent answer: the same
/// project and destination were already stored, so nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecordOutcome {
    Recorded { recorded_ms: i64 },
    AlreadyRecorded { recorded_ms: i64 },
}

impl RecordOutcome {
    pub(super) fn recorded_ms(self) -> i64 {
        match self {
            Self::Recorded { recorded_ms } | Self::AlreadyRecorded { recorded_ms } => recorded_ms,
        }
    }
}

/// What a `forget` did. `Unchanged` means the record was not there, so nothing
/// was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForgetOutcome {
    Removed,
    Unchanged,
}

/// A fingerprint of the store directory spelling, sent on a v5 durable revoke
/// so a launcher with a different store refuses before mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoreIdentity(String);

impl StoreIdentity {
    /// SHA-256 over the raw directory spelling. Deliberately no canonicalize:
    /// equality means the two invocations spell the same directory.
    pub(crate) fn of_dir(dir: &Path) -> Self {
        use sha2::{Digest as _, Sha256};
        use std::os::unix::ffi::OsStrExt as _;
        let digest = Sha256::digest(dir.as_os_str().as_bytes());
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        Self(format!("v1:{hex}"))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The store's handle for the writer: a resolved directory, or the reason `$HOME`
/// gave none.
///
/// The inner enum is private, so no caller outside `allowances/` can inspect a
/// [`Store`] or construct a path into the host configuration directory.
#[derive(Clone, Debug)]
pub(crate) struct StoreHandle(manifest_store::StoreHandle<AllowanceSpec>);

impl StoreHandle {
    /// Test-only host store handle for fixtures; production gets the handle
    /// from `ProjectView::store_handle()` after the boot store read.
    #[cfg(test)]
    pub(super) fn host() -> Self {
        Self(manifest_store::StoreHandle::host())
    }

    /// A host with no `$HOME`: the writer reports the resolved reason without a
    /// second environment lookup.
    pub(super) fn home_unset() -> Self {
        Self(manifest_store::StoreHandle::home_unset())
    }

    /// A host whose `$HOME` was unusable: carries the resolved cause.
    pub(super) fn invalid_home(error: &impl std::fmt::Display) -> Self {
        Self(manifest_store::StoreHandle::invalid_home(error))
    }

    /// A store at a temporary directory: every test's seam, so no test can reach
    /// the real `~/.config/agent-vm`.
    #[cfg(test)]
    pub(crate) fn at_for_tests(dir: &Path) -> Self {
        Self(manifest_store::StoreHandle::at_for_tests(dir))
    }

    /// A handle for an already-resolved store: used by the read path, which has
    /// the store in hand, so a view and its writer cannot disagree about where
    /// the file is.
    pub(super) fn of(store: &Store) -> Self {
        Self(manifest_store::StoreHandle::of(&store.0))
    }

    /// A view with no store at all: no `$HOME`, no directory, nothing to write.
    pub(super) fn without_a_store() -> Self {
        Self(manifest_store::StoreHandle::without_a_store())
    }

    /// [`Store::record_path`] for a project path the caller has not validated: the
    /// UTF-8 gate lives in the writer, so a handle cannot be used without it.
    pub(super) fn record_path(
        &self,
        project: &str,
        path: &Path,
        destination: &crate::egress_policy::Allowance,
        recorded_ms: i64,
    ) -> Result<RecordOutcome, WriteError> {
        self.0.map_ready(|core| {
            Store(core.clone()).record_path(project, path, destination, recorded_ms)
        })
    }

    pub(crate) fn identity(&self) -> Option<StoreIdentity> {
        self.0.dir().map(StoreIdentity::of_dir)
    }

    #[cfg(test)]
    pub(crate) fn record_writes_for_tests(&self) -> usize {
        self.0.record_attempts()
    }

    pub(super) fn forget(
        &self,
        project: &str,
        destination: &crate::egress_policy::Allowance,
    ) -> Result<ForgetOutcome, WriteError> {
        self.0
            .map_ready(|core| Store(core.clone()).forget(project, destination))
    }
}

/// A project path as the record's `path` column spells it, or the writer's
/// refusal.
pub(super) fn utf8_project_path(path: &Path) -> Result<&str, WriteError> {
    manifest_store::utf8_project_path(path)
}

/// The host lookup failure notice, in this store's words.
pub(super) fn host_notice(error: &impl std::fmt::Display) -> String {
    manifest_store::host_notice::<AllowanceSpec>(error)
}

/// Whether one stored record already names this project and destination. The
/// destination is compared by parsed value as well as by text, so a record
/// stored under a non-canonical-but-equivalent spelling is not duplicated.
fn matches_record(
    record: &StoredRecord,
    project: &str,
    destination: &crate::egress_policy::Allowance,
    canonical: &str,
) -> bool {
    record.project == project
        && (record.destination == canonical
            || crate::egress_policy::Allowance::parse(&record.destination).as_ref()
                == Ok(destination))
}

/// Encode the whole file, then enforce the bounds **before** anything is
/// replaced. `Full` therefore leaves the existing file untouched.
fn encode(records: &[StoredRecord]) -> Result<Vec<u8>, WriteError> {
    if records.len() > MAX_RECORDS {
        return Err(WriteError::Full);
    }
    let lines: Vec<RecordLine> = records
        .iter()
        .map(|record| RecordLine {
            project: record.project.clone(),
            path: record.path.clone(),
            destination: record.destination.clone(),
            recorded_ms: record.recorded_ms,
        })
        .collect();
    let bytes = serde_json::to_vec(&AllowanceFile {
        v: VERSION,
        records: lines,
    })
    .map_err(|error| WriteError::Unreadable(error_line(&error)))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(WriteError::Full);
    }
    Ok(bytes)
}

/// Classify decoded-capable bytes. The version is decided *before* the strict
/// decode, so a newer file is `Newer` and never `Damaged` (ADR-0065 C6/C7).
fn decode(bytes: &[u8], mode: u32) -> Read {
    let version: Version = match serde_json::from_slice(bytes) {
        Ok(version) => version,
        Err(_) => return Read::NotUsed(Problem::Damaged(Damage::Undecodable)),
    };
    if version.v > VERSION {
        return Read::Newer {
            v: version.v,
            records: lenient_records(bytes),
        };
    }
    if version.v < VERSION {
        return Read::NotUsed(Problem::Damaged(Damage::OlderVersion(version.v)));
    }
    let file: AllowanceFile = match serde_json::from_slice(bytes) {
        Ok(file) => file,
        Err(_) => return Read::NotUsed(Problem::Damaged(Damage::Undecodable)),
    };
    // The probe above classified `v`; this second copy of it must agree, or the
    // two halves of the file disagree about the version they are reading.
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

/// The per-record schema checks, in one place so a newer file's best-effort
/// decode cannot accept a record the strict decode would refuse.
fn check_record(line: RecordLine) -> Result<StoredRecord, &'static str> {
    let path = Path::new(&line.path);
    if !path.is_absolute() {
        return Err("a record's path is not absolute");
    }
    // One identity (ADR-0065 P2): `path` is the digest's preimage, so a record
    // whose columns disagree is damaged rather than ambiguous. The comparison
    // also establishes that `project` is 64 lowercase hex.
    if line.project != crate::project::digest_hex_of(path) {
        return Err("a record's project is not the SHA-256 of its path");
    }
    if line.destination.is_empty() {
        return Err("a record's destination is empty");
    }
    if line.destination.len() > MAX_DESTINATION_BYTES {
        return Err("a record's destination is too long");
    }
    if line.destination.chars().any(char::is_control) {
        return Err("a record's destination contains a control character");
    }
    if line.recorded_ms < 0 {
        return Err("a record's recorded_ms is negative");
    }
    Ok(StoredRecord {
        project: line.project,
        path: line.path,
        destination: line.destination,
        recorded_ms: line.recorded_ms,
    })
}

fn unique(records: &[StoredRecord]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(records.len());
    records
        .iter()
        .all(|record| seen.insert((record.project.as_str(), record.destination.as_str())))
}

/// A newer file's records, as far as this build can read them. Never applied:
/// `doctor` counts them and nothing else looks.
fn lenient_records(bytes: &[u8]) -> Vec<StoredRecord> {
    #[derive(Deserialize)]
    struct Lenient {
        #[serde(default)]
        project: String,
        #[serde(default)]
        path: String,
        #[serde(default)]
        destination: String,
        #[serde(default)]
        recorded_ms: i64,
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Vec::new();
    };
    let Some(lines) = value.get("records").and_then(|records| records.as_array()) else {
        return Vec::new();
    };
    let mut records: Vec<StoredRecord> = Vec::new();
    for line in lines.iter().take(MAX_RECORDS) {
        let Ok(line) = serde_json::from_value::<Lenient>(line.clone()) else {
            continue;
        };
        let Ok(record) = check_record(RecordLine {
            project: line.project,
            path: line.path,
            destination: line.destination,
            recorded_ms: line.recorded_ms,
        }) else {
            continue;
        };
        if records
            .iter()
            .any(|seen| seen.project == record.project && seen.destination == record.destination)
        {
            continue;
        }
        records.push(record);
    }
    records
}

#[cfg(test)]
mod tests;
