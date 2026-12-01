//! Descriptor-anchored `github-repos.json` store and coordination lock (#801).
//!
//! Matches the ADR-0040 / ADR-0073 / ADR-0078 trust boundary:
//! * Read paths create nothing (no directory, no lock, no file).
//! * Every read and write opens `projects/` and `projects/<id>/` with
//!   `O_NOFOLLOW | O_DIRECTORY`, enforces `authority_dir_refusal` and
//!   `check_store_route`, and performs every lock, read, rename, and unlink
//!   relative to the verified `store_fd`.
//! * Authority files that are damaged, untrusted, or written by a newer release
//!   always fail closed without auto-repair.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::{
    GITHUB_REPOS_FILE, MAX_APPROVED_REPOS_PER_PROJECT, MAX_GITHUB_REPOS_STORE_BYTES, RepoSlug,
    repo_store_within_limits,
};
use crate::config_authority::{
    AuthorityRefusal, DirFacts, FileFacts, Reached, authority_dir_refusal, authority_refusal,
    raw_mode_u32,
};
use crate::host_paths::{
    FileIdentity, FlockWait, HostFileFacts, OpenNoFollowOutcome, OpenedDirFacts, OpenedLock,
    ReadBoundedError, atomic_write_at_with_prefix, current_euid, flock_exclusive_within,
    open_regular_no_follow_at_classified_checkpointed, open_verified_lock_at,
    open_verified_lock_if_present_at, opened_dir_facts,
};
use crate::one_line;
use crate::project::ProjectDir;
use crate::project_config::{ProjectTierPaths, RouteAnchor, check_store_route};
use crate::project_config_writer::ProjectConfigStore;

pub(crate) const LOCK_FILE: &str = "github-repos.lock";
const GITHUB_REPOS_TMP_PREFIX: &str = ".agent-vm-repos-tmp-";
const STORE_VERSION: u32 = 1;
const VERSION_PROBE_BYTES: usize = 4096;
const READ_ATTEMPTS: usize = 3;
const COMMIT_LOCK_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    /// First field, always: `leading_version` relies on this ordering.
    version: u32,
    project: String,
    repos: Vec<StoredRepoEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRepoEntry {
    slug: String,
    approved_ms: i64,
}

#[derive(Debug, Deserialize)]
struct VersionOnly {
    version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApprovedRepo {
    pub(crate) slug: RepoSlug,
    pub(crate) approved_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApprovedStore {
    pub(crate) repos: Vec<ApprovedRepo>,
    pub(crate) mode: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadOutcome {
    Absent,
    Present(ApprovedStore),
    Newer { version: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApproveOutcome {
    pub(crate) added: Vec<RepoSlug>,
    pub(crate) already_approved: Vec<RepoSlug>,
}

pub(crate) enum RevokeTarget<'a> {
    Slugs(&'a [RepoSlug]),
    All,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RevokeOutcome {
    Absent,
    Unchanged,
    Removed {
        removed: Vec<RepoSlug>,
        remaining: usize,
    },
    RemovedAll {
        previous_count: usize,
    },
}

#[derive(Debug, PartialEq, Eq)]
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
            Self::NotAFile(kind) if kind.is_dir() => "a directory".to_owned(),
            Self::NotAFile(_) => "not a regular file".to_owned(),
            Self::TooLarge => format!("larger than {MAX_GITHUB_REPOS_STORE_BYTES} byte(s)"),
            Self::Undecodable => "not a JSON document this build reads".to_owned(),
            Self::OlderVersion(v) => format!("version {v}, which this build cannot read"),
            Self::Invalid(reason) => (*reason).to_owned(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Problem {
    Untrusted(AuthorityRefusal),
    Damaged(Damage),
    Unreadable(String),
    Unsettled,
    Displaced,
}

impl Problem {
    pub(crate) fn line(&self) -> String {
        let text = match self {
            Self::Untrusted(refusal) => format!(
                "the GitHub repo approval store is not trusted: {}; review it before trusting it",
                crate::allowances::refusal_clause(refusal)
            ),
            Self::Damaged(damage) => format!(
                "the GitHub repo approval store could not be used ({}); agent-vm does not repair \
                 it — quiesce every agent-vm process for this project, then inspect or move \
                 {GITHUB_REPOS_FILE} aside to start over",
                damage.clause()
            ),
            Self::Unreadable(error) => {
                format!("the GitHub repo approval store could not be read ({error})")
            }
            Self::Unsettled => {
                "the GitHub repo approval store kept changing while it was read; try again"
                    .to_owned()
            }
            Self::Displaced => {
                "the GitHub repo approval store was replaced while it was open; try again"
                    .to_owned()
            }
        };
        one_line::text(&text).to_string()
    }
}

#[derive(Debug)]
pub(crate) enum WriteError {
    Untrusted(AuthorityRefusal),
    Damaged(Damage),
    Newer { version: u32 },
    Unreadable(String),
    Unsettled,
    Displaced,
    LockBusy(String),
    LockUnopenable(String),
    Full,
}

impl WriteError {
    pub(crate) fn line(&self) -> String {
        let text = match self {
            Self::Untrusted(refusal) => format!(
                "the GitHub repo approval store is not trusted: {}; review it before trusting it",
                crate::allowances::refusal_clause(refusal)
            ),
            Self::Damaged(damage) => format!(
                "the GitHub repo approval store could not be used ({}); agent-vm does not repair \
                 it — quiesce every agent-vm process for this project, then inspect or move \
                 {GITHUB_REPOS_FILE} aside to start over",
                damage.clause()
            ),
            Self::Newer { version } => format!(
                "the GitHub repo approval store was written by a newer agent-vm \
                 (version {version}); this version neither reads nor replaces it"
            ),
            Self::Unreadable(error) => {
                format!("the GitHub repo approval store could not be read ({error})")
            }
            Self::Unsettled => {
                "the GitHub repo approval store kept changing while it was read; nothing was written"
                    .to_owned()
            }
            Self::Displaced => {
                "the GitHub repo approval store was replaced while it was open; nothing was written"
                    .to_owned()
            }
            Self::LockBusy(error) => {
                format!("the GitHub repo approval store is busy ({error}); nothing was written")
            }
            Self::LockUnopenable(error) => format!(
                "the GitHub repo approval lock {LOCK_FILE} could not be opened ({error}); \
                 nothing was written — check that the project store directory is writable and \
                 {LOCK_FILE} is a regular file this user owns"
            ),
            Self::Full => format!(
                "the GitHub repo approval store is full (limit {MAX_APPROVED_REPOS_PER_PROJECT} \
                 repos or {MAX_GITHUB_REPOS_STORE_BYTES} bytes); nothing was written"
            ),
        };
        one_line::text(&text).to_string()
    }
}

impl From<Problem> for WriteError {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Untrusted(refusal) => Self::Untrusted(refusal),
            Problem::Damaged(damage) => Self::Damaged(damage),
            Problem::Unreadable(error) => Self::Unreadable(error),
            Problem::Unsettled => Self::Unsettled,
            Problem::Displaced => Self::Displaced,
        }
    }
}

pub(crate) struct GithubRepoStore<'a> {
    home: PathBuf,
    project: &'a ProjectDir,
    euid: u32,
}

impl<'a> GithubRepoStore<'a> {
    pub(crate) fn new(home: &Path, project: &'a ProjectDir) -> Self {
        Self {
            home: home.to_path_buf(),
            project,
            euid: current_euid(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_euid_for_tests(mut self, euid: u32) -> Self {
        self.euid = euid;
        self
    }

    pub(crate) fn manifest_path(&self) -> PathBuf {
        self.store_dir().join(GITHUB_REPOS_FILE)
    }

    pub(crate) fn store_dir(&self) -> PathBuf {
        self.projects_dir().join(self.project.digest_hex())
    }

    fn projects_dir(&self) -> PathBuf {
        self.home
            .join(crate::config::USER_CONFIG_DIR_RELATIVE)
            .join(crate::project_config::PROJECTS_DIR)
    }

    fn tier_paths(&self) -> ProjectTierPaths {
        ProjectTierPaths {
            config: self.manifest_path(),
            route: RouteAnchor::Captured {
                home: self.home.clone(),
                root: self.project.path().to_path_buf(),
                root_id: self.project.identity(),
            },
        }
    }

    /// Read-only inspection of `github-repos.json`. Creates nothing (no
    /// directory, no lock, no file).
    pub(crate) fn read(&self) -> Result<ReadOutcome, Problem> {
        self.read_with(|| {}, || {})
    }

    #[cfg(test)]
    pub(crate) fn read_checkpointed_for_tests(
        &self,
        before_open: impl FnMut(),
        after_open: impl FnMut(),
    ) -> Result<ReadOutcome, Problem> {
        self.read_with(before_open, after_open)
    }

    fn read_with(
        &self,
        mut before_open: impl FnMut(),
        mut after_open: impl FnMut(),
    ) -> Result<ReadOutcome, Problem> {
        let Some(dir) = VerifiedDir::open(&self.tier_paths(), self.euid)? else {
            return Ok(ReadOutcome::Absent);
        };
        let _lock = dir.verify_lock_if_present()?;
        dir.read_manifest(
            &self.project.digest_hex(),
            &mut before_open,
            &mut after_open,
        )
    }

    /// Persist approvals for `slugs` atomically under `github-repos.lock`.
    pub(crate) fn approve(
        &self,
        slugs: &[RepoSlug],
        now_ms: i64,
    ) -> Result<ApproveOutcome, WriteError> {
        self.approve_with(slugs, now_ms, || {})
    }

    #[cfg(test)]
    pub(crate) fn approve_under_lock_for_tests(
        &self,
        slugs: &[RepoSlug],
        now_ms: i64,
        under_lock: impl FnOnce(),
    ) -> Result<ApproveOutcome, WriteError> {
        self.approve_with(slugs, now_ms, under_lock)
    }

    fn approve_with(
        &self,
        slugs: &[RepoSlug],
        now_ms: i64,
        under_lock: impl FnOnce(),
    ) -> Result<ApproveOutcome, WriteError> {
        if slugs.is_empty() {
            return Ok(ApproveOutcome {
                added: Vec::new(),
                already_approved: Vec::new(),
            });
        }

        let project_id_hex = self.project.digest_hex();
        ProjectConfigStore::for_project(&self.home, self.project)
            .ensure_store_dir_for(&self.manifest_path())
            .map_err(|error| classify_store_dir_error(&error))?;

        let dir = VerifiedDir::open(&self.tier_paths(), self.euid)?
            .ok_or_else(|| WriteError::Unreadable("store directory missing".to_owned()))?;
        let lock = dir.open_and_lock_exclusive()?;
        under_lock();
        dir.verify_anchored(Some(&lock))?;

        let mut repos = match dir.read_manifest(&project_id_hex, || {}, || {})? {
            ReadOutcome::Absent => Vec::new(),
            ReadOutcome::Present(approved) => approved.repos,
            ReadOutcome::Newer { version } => return Err(WriteError::Newer { version }),
        };

        let mut added = Vec::new();
        let mut already_approved = Vec::new();
        for slug in slugs {
            if repos.iter().any(|entry| &entry.slug == slug) {
                if !already_approved.iter().any(|seen| seen == slug) {
                    already_approved.push(slug.clone());
                }
                continue;
            }
            repos.push(ApprovedRepo {
                slug: slug.clone(),
                approved_ms: now_ms,
            });
            added.push(slug.clone());
        }

        if added.is_empty() {
            return Ok(ApproveOutcome {
                added,
                already_approved,
            });
        }

        repos.sort_by(|a, b| a.slug.cmp(&b.slug));
        let encoded = encode_manifest(&project_id_hex, &repos)?;
        dir.verify_anchored(Some(&lock))?;
        atomic_write_at_with_prefix(
            &dir.store_fd,
            GITHUB_REPOS_TMP_PREFIX,
            OsStr::new(GITHUB_REPOS_FILE),
            &encoded,
            0o600,
            &self.manifest_path(),
        )
        .map_err(|error| WriteError::Unreadable(error_line(&error)))?;

        Ok(ApproveOutcome {
            added,
            already_approved,
        })
    }

    /// Revoke specific approved slugs or all approved slugs (`--all`).
    pub(crate) fn revoke(&self, target: RevokeTarget<'_>) -> Result<RevokeOutcome, WriteError> {
        match self.read()? {
            ReadOutcome::Absent => return Ok(RevokeOutcome::Absent),
            ReadOutcome::Newer { version } => return Err(WriteError::Newer { version }),
            ReadOutcome::Present(_) => {}
        }

        let project_id_hex = self.project.digest_hex();
        let Some(dir) = VerifiedDir::open(&self.tier_paths(), self.euid)? else {
            return Ok(RevokeOutcome::Absent);
        };
        let lock = dir.open_and_lock_exclusive()?;
        dir.verify_anchored(Some(&lock))?;

        let mut repos = match dir.read_manifest(&project_id_hex, || {}, || {})? {
            ReadOutcome::Absent => return Ok(RevokeOutcome::Absent),
            ReadOutcome::Present(approved) => approved.repos,
            ReadOutcome::Newer { version } => return Err(WriteError::Newer { version }),
        };

        match target {
            RevokeTarget::All => {
                let previous_count = repos.len();
                dir.verify_anchored(Some(&lock))?;
                match rustix::fs::unlinkat(
                    &dir.store_fd,
                    OsStr::new(GITHUB_REPOS_FILE),
                    AtFlags::empty(),
                ) {
                    Ok(()) | Err(Errno::NOENT) => Ok(RevokeOutcome::RemovedAll { previous_count }),
                    Err(error) => Err(WriteError::Unreadable(
                        one_line::text(&error.to_string()).to_string(),
                    )),
                }
            }
            RevokeTarget::Slugs(slugs) => {
                let mut removed = Vec::new();
                repos.retain(|entry| {
                    if slugs.iter().any(|target| target == &entry.slug) {
                        removed.push(entry.slug.clone());
                        false
                    } else {
                        true
                    }
                });
                if removed.is_empty() {
                    return Ok(RevokeOutcome::Unchanged);
                }
                let encoded = encode_manifest(&project_id_hex, &repos)?;
                dir.verify_anchored(Some(&lock))?;
                atomic_write_at_with_prefix(
                    &dir.store_fd,
                    GITHUB_REPOS_TMP_PREFIX,
                    OsStr::new(GITHUB_REPOS_FILE),
                    &encoded,
                    0o600,
                    &self.manifest_path(),
                )
                .map_err(|error| WriteError::Unreadable(error_line(&error)))?;
                Ok(RevokeOutcome::Removed {
                    removed,
                    remaining: repos.len(),
                })
            }
        }
    }
}

fn classify_store_dir_error(error: &anyhow::Error) -> WriteError {
    let text = error_line(error);
    if text.contains("symbolic link") || text.contains("active project") {
        WriteError::Untrusted(AuthorityRefusal::ThroughSymlink)
    } else if text.contains("not a directory") {
        WriteError::Untrusted(AuthorityRefusal::DirNotDirectory)
    } else if text.contains("owned by another user") {
        WriteError::Untrusted(AuthorityRefusal::DirOwner)
    } else if text.contains("group- or other-writable") {
        WriteError::Untrusted(AuthorityRefusal::DirWritable)
    } else {
        WriteError::Unreadable(text)
    }
}

struct VerifiedDir {
    projects_fd: OwnedFd,
    store_fd: OwnedFd,
    project_id: OsString,
    store_dir: PathBuf,
    store_dir_id: FileIdentity,
    euid: u32,
}

impl VerifiedDir {
    fn open(route: &ProjectTierPaths, euid: u32) -> Result<Option<Self>, Problem> {
        let Some(dir) = Self::open_verified(route, euid)? else {
            return Ok(None);
        };
        if let Err(error) = check_store_route(route) {
            let line = error_line(&error);
            if line.contains("symbolic link") || line.contains("active project") {
                return Err(Problem::Untrusted(AuthorityRefusal::ThroughSymlink));
            }
            if line.contains("owned by another user") {
                return Err(Problem::Untrusted(AuthorityRefusal::DirOwner));
            }
            if line.contains("group- or other-writable") {
                return Err(Problem::Untrusted(AuthorityRefusal::DirWritable));
            }
            return Err(Problem::Unreadable(line));
        }
        Ok(Some(dir))
    }

    fn open_verified(route: &ProjectTierPaths, euid: u32) -> Result<Option<Self>, Problem> {
        let store_dir = route
            .config
            .parent()
            .ok_or_else(|| Problem::Unreadable("the store has no directory".to_owned()))?
            .to_path_buf();
        let projects_dir = store_dir
            .parent()
            .ok_or_else(|| Problem::Unreadable("the store has no parent".to_owned()))?
            .to_path_buf();
        let project_id = store_dir
            .file_name()
            .ok_or_else(|| Problem::Unreadable("the store has no name".to_owned()))?
            .to_os_string();

        let projects_fd = match rustix::fs::open(
            &projects_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(Problem::Untrusted(AuthorityRefusal::DirNotDirectory));
            }
            Err(error) => {
                return Err(Problem::Unreadable(format!(
                    "opening {}: {}",
                    one_line::path(&projects_dir),
                    one_line::text(&error.to_string())
                )));
            }
        };
        let projects_facts = opened_dir_facts(&projects_fd, &one_line::path(&projects_dir))
            .map_err(|error| Problem::Unreadable(error_line(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&projects_facts), euid) {
            return Err(Problem::Untrusted(refusal));
        }

        let store_fd = match rustix::fs::openat(
            &projects_fd,
            &project_id,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(Problem::Untrusted(AuthorityRefusal::DirNotDirectory));
            }
            Err(error) => {
                return Err(Problem::Unreadable(format!(
                    "opening {}: {}",
                    one_line::path(&store_dir),
                    one_line::text(&error.to_string())
                )));
            }
        };
        let store_facts = opened_dir_facts(&store_fd, &one_line::path(&store_dir))
            .map_err(|error| Problem::Unreadable(error_line(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&store_facts), euid) {
            return Err(Problem::Untrusted(refusal));
        }

        Ok(Some(Self {
            projects_fd,
            store_fd,
            project_id,
            store_dir,
            store_dir_id: FileIdentity {
                dev: store_facts.dev,
                ino: store_facts.ino,
            },
            euid,
        }))
    }

    fn verify_lock_if_present(&self) -> Result<Option<OpenedLock>, Problem> {
        open_verified_lock_if_present_at(
            &self.store_fd,
            OsStr::new(LOCK_FILE),
            self.euid,
            &self.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| Problem::Unreadable(error_line(&error)))
    }

    fn open_and_lock_exclusive(&self) -> Result<OpenedLock, WriteError> {
        let lock = open_verified_lock_at(
            &self.store_fd,
            OsStr::new(LOCK_FILE),
            self.euid,
            &self.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| WriteError::LockUnopenable(error_line(&error)))?;
        match flock_exclusive_within(&lock.file, COMMIT_LOCK_WAIT, |_| {})
            .map_err(|error| WriteError::LockBusy(error_line(&error)))?
        {
            FlockWait::Acquired => Ok(lock),
            FlockWait::TimedOut => Err(WriteError::LockBusy(format!(
                "timed out after {}s waiting for {LOCK_FILE}",
                COMMIT_LOCK_WAIT.as_secs()
            ))),
        }
    }

    fn verify_anchored(&self, lock: Option<&OpenedLock>) -> Result<(), Problem> {
        let projects_facts = opened_dir_facts(&self.projects_fd, &"the projects directory")
            .map_err(|error| Problem::Unreadable(error_line(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&projects_facts), self.euid) {
            return Err(Problem::Untrusted(refusal));
        }
        let store_facts = opened_dir_facts(&self.store_fd, &"the project store")
            .map_err(|error| Problem::Unreadable(error_line(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&store_facts), self.euid) {
            return Err(Problem::Untrusted(refusal));
        }
        let anchored = rustix::fs::statat(
            &self.projects_fd,
            &self.project_id,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|_| Problem::Displaced)?;
        if FileType::from_raw_mode(anchored.st_mode) != FileType::Directory
            || anchored.st_dev as u64 != self.store_dir_id.dev
            || anchored.st_ino != self.store_dir_id.ino
        {
            return Err(Problem::Displaced);
        }
        if let Some(lock) = lock {
            let live = rustix::fs::statat(
                &self.store_fd,
                OsStr::new(LOCK_FILE),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|_| Problem::Displaced)?;
            let live_identity = FileIdentity {
                dev: live.st_dev as u64,
                ino: live.st_ino,
            };
            if FileType::from_raw_mode(live.st_mode) != FileType::RegularFile
                || live_identity != lock.identity
            {
                return Err(Problem::Displaced);
            }
        }
        Ok(())
    }

    fn read_manifest(
        &self,
        expected_project_hex: &str,
        mut before_open: impl FnMut(),
        mut after_open: impl FnMut(),
    ) -> Result<ReadOutcome, Problem> {
        let path = self.store_dir.join(GITHUB_REPOS_FILE);
        for _ in 0..READ_ATTEMPTS {
            let opened = match open_regular_no_follow_at_classified_checkpointed(
                &self.store_fd,
                OsStr::new(GITHUB_REPOS_FILE),
                &path,
                &mut before_open,
                &mut after_open,
            )
            .map_err(|error| Problem::Unreadable(error_line(&error)))?
            {
                OpenNoFollowOutcome::File(opened) => opened,
                OpenNoFollowOutcome::Symlink => {
                    return Err(Problem::Untrusted(AuthorityRefusal::ThroughSymlink));
                }
                OpenNoFollowOutcome::NotRegular(kind) => {
                    return Err(Problem::Damaged(Damage::NotAFile(kind)));
                }
                OpenNoFollowOutcome::NotFound => return Ok(ReadOutcome::Absent),
            };

            let facts = opened.facts();
            if facts.nlink == 0 {
                continue;
            }
            let store_dir_facts = opened_dir_facts(&self.store_fd, &"the project store")
                .map_err(|error| Problem::Unreadable(error_line(&error)))?;
            if let Some(refusal) = authority_refusal(
                Reached::Direct(file_facts(&facts)),
                dir_facts(&store_dir_facts),
                self.euid,
            ) {
                return Err(Problem::Untrusted(refusal));
            }

            if facts.size > MAX_GITHUB_REPOS_STORE_BYTES {
                let probe = opened
                    .prefix(VERSION_PROBE_BYTES)
                    .map_err(|error| Problem::Unreadable(error_line(&error)))?;
                return match leading_version(&probe) {
                    VersionProbe::Known(v) if v > STORE_VERSION => {
                        Ok(ReadOutcome::Newer { version: v })
                    }
                    VersionProbe::Known(v) => Err(Problem::Damaged(if v < STORE_VERSION {
                        Damage::OlderVersion(v)
                    } else {
                        Damage::TooLarge
                    })),
                    VersionProbe::Malformed => Err(Problem::Damaged(Damage::Undecodable)),
                    VersionProbe::Undecided => Err(Problem::Damaged(Damage::TooLarge)),
                };
            }

            let bytes = match opened.read_bounded_classified(MAX_GITHUB_REPOS_STORE_BYTES) {
                Ok(bytes) => bytes,
                Err(ReadBoundedError::TooLarge) => return Err(Problem::Damaged(Damage::TooLarge)),
                Err(ReadBoundedError::Io(error)) => {
                    return Err(Problem::Unreadable(error_line(&error)));
                }
            };
            return decode_manifest(
                &bytes,
                expected_project_hex,
                raw_mode_u32(facts.mode) & 0o777,
            );
        }
        Err(Problem::Unsettled)
    }
}

fn decode_manifest(
    bytes: &[u8],
    expected_project_hex: &str,
    mode: u32,
) -> Result<ReadOutcome, Problem> {
    match leading_version(bytes) {
        VersionProbe::Known(v) if v > STORE_VERSION => {
            return Ok(ReadOutcome::Newer { version: v });
        }
        VersionProbe::Known(v) if v < STORE_VERSION => {
            return Err(Problem::Damaged(Damage::OlderVersion(v)));
        }
        VersionProbe::Malformed => return Err(Problem::Damaged(Damage::Undecodable)),
        VersionProbe::Known(_) | VersionProbe::Undecided => {}
    }

    if let Ok(ver) = serde_json::from_slice::<VersionOnly>(bytes) {
        if ver.version > STORE_VERSION {
            return Ok(ReadOutcome::Newer {
                version: ver.version,
            });
        }
        if ver.version < STORE_VERSION {
            return Err(Problem::Damaged(Damage::OlderVersion(ver.version)));
        }
    }

    let manifest: ManifestFile =
        serde_json::from_slice(bytes).map_err(|_| Problem::Damaged(Damage::Undecodable))?;
    if manifest.version != STORE_VERSION {
        return Err(Problem::Damaged(Damage::Undecodable));
    }
    if manifest.project != expected_project_hex {
        return Err(Problem::Damaged(Damage::Invalid(
            "manifest project digest does not match this project",
        )));
    }
    if manifest.repos.len() > MAX_APPROVED_REPOS_PER_PROJECT {
        return Err(Problem::Damaged(Damage::Invalid(
            "more than 256 approved repositories",
        )));
    }

    let mut repos = Vec::with_capacity(manifest.repos.len());
    let mut seen = BTreeSet::new();
    for entry in manifest.repos {
        let slug = RepoSlug::parse(&entry.slug)
            .map_err(|_| Problem::Damaged(Damage::Invalid("invalid repository slug")))?;
        if entry.approved_ms < 0 {
            return Err(Problem::Damaged(Damage::Invalid(
                "negative approval timestamp",
            )));
        }
        if !seen.insert(slug.clone()) {
            return Err(Problem::Damaged(Damage::Invalid(
                "duplicate approved repository slug",
            )));
        }
        repos.push(ApprovedRepo {
            slug,
            approved_ms: entry.approved_ms,
        });
    }

    Ok(ReadOutcome::Present(ApprovedStore { repos, mode }))
}

fn encode_manifest(project_hex: &str, repos: &[ApprovedRepo]) -> Result<Vec<u8>, WriteError> {
    let entries: Vec<StoredRepoEntry> = repos
        .iter()
        .map(|entry| StoredRepoEntry {
            slug: entry.slug.as_str().to_owned(),
            approved_ms: entry.approved_ms,
        })
        .collect();
    let encoded = serde_json::to_vec_pretty(&ManifestFile {
        version: STORE_VERSION,
        project: project_hex.to_owned(),
        repos: entries,
    })
    .map_err(|error| WriteError::Unreadable(error_line(&error)))?;
    if !repo_store_within_limits(repos.len(), encoded.len() as u64) {
        return Err(WriteError::Full);
    }
    Ok(encoded)
}

#[derive(Debug, PartialEq, Eq)]
enum VersionProbe {
    Known(u32),
    Malformed,
    Undecided,
}

fn leading_version(prefix: &[u8]) -> VersionProbe {
    fn skip_space(mut bytes: &[u8]) -> &[u8] {
        while let [b' ' | b'\t' | b'\r' | b'\n', rest @ ..] = bytes {
            bytes = rest;
        }
        bytes
    }
    let Some(rest) = skip_space(prefix).strip_prefix(&b"{"[..]) else {
        return VersionProbe::Undecided;
    };
    let Some(rest) = skip_space(rest).strip_prefix(&b"\"version\""[..]) else {
        return VersionProbe::Undecided;
    };
    let Some(rest) = skip_space(rest).strip_prefix(&b":"[..]) else {
        return VersionProbe::Undecided;
    };
    let rest = skip_space(rest);
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if digits == 0 {
        return if rest.is_empty() {
            VersionProbe::Undecided
        } else {
            VersionProbe::Malformed
        };
    }
    let after = &rest[digits..];
    match after.first() {
        None => return VersionProbe::Undecided,
        Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}') => {}
        Some(_) => return VersionProbe::Malformed,
    }
    if digits > 1 && rest[0] == b'0' {
        return VersionProbe::Malformed;
    }
    match skip_space(after).first() {
        Some(b',' | b'}') => {}
        _ => return VersionProbe::Undecided,
    }
    match std::str::from_utf8(&rest[..digits])
        .ok()
        .and_then(|digits| digits.parse::<u32>().ok())
    {
        Some(v) => VersionProbe::Known(v),
        None => VersionProbe::Malformed,
    }
}

fn dir_facts(facts: &OpenedDirFacts) -> DirFacts {
    DirFacts {
        is_dir: true,
        uid: facts.uid,
        mode: facts.mode,
    }
}

fn file_facts(facts: &HostFileFacts) -> FileFacts {
    FileFacts {
        uid: facts.uid,
        mode: raw_mode_u32(facts.mode),
        nlink: facts.nlink,
    }
}

fn error_line(error: &dyn std::fmt::Display) -> String {
    one_line::text(&format!("{error:#}")).to_string()
}
