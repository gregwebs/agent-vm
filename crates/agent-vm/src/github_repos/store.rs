//! Descriptor-anchored `github-repos.json` store and coordination lock (#801).
//!
//! Matches the ADR-0040 / ADR-0073 / ADR-0078 trust boundary:
//! * Read paths create nothing (no directory, no lock, no file).
//! * Every read and write opens `projects/` and `projects/<id>/` with
//!   `O_NOFOLLOW | O_DIRECTORY`, enforces `authority_dir_refusal` and the shared
//!   reader route (`project_config_writer::route`), and performs every lock, read,
//!   rename, and unlink relative to the verified `store_fd`.
//! * Authority files that are damaged, untrusted, or written by a newer release
//!   always fail closed without auto-repair.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{AtFlags, FileType};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::{
    GITHUB_REPOS_FILE, MAX_APPROVED_REPOS_PER_PROJECT, MAX_GITHUB_REPOS_STORE_BYTES, RepoSlug,
    repo_store_within_limits,
};
use crate::authority_manifest::{
    self, Attempt, AuthorityRefusal, Growth, KEY_VERSION, ManifestDamage, ManifestPolicy,
    ManifestProblem, Measured, Probe, VersionProbe, dir_facts, error_line, leading_version,
    not_a_file_clause,
};
use crate::config_authority::{authority_dir_refusal, raw_mode_u32};
use crate::host_paths::{
    FlockWait, OpenNoFollowOutcome, OpenedLock, atomic_write_at_with_prefix, current_euid,
    flock_exclusive_within, open_regular_no_follow_at_classified_checkpointed,
    open_verified_lock_at, open_verified_lock_if_present_at, opened_dir_facts,
};
use crate::one_line;
use crate::project::ProjectDir;
use crate::project_config::{
    ProjectRouteRefusal, ProjectTierPaths, RouteAnchor, check_store_alias,
};
use crate::project_config_writer::Level;
use crate::project_config_writer::ProjectConfigStore;
use crate::project_config_writer::route::{
    self, InspectError, RouteFailure, RouteKind, StoreDir, StoreFence, StoreRouteName,
};

pub(crate) const LOCK_FILE: &str = "github-repos.lock";
const GITHUB_REPOS_TMP_PREFIX: &str = ".agent-vm-repos-tmp-";
const STORE_VERSION: u32 = 2;
const COMMIT_LOCK_WAIT: Duration = Duration::from_secs(5);
/// This store's manifest policy: the shared read, with the strict
/// `"version"` key the GitHub manifest has always used.
const POLICY: ManifestPolicy = ManifestPolicy {
    max_bytes: MAX_GITHUB_REPOS_STORE_BYTES,
    probe: Probe::Strict { key: KEY_VERSION },
    versions: STORE_VERSION..=STORE_VERSION,
    growth: Growth::Damaged,
    unreadable: error_line,
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    /// First field, always: `leading_version` relies on this ordering.
    version: u32,
    project: String,
    repos: Vec<StoredRepoEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RepoDecision {
    Approved,
    Declined,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRepoEntry {
    slug: String,
    decision: RepoDecision,
    decided_ms: i64,
}

#[derive(Debug, Deserialize)]
struct VersionOnly {
    version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecidedRepo {
    pub(crate) slug: RepoSlug,
    pub(crate) decision: RepoDecision,
    pub(crate) decided_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecisionStore {
    pub(crate) repos: Vec<DecidedRepo>,
    pub(crate) mode: u32,
}

impl DecisionStore {
    pub(crate) fn approved_slugs(&self) -> Vec<RepoSlug> {
        self.repos
            .iter()
            .filter(|entry| entry.decision == RepoDecision::Approved)
            .map(|entry| entry.slug.clone())
            .collect()
    }

    pub(crate) fn declined(&self) -> impl Iterator<Item = &DecidedRepo> {
        self.repos
            .iter()
            .filter(|entry| entry.decision == RepoDecision::Declined)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadOutcome {
    Absent,
    Present(DecisionStore),
    Newer { version: u32 },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DecisionOutcome {
    pub(crate) newly_approved: Vec<RepoSlug>,
    pub(crate) already_approved: Vec<RepoSlug>,
    pub(crate) newly_declined: Vec<RepoSlug>,
    pub(crate) already_declined: Vec<RepoSlug>,
    /// Complete decision set read or written under the store lock.
    pub(crate) decisions: Vec<DecidedRepo>,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApproveOutcome {
    pub(crate) added: Vec<RepoSlug>,
    pub(crate) already_approved: Vec<RepoSlug>,
    /// Complete decision set read or written under the store lock.
    pub(crate) decisions: Vec<DecidedRepo>,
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
            Self::NotAFile(kind) => not_a_file_clause(kind.is_dir()),
            Self::TooLarge => ManifestDamage::TooLarge.clause(MAX_GITHUB_REPOS_STORE_BYTES),
            Self::Undecodable => ManifestDamage::Undecodable.clause(MAX_GITHUB_REPOS_STORE_BYTES),
            Self::OlderVersion(v) => {
                ManifestDamage::OlderVersion(*v).clause(MAX_GITHUB_REPOS_STORE_BYTES)
            }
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
                crate::authority_manifest::refusal_clause(refusal)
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
                crate::authority_manifest::refusal_clause(refusal)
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

impl From<ManifestProblem> for Problem {
    fn from(problem: ManifestProblem) -> Self {
        match problem {
            ManifestProblem::Untrusted(refusal) => Self::Untrusted(refusal),
            ManifestProblem::Damaged(damage) => Self::Damaged(damage.into()),
            ManifestProblem::Unreadable(error) => Self::Unreadable(error),
        }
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
        let Some(dir) = GithubStoreDir::open(&self.tier_paths(), self.euid)? else {
            return Ok(ReadOutcome::Absent);
        };
        let _lock = dir.verify_lock_if_present()?;
        dir.read_manifest(
            &self.project.digest_hex(),
            &mut before_open,
            &mut after_open,
        )
    }

    /// Record approved and declined decisions in one locked write under
    /// `github-repos.lock`. A repository named in both sets is recorded as
    /// approved; approval overrides a prior decline.
    pub(crate) fn decide(
        &self,
        approved: &[RepoSlug],
        declined: &[RepoSlug],
        now_ms: i64,
    ) -> Result<DecisionOutcome, WriteError> {
        self.decide_with(approved, declined, now_ms, || {}, || {})
    }

    /// Persist approvals for `slugs` atomically under `github-repos.lock`.
    #[cfg(test)]
    pub(crate) fn approve(
        &self,
        slugs: &[RepoSlug],
        now_ms: i64,
    ) -> Result<ApproveOutcome, WriteError> {
        self.approve_with(slugs, now_ms, || {}, || {})
    }

    #[cfg(test)]
    pub(crate) fn approve_under_lock_for_tests(
        &self,
        slugs: &[RepoSlug],
        now_ms: i64,
        under_lock: impl FnOnce(),
    ) -> Result<ApproveOutcome, WriteError> {
        self.approve_with(slugs, now_ms, under_lock, || {})
    }

    /// Approval with a checkpoint between the create walk and the re-admission of the
    /// names it created, so a test can stage a route replaced in that interval.
    #[cfg(test)]
    pub(crate) fn approve_checkpointed_for_tests(
        &self,
        slugs: &[RepoSlug],
        now_ms: i64,
        after_create_walk: impl FnOnce(),
    ) -> Result<ApproveOutcome, WriteError> {
        self.approve_with(slugs, now_ms, || {}, after_create_walk)
    }

    #[cfg(test)]
    fn approve_with(
        &self,
        slugs: &[RepoSlug],
        now_ms: i64,
        under_lock: impl FnOnce(),
        after_create_walk: impl FnOnce(),
    ) -> Result<ApproveOutcome, WriteError> {
        let outcome = self.decide_with(slugs, &[], now_ms, under_lock, after_create_walk)?;
        Ok(ApproveOutcome {
            added: outcome.newly_approved,
            already_approved: outcome.already_approved,
            decisions: outcome.decisions,
        })
    }

    fn decide_with(
        &self,
        approved: &[RepoSlug],
        declined: &[RepoSlug],
        now_ms: i64,
        under_lock: impl FnOnce(),
        after_create_walk: impl FnOnce(),
    ) -> Result<DecisionOutcome, WriteError> {
        let mut outcome = DecisionOutcome::default();
        if approved.is_empty() && declined.is_empty() {
            return Ok(outcome);
        }

        let project_id_hex = self.project.digest_hex();
        let dir = GithubStoreDir(
            ProjectConfigStore::for_project(&self.home, self.project)
                .create_store_dir_for(&self.manifest_path(), self.euid)
                .map_err(|error| approval_refusal(&error))?,
        );
        after_create_walk();
        // HEAD re-opened `projects/<id>` by pathname here, so a `projects/` renamed
        // aside and replaced refused before any lock or write. The held descriptors
        // state the same names again: `projects` inside `agent-vm`, then the store
        // inside `projects/` and its authority (§1.7.4, plan §6.7 F-5).
        dir.verify_route_names().map_err(route_name_refusal)?;
        dir.verify_anchored(None)?;

        let lock = dir.open_and_lock_exclusive()?;
        under_lock();
        dir.verify_anchored(Some(&lock))?;

        let mut repos = match dir.read_manifest(&project_id_hex, || {}, || {})? {
            ReadOutcome::Absent => Vec::new(),
            ReadOutcome::Present(store) => store.repos,
            ReadOutcome::Newer { version } => return Err(WriteError::Newer { version }),
        };

        let approved_requested: BTreeSet<RepoSlug> = approved.iter().cloned().collect();
        let mut changed = false;

        let mut declined_seen = BTreeSet::new();
        for slug in declined {
            if approved_requested.contains(slug) || !declined_seen.insert(slug.clone()) {
                continue;
            }
            match repos.iter_mut().find(|entry| &entry.slug == slug) {
                Some(entry) if entry.decision == RepoDecision::Declined => {
                    outcome.already_declined.push(slug.clone());
                }
                Some(entry) => {
                    entry.slug = slug.clone();
                    entry.decision = RepoDecision::Declined;
                    entry.decided_ms = now_ms;
                    outcome.newly_declined.push(slug.clone());
                    changed = true;
                }
                None => {
                    repos.push(DecidedRepo {
                        slug: slug.clone(),
                        decision: RepoDecision::Declined,
                        decided_ms: now_ms,
                    });
                    outcome.newly_declined.push(slug.clone());
                    changed = true;
                }
            }
        }

        let mut approved_seen = BTreeSet::new();
        for slug in approved {
            if !approved_seen.insert(slug.clone()) {
                continue;
            }
            match repos.iter_mut().find(|entry| &entry.slug == slug) {
                Some(entry) if entry.decision == RepoDecision::Approved => {
                    outcome.already_approved.push(slug.clone());
                }
                Some(entry) => {
                    entry.slug = slug.clone();
                    entry.decision = RepoDecision::Approved;
                    entry.decided_ms = now_ms;
                    outcome.newly_approved.push(slug.clone());
                    changed = true;
                }
                None => {
                    repos.push(DecidedRepo {
                        slug: slug.clone(),
                        decision: RepoDecision::Approved,
                        decided_ms: now_ms,
                    });
                    outcome.newly_approved.push(slug.clone());
                    changed = true;
                }
            }
        }

        if !changed {
            outcome.decisions = repos;
            return Ok(outcome);
        }

        repos.sort_by(|a, b| a.slug.cmp(&b.slug));
        outcome.decisions = repos.clone();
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

        Ok(outcome)
    }

    /// Revoke specific approved slugs or all approved slugs (`--all`).
    pub(crate) fn revoke(&self, target: RevokeTarget<'_>) -> Result<RevokeOutcome, WriteError> {
        match self.read()? {
            ReadOutcome::Absent => return Ok(RevokeOutcome::Absent),
            ReadOutcome::Newer { version } => return Err(WriteError::Newer { version }),
            ReadOutcome::Present(_) => {}
        }

        let project_id_hex = self.project.digest_hex();
        let Some(dir) = GithubStoreDir::open(&self.tier_paths(), self.euid)? else {
            return Ok(RevokeOutcome::Absent);
        };
        let lock = dir.open_and_lock_exclusive()?;
        dir.verify_anchored(Some(&lock))?;

        let mut repos = match dir.read_manifest(&project_id_hex, || {}, || {})? {
            ReadOutcome::Absent => return Ok(RevokeOutcome::Absent),
            ReadOutcome::Present(store) => store.repos,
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

/// §1.7.4: the verdict HEAD's prose matching reached for each writer sentence, decided
/// by the sentence's kind.
pub(super) fn approval_refusal(error: &anyhow::Error) -> WriteError {
    match error.downcast_ref::<RouteFailure>().map(RouteFailure::kind) {
        Some(RouteKind::Authority(refusal)) => WriteError::Untrusted(refusal),
        Some(
            RouteKind::SymbolicLink
            | RouteKind::DanglingAlias
            | RouteKind::AncestryUnverifiable
            | RouteKind::UncontrolledAncestry
            | RouteKind::InsideProject
            | RouteKind::ProjectRootReplaced,
        ) => WriteError::Untrusted(AuthorityRefusal::ThroughSymlink),
        Some(
            RouteKind::NotADirectory | RouteKind::Unresolvable(std::io::ErrorKind::NotADirectory),
        ) => WriteError::Untrusted(AuthorityRefusal::DirNotDirectory),
        // §6.7 F-4 (amended): HEAD compared the rendered line **case-sensitively**, so
        // only a syscall sentence that literally contains `symbolic link` was untrusted.
        // `ELOOP` renders "Too many levels of symbolic links" and keeps `ThroughSymlink`;
        // `ENOTDIR` renders "Not a directory", which HEAD's `not a directory` did not
        // match, so a `$HOME` that is a file stays `Unreadable` — deliberately, because
        // that condition is stable, not a race (§1.4). The equivalent `Unresolvable` case
        // is unreachable: `ErrorKind` cannot name `ELOOP` on this toolchain, and a level
        // that loops is refused by `open_child` before any measurement of it.
        Some(RouteKind::Io(Errno::LOOP)) => WriteError::Untrusted(AuthorityRefusal::ThroughSymlink),
        _ => WriteError::Unreadable(error_line(error)),
    }
}

/// HEAD's re-admission of the created store by pathname, on the names the create walk
/// holds: a route replaced under it is "store directory missing", in HEAD's words.
fn route_name_refusal(refusal: StoreRouteName) -> WriteError {
    match refusal {
        StoreRouteName::Displaced => WriteError::Unreadable("store directory missing".to_owned()),
        StoreRouteName::Unreadable(error) => WriteError::Unreadable(error_line(&error)),
    }
}

/// One admitted project store, as this store reads it: the shared Inspect walk plus
/// HEAD's store-authority and alias checks, in HEAD's order (§1.7.3).
struct GithubStoreDir(StoreDir);

impl std::ops::Deref for GithubStoreDir {
    type Target = StoreDir;
    fn deref(&self) -> &StoreDir {
        &self.0
    }
}

impl GithubStoreDir {
    fn open(route: &ProjectTierPaths, euid: u32) -> Result<Option<Self>, Problem> {
        let Some(dir) = route::inspect(route, euid, &|path| one_line::path(path).to_string())
            .map_err(|error| route_problem(route, error))?
        else {
            return Ok(None);
        };
        if let Some(refusal) = authority_dir_refusal(dir_facts(&dir.store_facts), euid) {
            return Err(Problem::Untrusted(refusal));
        }
        // HEAD matched "active project" in this sentence; every other alias-check
        // sentence matched nothing (OPEN-2 for the path text in it).
        match check_store_alias(route) {
            Ok(()) => Ok(Some(Self(dir))),
            Err(refusal) => Err(alias_problem(route, refusal)),
        }
    }
}

/// §1.7.3 rows 8-9: how the alias rule's refusals reach this store. HEAD matched
/// "active project" in the sentence and reported everything else as unreadable; the
/// typed refusal decides that here, so the mapping itself is exercised.
pub(super) fn alias_problem(route: &ProjectTierPaths, refusal: ProjectRouteRefusal) -> Problem {
    match refusal {
        ProjectRouteRefusal::InsideProject => Problem::Untrusted(AuthorityRefusal::ThroughSymlink),
        refusal => Problem::Unreadable(error_line(&refusal.into_error(&route.config))),
    }
}

/// §1.7.3 rows 2-6, in HEAD's words.
fn route_problem(route: &ProjectTierPaths, error: InspectError) -> Problem {
    let store = route.config.parent().unwrap_or(Path::new(""));
    let projects = store.parent().unwrap_or(Path::new(""));
    let opening = |path: &Path, errno: Errno| {
        format!(
            "opening {}: {}",
            one_line::path(path),
            one_line::text(&errno.to_string())
        )
    };
    match error {
        InspectError::NoStorePath(text) => Problem::Unreadable(text.to_owned()),
        InspectError::Call {
            errno: Errno::LOOP | Errno::NOTDIR,
            ..
        } => Problem::Untrusted(AuthorityRefusal::DirNotDirectory),
        InspectError::Call {
            level: Level::Store,
            errno,
            ..
        } => Problem::Unreadable(opening(store, errno)),
        InspectError::Call { errno, .. } => Problem::Unreadable(opening(projects, errno)),
        InspectError::Measure(error) => Problem::Unreadable(error_line(&error)),
        InspectError::ProjectsAuthority(refusal) => Problem::Untrusted(refusal),
    }
}

impl GithubStoreDir {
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
        self.verify_store_anchored(lock.map(|lock| (OsStr::new(LOCK_FILE), lock.identity)))
            .map_err(|fence| match fence {
                StoreFence::Unreadable(error) => Problem::Unreadable(error_line(&error)),
                StoreFence::Untrusted(refusal) => Problem::Untrusted(refusal),
                StoreFence::Displaced => Problem::Displaced,
            })
    }

    fn read_manifest(
        &self,
        expected_project_hex: &str,
        mut before_open: impl FnMut(),
        mut after_open: impl FnMut(),
    ) -> Result<ReadOutcome, Problem> {
        let path = self.store_dir.join(GITHUB_REPOS_FILE);
        authority_manifest::read_settled(|| {
            let opened = match open_regular_no_follow_at_classified_checkpointed(
                &self.store_fd,
                OsStr::new(GITHUB_REPOS_FILE),
                &path,
                &mut before_open,
                &mut after_open,
            ) {
                Err(error) => {
                    return Attempt::Done(Err(Problem::Unreadable(error_line(&error))));
                }
                Ok(OpenNoFollowOutcome::File(opened)) => opened,
                Ok(OpenNoFollowOutcome::Symlink) => {
                    return Attempt::Done(Err(Problem::Untrusted(
                        AuthorityRefusal::ThroughSymlink,
                    )));
                }
                Ok(OpenNoFollowOutcome::NotRegular(kind)) => {
                    return Attempt::Done(Err(Problem::Damaged(Damage::NotAFile(kind))));
                }
                Ok(OpenNoFollowOutcome::NotFound) => return Attempt::Done(Ok(ReadOutcome::Absent)),
            };
            let dir = || {
                opened_dir_facts(&self.store_fd, &"the project store")
                    .map(|facts| dir_facts(&facts))
                    .map_err(|error| ManifestProblem::Unreadable(error_line(&error)))
            };
            authority_manifest::classify_opened(opened, dir, self.euid, &POLICY).map(|result| {
                match result {
                    Ok(Measured::Bytes { bytes, facts }) => decode_manifest(
                        &bytes,
                        expected_project_hex,
                        raw_mode_u32(facts.mode) & 0o777,
                    ),
                    Ok(Measured::OversizedNewer { v }) => Ok(ReadOutcome::Newer { version: v }),
                    Err(problem) => Err(problem.into()),
                }
            })
        })
        .unwrap_or(Err(Problem::Unsettled))
    }
}

fn decode_manifest(
    bytes: &[u8],
    expected_project_hex: &str,
    mode: u32,
) -> Result<ReadOutcome, Problem> {
    match leading_version(bytes, KEY_VERSION) {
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
            "more than 256 repository entries",
        )));
    }

    let mut repos = Vec::with_capacity(manifest.repos.len());
    let mut seen = BTreeSet::new();
    for entry in manifest.repos {
        let slug = RepoSlug::parse(&entry.slug)
            .map_err(|_| Problem::Damaged(Damage::Invalid("invalid repository slug")))?;
        if entry.decided_ms < 0 {
            return Err(Problem::Damaged(Damage::Invalid(
                "negative decision timestamp",
            )));
        }
        if !seen.insert(slug.clone()) {
            return Err(Problem::Damaged(Damage::Invalid(
                "duplicate repository slug",
            )));
        }
        repos.push(DecidedRepo {
            slug,
            decision: entry.decision,
            decided_ms: entry.decided_ms,
        });
    }

    Ok(ReadOutcome::Present(DecisionStore { repos, mode }))
}

fn encode_manifest(project_hex: &str, repos: &[DecidedRepo]) -> Result<Vec<u8>, WriteError> {
    let entries: Vec<StoredRepoEntry> = repos
        .iter()
        .map(|entry| StoredRepoEntry {
            slug: entry.slug.as_str().to_owned(),
            decision: entry.decision,
            decided_ms: entry.decided_ms,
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
