//! The reader half of the project-store route (#863, ADR-0073): one descriptor walk every reader
//! shares. The writer half is `walk_for`/`verify_anchored` in the parent; readers apply HEAD's
//! reader rule (§1.6.2).

use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::Level;
use crate::config_authority::{AuthorityRefusal, authority_dir_refusal};
use crate::host_paths::{FileIdentity, OpenedDirFacts};
use crate::project_config::{ProjectTierPaths, RouteAnchor};

/// Which syscall of the walk failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteCall {
    /// The no-follow `statat` that classifies `projects` or the store before it is opened.
    Stat,
    Open,
}

/// Why a reader walk did not reach an admitted store, as measured facts. Each surface
/// renders these in its own HEAD words (§1.7).
#[derive(Debug)]
pub(crate) enum InspectError {
    /// The tier's path has no store directory, parent or name. The text is HEAD's own
    /// (`config_pins/store.rs`: "the store has no directory" and its two siblings), which
    /// the pin store renders unchanged; the `config.toml` load renders all three as
    /// HEAD's one no-parent sentence.
    NoStorePath(&'static str),
    /// `call` on `level` failed with `errno`. `entry` is what the no-follow stat said the
    /// name is, when it said anything (only for an `Open` of `projects` or the store).
    Call {
        level: Level,
        call: RouteCall,
        errno: Errno,
        entry: Option<FileType>,
    },
    /// `opened_dir_facts` of the opened `projects` or store descriptor failed (the error
    /// names the directory through the caller's label). No level field: no surface's
    /// wording depends on which of the two it was.
    Measure(anyhow::Error),
    /// `projects/` is not exclusively this user's.
    ProjectsAuthority(AuthorityRefusal),
}

/// The opened route down to one project store. Cannot be built outside this module.
pub(crate) struct StoreDir {
    pub(crate) projects_fd: OwnedFd,
    pub(crate) store_fd: OwnedFd,
    pub(crate) project_id: OsString,
    /// The store directory in the caller's spelling (the tier's `config.parent()`).
    pub(crate) store_dir: PathBuf,
    pub(crate) store_dir_id: FileIdentity,
    /// `fstat` of `store_fd` at open; each surface judges its authority in its own order.
    pub(crate) store_facts: OpenedDirFacts,
    pub(crate) euid: u32,
    /// `$HOME`, `.config`, `agent-vm` (empty for an uncaptured test tier).
    _upper: Vec<OwnedFd>,
}

/// What HEAD's reader fence found (§1.6.3).
#[derive(Debug)]
pub(crate) enum StoreFence {
    Unreadable(anyhow::Error),
    Untrusted(AuthorityRefusal),
    Displaced,
}

/// Why re-stating the route's own names failed (§1.7.4): the check HEAD made by
/// re-opening `projects/<id>` by pathname after its create walk.
#[derive(Debug)]
pub(crate) enum StoreRouteName {
    /// A held name no longer names the descriptor the walk opened there.
    Displaced,
    /// Stating the name failed for a reason other than the name having moved.
    Unreadable(anyhow::Error),
}

impl StoreDir {
    /// The store a completed writer walk opened (GitHub approval's create walk).
    ///
    /// The one owner of the completed-walk shape: a walk that reached the store ends
    /// with `[... , projects/, store/]`, and anything else is refused here instead of
    /// being reached by an `expect` in this function and a second bail in the caller.
    /// The refusal is HEAD's own sentence for the condition, and it never panics.
    pub(super) fn from_walk(
        walk: super::RouteWalk,
        subject: &Path,
        project_id: &OsStr,
        euid: u32,
    ) -> anyhow::Result<Self> {
        let mut levels = walk.levels;
        let store = levels.pop().filter(|level| level.level == Level::Store);
        let projects = levels.pop().filter(|level| level.level == Level::Projects);
        let (Some(store), Some(projects)) = (store, projects) else {
            return Err(anyhow::anyhow!(
                "{}: the project store directory could not be created",
                super::quoted_path(subject),
            ));
        };
        Ok(Self {
            store_dir_id: store.identity(),
            projects_fd: projects.fd,
            store_fd: store.fd,
            project_id: project_id.to_os_string(),
            store_dir: subject.parent().map(Path::to_path_buf).unwrap_or_default(),
            store_facts: store.facts,
            euid,
            _upper: levels.into_iter().map(|level| level.fd).collect(),
        })
    }

    /// HEAD's reader fence, statement for statement (it was `VerifiedStoreDir::verify_anchored`,
    /// `config_pins/store.rs:2264-2305`, and `VerifiedDir::verify_anchored`,
    /// `github_repos/store.rs:630-671`): re-measure `projects/` and the store, state
    /// `<project-id>` again from `projects_fd`, and state a held lock's name again from
    /// `store_fd`. A replaced store or lock fails closed, never looks absent.
    ///
    /// The pin store's fence now has this owner rather than its own copy, and the GitHub
    /// reader's walk (`VerifiedDir`, `github_repos/store.rs:523-628`) and its copy of this
    /// fence (`github_repos/store.rs:659-704`) are gone: both readers share this one.
    ///
    /// `$HOME`, `.config` and `agent-vm` are not re-measured: readers trust them by their
    /// spelling (ADR-0040's accepted gap, ADR-0073), so this fence re-states the names
    /// below `projects/` only.
    pub(crate) fn verify_store_anchored(
        &self,
        lock: Option<(&OsStr, FileIdentity)>,
    ) -> Result<(), StoreFence> {
        let projects_facts =
            crate::host_paths::opened_dir_facts(&self.projects_fd, &"the projects directory")
                .map_err(StoreFence::Unreadable)?;
        if let Some(refusal) = authority_dir_refusal(
            crate::authority_manifest::dir_facts(&projects_facts),
            self.euid,
        ) {
            return Err(StoreFence::Untrusted(refusal));
        }
        let store_facts = crate::host_paths::opened_dir_facts(&self.store_fd, &"the project store")
            .map_err(StoreFence::Unreadable)?;
        if let Some(refusal) = authority_dir_refusal(
            crate::authority_manifest::dir_facts(&store_facts),
            self.euid,
        ) {
            return Err(StoreFence::Untrusted(refusal));
        }
        let anchored = rustix::fs::statat(
            &self.projects_fd,
            &self.project_id,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|_| StoreFence::Displaced)?;
        if FileType::from_raw_mode(anchored.st_mode) != FileType::Directory
            || anchored.st_dev as u64 != self.store_dir_id.dev
            || anchored.st_ino != self.store_dir_id.ino
        {
            return Err(StoreFence::Displaced);
        }
        if let Some((name, identity)) = lock {
            let live = rustix::fs::statat(&self.store_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| StoreFence::Displaced)?;
            let live_identity = FileIdentity {
                dev: live.st_dev as u64,
                ino: live.st_ino,
            };
            if FileType::from_raw_mode(live.st_mode) != FileType::RegularFile
                || live_identity != identity
            {
                return Err(StoreFence::Displaced);
            }
        }
        Ok(())
    }

    /// HEAD's re-admission of the *route* above the store, on the descriptors the
    /// create walk holds: `projects` stated again inside the last `_upper` descriptor
    /// (`agent-vm`) must still be `projects_fd`.
    ///
    /// HEAD closed the create walk and reopened `projects/<id>` by pathname, so a
    /// `projects/` renamed aside and replaced between creation and re-admission was
    /// refused. Descriptors alone cannot see that — the held `projects` descriptor
    /// still holds a store — so a writer about to publish states this one name again.
    /// The reader fence above re-states the names below `projects/` only (ADR-0040's
    /// accepted gap, plan §6.6 F-1); this is the writer's own check, and it runs before
    /// any lock or write.
    pub(crate) fn verify_route_names(&self) -> Result<(), StoreRouteName> {
        // No `agent-vm` descriptor to state the name in: only a hand-built test tier
        // (`ProjectTierPaths::uncaptured`) opens `projects/` by path, and no writer
        // builds one.
        let Some(agent_vm) = self._upper.last() else {
            return Ok(());
        };
        let projects =
            crate::host_paths::opened_dir_facts(&self.projects_fd, &"the projects directory")
                .map_err(StoreRouteName::Unreadable)?;
        let named = rustix::fs::statat(
            agent_vm,
            OsStr::new(crate::project_config::PROJECTS_DIR),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| StoreRouteName::Unreadable(anyhow::Error::from(error)))?;
        if FileType::from_raw_mode(named.st_mode) != FileType::Directory
            || named.st_dev as u64 != projects.dev
            || named.st_ino != projects.ino
        {
            return Err(StoreRouteName::Displaced);
        }
        Ok(())
    }
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// What a writer-walk refusal is (§1.6.1). Carried as the error's outermost layer, so the
/// error renders exactly as HEAD's `anyhow!`/context string did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteKind {
    Authority(AuthorityRefusal),
    NoOwnerSearch,
    ProjectRootReplaced,
    /// `canonicalize`, `metadata` or `fstat` of a level (or of `$HOME`) failed with this
    /// kind.
    Unresolvable(std::io::ErrorKind),
    ChangedWhileOpening,
    InsideProject,
    AncestryUnverifiable,
    UncontrolledAncestry,
    SymbolicLink,
    NotADirectory,
    DanglingAlias,
    NotOwnerWritable,
    CreatedModeWrong,
    /// A syscall failed with this errno; its sentence carries the OS error. The errno
    /// travels so a caller can reproduce HEAD's verdict for the same condition without
    /// matching on prose (§1.7.4, plan §6.7 F-4): `ELOOP` is `ThroughSymlink`, and every
    /// other errno is unreadable, as HEAD's case-sensitive `symbolic link` match left it.
    /// The errno rather than an `io::ErrorKind` because this toolchain's stable
    /// `ErrorKind` cannot name `ELOOP`: `FilesystemLoop` is unstable, and `ELOOP`
    /// otherwise reads as `Uncategorized`.
    Io(rustix::io::Errno),
}

#[derive(Debug)]
pub(crate) struct RouteFailure {
    kind: RouteKind,
    message: String,
}

impl RouteFailure {
    pub(crate) fn new(kind: RouteKind, message: String) -> Self {
        Self { kind, message }
    }

    pub(crate) fn kind(&self) -> RouteKind {
        self.kind
    }
}

impl std::fmt::Display for RouteFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for RouteFailure {}

/// A refusal whose whole text is `message` (HEAD's `anyhow!(…)` sites).
pub(crate) fn refused(kind: RouteKind, message: String) -> anyhow::Error {
    anyhow::Error::new(RouteFailure::new(kind, message))
}

/// HEAD's reader walk over descriptors (§1.6.2): `Ok(None)` is a measured absence.
pub(crate) fn inspect(
    route: &ProjectTierPaths,
    euid: u32,
    label: &dyn Fn(&Path) -> String,
) -> Result<Option<StoreDir>, InspectError> {
    let store_dir = route
        .config
        .parent()
        .ok_or(InspectError::NoStorePath("the store has no directory"))?;
    let projects_dir = store_dir
        .parent()
        .ok_or(InspectError::NoStorePath("the store has no parent"))?;
    let project_id = store_dir
        .file_name()
        .ok_or(InspectError::NoStorePath("the store has no name"))?;
    let mut upper = Vec::new();
    let projects_fd = match &route.route {
        RouteAnchor::Captured { home, .. } => {
            let mut dir = match rustix::fs::open(home, DIR_FLAGS, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(errno) => {
                    return Err(InspectError::Call {
                        level: Level::Home,
                        call: RouteCall::Open,
                        errno,
                        entry: None,
                    });
                }
            };
            for step in super::route_steps(project_id).map_err(InspectError::Measure)? {
                if step.no_follow {
                    break; // `projects` and the store are opened below, stat first.
                }
                let next = match rustix::fs::openat(&dir, &step.name, DIR_FLAGS, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => return Ok(None),
                    Err(errno) => {
                        return Err(InspectError::Call {
                            level: step.level,
                            call: RouteCall::Open,
                            errno,
                            entry: None,
                        });
                    }
                };
                upper.push(std::mem::replace(&mut dir, next));
            }
            let fd = match open_no_follow_dir(
                &dir,
                OsStr::new(crate::project_config::PROJECTS_DIR),
                Level::Projects,
            )? {
                Some(fd) => fd,
                None => return Ok(None),
            };
            upper.push(dir);
            fd
        }
        // A hand-built test tier (`ProjectTierPaths::uncaptured`): HEAD opened
        // `projects/` by its path, and that is all this tier can name.
        RouteAnchor::Uncaptured => {
            match rustix::fs::open(projects_dir, DIR_FLAGS | OFlags::NOFOLLOW, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(errno) => {
                    return Err(InspectError::Call {
                        level: Level::Projects,
                        call: RouteCall::Open,
                        errno,
                        entry: None,
                    });
                }
            }
        }
    };
    let projects_facts = crate::host_paths::opened_dir_facts(&projects_fd, &label(projects_dir))
        .map_err(InspectError::Measure)?;
    if let Some(refusal) =
        authority_dir_refusal(crate::authority_manifest::dir_facts(&projects_facts), euid)
    {
        return Err(InspectError::ProjectsAuthority(refusal));
    }
    let Some(store_fd) = open_no_follow_dir(&projects_fd, project_id, Level::Store)? else {
        return Ok(None);
    };
    // Measured here so a non-directory is refused by the same function every reader uses;
    // the facts themselves are each surface's to judge, in its own order.
    let store_facts = crate::host_paths::opened_dir_facts(&store_fd, &label(store_dir))
        .map_err(InspectError::Measure)?;
    Ok(Some(StoreDir {
        projects_fd,
        store_fd,
        project_id: project_id.to_os_string(),
        store_dir: store_dir.to_path_buf(),
        store_dir_id: FileIdentity {
            dev: store_facts.dev,
            ino: store_facts.ino,
        },
        store_facts,
        euid,
        _upper: upper,
    }))
}

/// No-follow `statat`, then a no-follow directory `openat` of the same name.
fn open_no_follow_dir(
    parent: &OwnedFd,
    name: &OsStr,
    level: Level,
) -> Result<Option<OwnedFd>, InspectError> {
    let entry = match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => FileType::from_raw_mode(stat.st_mode),
        Err(Errno::NOENT) => return Ok(None),
        Err(errno) => {
            return Err(InspectError::Call {
                level,
                call: RouteCall::Stat,
                errno,
                entry: None,
            });
        }
    };
    match rustix::fs::openat(parent, name, DIR_FLAGS | OFlags::NOFOLLOW, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(InspectError::Call {
            level,
            call: RouteCall::Open,
            errno,
            entry: Some(entry),
        }),
    }
}

#[cfg(test)]
mod tests;
