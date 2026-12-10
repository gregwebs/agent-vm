//! The reader half of the project-store route (#863, ADR-0073): one descriptor walk every reader
//! shares. The writer half is `walk_for`/`verify_anchored` in the parent; readers apply HEAD's
//! reader rule (§1.6.2).

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::Level;
use crate::config_authority::{AuthorityRefusal, authority_dir_refusal};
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
    /// The tier's path has no store directory, parent or name. (A unit variant in this
    /// phase: the `config.toml` load renders all three as HEAD's one no-parent sentence.
    /// Phase 3 adds the `&'static str` text the pin store renders, with its first reader.)
    NoStorePath,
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
    pub(crate) store_fd: OwnedFd,
    /// `$HOME`, `.config`, `agent-vm` and `projects`, held for the walk's lifetime.
    _held: Vec<OwnedFd>,
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// HEAD's reader walk over descriptors (§1.6.2): `Ok(None)` is a measured absence.
pub(crate) fn inspect(
    route: &ProjectTierPaths,
    euid: u32,
    label: &dyn Fn(&Path) -> String,
) -> Result<Option<StoreDir>, InspectError> {
    let store_dir = route.config.parent().ok_or(InspectError::NoStorePath)?;
    let projects_dir = store_dir.parent().ok_or(InspectError::NoStorePath)?;
    let project_id = store_dir.file_name().ok_or(InspectError::NoStorePath)?;
    let mut held = Vec::new();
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
                held.push(std::mem::replace(&mut dir, next));
            }
            let fd = match open_no_follow_dir(
                &dir,
                OsStr::new(crate::project_config::PROJECTS_DIR),
                Level::Projects,
            )? {
                Some(fd) => fd,
                None => return Ok(None),
            };
            held.push(dir);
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
    // the facts themselves are each surface's to judge (Phase 3 keeps them).
    crate::host_paths::opened_dir_facts(&store_fd, &label(store_dir))
        .map_err(InspectError::Measure)?;
    held.push(projects_fd);
    Ok(Some(StoreDir {
        store_fd,
        _held: held,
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
