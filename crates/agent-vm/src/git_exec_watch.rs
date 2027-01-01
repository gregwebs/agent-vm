//! Warn at exit when a session changed a file that host Git runs commands from
//! (#1009).
//!
//! An ordinary checkout is mounted read-write, `.git` included, so a guest can
//! add a hook or a config key that later runs on the host. This detects the
//! change and does not prevent it: host Git, which editors and shell prompts run
//! in the background, may have run the planted command before the session ended
//! (#1010).
//!
//! Everything under `.git` is guest-controlled, so a snapshot never follows a
//! symlink, never opens a special file, never runs `git`, and is bounded. What
//! it could not check is reported rather than assumed unchanged. The snapshot
//! taken before boot lives in launcher memory, out of the guest's reach.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use sha2::{Digest as _, Sha256};

use crate::host_paths::{OpenNoFollowOutcome, ReadBoundedError};
use crate::launch_notice::LaunchNotices;

/// Entries listed per snapshot, across all directories.
const MAX_ENTRIES: usize = 1024;
/// Directory levels listed, `.git/hooks` itself included.
const MAX_DEPTH: usize = 8;
/// Largest file compared by content. A larger one is compared by size and
/// timestamps; a guest cannot set a host `ctime`.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Bytes hashed per snapshot, across all files.
const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

/// The entries of a `.git` directory that decide what Git executes. `commondir`
/// makes Git read `config` and `hooks` from another directory.
const WATCHED: [&str; 4] = ["commondir", "config", "config.worktree", "hooks"];

#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Directory,
    File {
        mode: u32,
        digest: [u8; 32],
    },
    LargeFile {
        mode: u32,
        stamp: [i128; 5],
    },
    Symlink(Vec<u8>),
    Special(FileType),
    /// Unreadable, or past a bound.
    Unchecked,
}

/// The watched entries, keyed by their path relative to the project.
#[derive(Debug)]
struct Snapshot {
    entries: BTreeMap<PathBuf, Entry>,
}

impl Snapshot {
    fn take(project_dir: &Path) -> Result<Self> {
        let project = rfs::open(
            project_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening {}", crate::one_line::path(project_dir)))?;
        let mut walk = Walk {
            project_dir,
            entries: BTreeMap::new(),
            remaining: MAX_ENTRIES,
            readable: MAX_TOTAL_BYTES,
        };
        walk.git_node(&project);
        walk.root_head(&project);
        Ok(Self {
            entries: walk.entries,
        })
    }
}

struct Walk<'a> {
    project_dir: &'a Path,
    entries: BTreeMap<PathBuf, Entry>,
    remaining: usize,
    readable: u64,
}

impl Walk<'_> {
    /// `.git` itself. A directory is not listed: see [`Self::git_dir`]. A
    /// pointer file or symlink is recorded as what it is and not followed.
    fn git_node(&mut self, project: &OwnedFd) {
        let path = PathBuf::from(".git");
        let name = OsStr::new(".git");
        let stat = match rfs::statat(project, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return,
            Err(_) => return self.record(path, Entry::Unchecked),
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return self.entry(project, name, path, 0);
        }
        let Ok(git_dir) = open_directory(project, name) else {
            return self.record(path, Entry::Unchecked);
        };
        self.git_dir(&git_dir, &path, 0);
        self.record(path, Entry::Directory);
    }

    /// One Git directory: [`WATCHED`], and the Git directories of its
    /// submodules and added worktrees.
    fn git_dir(&mut self, directory: &OwnedFd, path: &Path, depth: usize) {
        for watched in WATCHED {
            self.entry(directory, OsStr::new(watched), path.join(watched), depth);
        }
        for nested in ["modules", "worktrees"] {
            self.nested(directory, OsStr::new(nested), path.join(nested), depth);
        }
    }

    /// `modules` or `worktrees`, or a directory under one. With a `HEAD` it is a
    /// Git directory; otherwise it is searched, since submodule names may
    /// contain slashes.
    fn nested(&mut self, parent: &OwnedFd, name: &OsStr, path: PathBuf, depth: usize) {
        let stat = match rfs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return,
            Err(_) => return self.record(path, Entry::Unchecked),
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {}
            // Recorded, not followed.
            FileType::Symlink => return self.entry(parent, name, path, depth),
            _ => return,
        }
        if depth >= MAX_DEPTH {
            return self.record(path, Entry::Unchecked);
        }
        let Ok(directory) = open_directory(parent, name) else {
            return self.record(path, Entry::Unchecked);
        };
        if rfs::statat(&directory, "HEAD", AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            return self.git_dir(&directory, &path, depth + 1);
        }
        let Ok(Some(names)) = list(&directory, self.remaining) else {
            return self.record(path, Entry::Unchecked);
        };
        self.remaining -= names.len();
        for child in names {
            self.nested(&directory, &child, path.join(&child), depth + 1);
        }
    }

    /// When `.git` is missing or invalid, Git takes the project itself for a
    /// bare repository and runs commands from a `config` and `hooks` at its root.
    /// That needs a root `HEAD`. Only it is watched: `config/` and `hooks/` are
    /// ordinary project directories.
    fn root_head(&mut self, project: &OwnedFd) {
        let name = OsStr::new("HEAD");
        let is_directory = rfs::statat(project, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory);
        if !is_directory {
            self.entry(project, name, PathBuf::from("HEAD"), 0);
        }
    }

    fn entry(&mut self, parent: &OwnedFd, name: &OsStr, path: PathBuf, depth: usize) {
        let stat = match rfs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return,
            Err(_) => return self.record(path, Entry::Unchecked),
        };
        let entry = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => return self.directory(parent, name, path, depth),
            FileType::RegularFile => self.file(parent, name, &path, &stat),
            FileType::Symlink => match rfs::readlinkat(parent, name, Vec::new()) {
                Ok(target) => Entry::Symlink(target.into_bytes()),
                Err(_) => Entry::Unchecked,
            },
            other => Entry::Special(other),
        };
        self.record(path, entry);
    }

    fn file(&mut self, parent: &OwnedFd, name: &OsStr, path: &Path, stat: &Stat) -> Entry {
        let opened = crate::host_paths::open_regular_no_follow_at_classified_checkpointed(
            parent,
            name,
            &self.project_dir.join(path),
            || {},
            || {},
        );
        let Ok(OpenNoFollowOutcome::File(file)) = opened else {
            return Entry::Unchecked;
        };
        let mode = crate::config_authority::raw_mode_u32(file.facts().mode) & 0o7777;
        let limit = MAX_FILE_BYTES.min(self.readable);
        match file.read_bounded_classified(limit) {
            Ok(bytes) => {
                self.readable -= bytes.len() as u64;
                Entry::File {
                    mode,
                    digest: Sha256::digest(bytes).into(),
                }
            }
            Err(ReadBoundedError::TooLarge) if limit == MAX_FILE_BYTES => Entry::LargeFile {
                mode,
                stamp: stamp(stat),
            },
            Err(_) => Entry::Unchecked,
        }
    }

    fn directory(&mut self, parent: &OwnedFd, name: &OsStr, path: PathBuf, depth: usize) {
        if depth >= MAX_DEPTH {
            return self.record(path, Entry::Unchecked);
        }
        let listed = open_directory(parent, name)
            .and_then(|directory| Ok((list(&directory, self.remaining)?, directory)));
        let Ok((Some(names), directory)) = listed else {
            return self.record(path, Entry::Unchecked);
        };
        self.remaining -= names.len();
        for child in names {
            self.entry(&directory, &child, path.join(&child), depth + 1);
        }
        self.record(path, Entry::Directory);
    }

    fn record(&mut self, path: PathBuf, entry: Entry) {
        self.entries.insert(path, entry);
    }
}

fn open_directory(parent: &OwnedFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    rfs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The names in `directory` in order, or `None` when there are more than `limit`.
fn list(directory: &OwnedFd, limit: usize) -> rustix::io::Result<Option<BTreeSet<OsString>>> {
    let mut names = BTreeSet::new();
    for entry in rfs::Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() == limit {
            return Ok(None);
        }
        names.insert(OsString::from_vec(name.to_vec()));
    }
    Ok(Some(names))
}

// The field types differ by platform.
#[allow(clippy::useless_conversion)]
fn stamp(stat: &Stat) -> [i128; 5] {
    [
        i128::from(stat.st_size),
        i128::from(stat.st_mtime),
        i128::from(stat.st_mtime_nsec),
        i128::from(stat.st_ctime),
        i128::from(stat.st_ctime_nsec),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Changed,
    Removed,
    Unchecked,
}

impl Change {
    fn label(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Changed => "changed",
            Self::Removed => "removed",
            Self::Unchecked => "not checked",
        }
    }
}

fn changes<'a>(before: &'a Snapshot, after: &'a Snapshot) -> Vec<(Change, &'a Path)> {
    let unchecked = |path: &Path| {
        [before, after]
            .iter()
            .any(|snapshot| snapshot.entries.get(path) == Some(&Entry::Unchecked))
    };
    let paths: BTreeSet<&Path> = before
        .entries
        .keys()
        .chain(after.entries.keys())
        .map(PathBuf::as_path)
        .collect();
    paths
        .into_iter()
        // Under an unchecked directory one side has no listing to compare.
        .filter(|path| !path.ancestors().skip(1).any(unchecked))
        .filter_map(|path| {
            let change = match (before.entries.get(path), after.entries.get(path)) {
                _ if unchecked(path) => Change::Unchecked,
                (None, _) => Change::Added,
                (_, None) => Change::Removed,
                (old, new) if old != new => Change::Changed,
                _ => return None,
            };
            Some((change, path))
        })
        .collect()
}

fn warning(project_dir: &Path, changes: &[(Change, &Path)]) -> String {
    let mut text = format!(
        "==> WARNING: Git hooks or config in {} changed during this session, or could not be \
         checked:",
        crate::one_line::path(project_dir)
    );
    for (change, path) in changes {
        // ASCII only: a guest chose these bytes, and a bidirectional override is
        // not a control character.
        text.push_str(&format!(
            "\n      {:<11}  \"{}\"",
            change.label(),
            path.as_os_str().as_bytes().escape_ascii()
        ));
    }
    text.push_str(
        "\n    Git on this host can run commands from these files. If Git ran here during the \
         session, even from an editor or shell prompt, it may already have run them.\n    Review \
         them before you use Git in this project again.",
    );
    text
}

/// One project's Git hooks and config as they were before its session.
pub(crate) struct GitExecWatch {
    project_dir: PathBuf,
    before: Snapshot,
}

impl GitExecWatch {
    /// Call before the guest can run.
    pub(crate) fn start(project_dir: &Path) -> Result<Self> {
        Ok(Self {
            project_dir: project_dir.to_path_buf(),
            before: Snapshot::take(project_dir)
                .context("recording the project's Git hooks and config")?,
        })
    }

    /// Call after the session, however it ended. Silent when the guest has
    /// stopped and nothing changed.
    pub(crate) fn report<W: std::io::Write>(
        self,
        may_still_run: bool,
        notices: &mut LaunchNotices<W>,
    ) -> Result<()> {
        if may_still_run {
            notices.emit(format!(
                "==> WARNING: could not conclusively check Git hooks and config in {}: the \
                 sandbox is not confirmed stopped and may still change them. If Git ran here \
                 during the session, even from an editor or shell prompt, it may already have \
                 run commands from them. Make sure the sandbox is stopped, then review them \
                 before you use Git in this project again.",
                crate::one_line::path(&self.project_dir)
            ))?;
        }
        let after = match Snapshot::take(&self.project_dir) {
            Ok(after) => after,
            Err(error) => {
                return notices.emit(format!(
                    "==> WARNING: could not check the project's Git hooks and config for \
                     changes: {error:#}"
                ));
            }
        };
        let changes = changes(&self.before, &after);
        if changes.is_empty() {
            return Ok(());
        }
        notices.emit_block(warning(&self.project_dir, &changes))
    }
}

#[cfg(test)]
mod tests;
