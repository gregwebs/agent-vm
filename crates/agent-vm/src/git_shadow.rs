//! Per-session shadow Git directories for ordinary checkouts (#1027).
//!
//! The shadow is seeded from the host `.git` without running Git and without
//! following symlinks or copying special nodes. The guest mounts the seeded
//! directory writable over the project's `.git`, while the host object store and
//! optional submodule directory are mounted read-only.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rustix::fs::{Dir, Mode, OFlags, fstat, open, openat, statat};
use rustix::io::Errno;

/// Fixed guest spelling of the host object directory's read-only bind.
pub(crate) const SHADOW_GUEST_OBJECTS: &str = "/.agent-vm-git/objects";
const MAX_DEPTH: u32 = 64;

/// What discovery decided to seed and mount for one shadow launch.
#[derive(Debug, Clone)]
pub(crate) struct ShadowPlan {
    pub(crate) sid: String,
    pub(crate) host_git: PathBuf,
    pub(crate) shadow_dir: PathBuf,
    pub(crate) shadow_git: PathBuf,
    pub(crate) guest_git: PathBuf,
    pub(crate) host_objects: PathBuf,
    pub(crate) host_modules: Option<PathBuf>,
}

impl ShadowPlan {
    pub(crate) fn guest_objects() -> PathBuf {
        PathBuf::from(SHADOW_GUEST_OBJECTS)
    }
    pub(crate) fn guest_modules(&self) -> PathBuf {
        self.guest_git.join("modules")
    }
}

/// Create `<state>/<hash>.git-shadows/<sid>/git` and seed it from the host.
///
/// The host ref snapshot is taken before seeding (no Git process) and kept
/// with the shadow owner lock until exit harvesting compares against it.
pub(crate) fn seed(plan: ShadowPlan) -> Result<crate::git_harvest::ShadowLaunch> {
    let snapshot = crate::git_harvest::snapshot_host(&plan.host_git)?;
    let parent = plan
        .shadow_dir
        .parent()
        .context("shadow directory has no parent")?;
    create_private_parents(parent)?;
    create_private_dir(&plan.shadow_dir)?;
    let lock = crate::git_harvest::acquire_owner_lock(&plan.shadow_dir)?;
    create_private_dir(&plan.shadow_git)?;

    let host = open_dir_nofollow(&plan.host_git).with_context(|| {
        format!(
            "opening host Git directory {}",
            crate::one_line::path(&plan.host_git)
        )
    })?;

    // Verbatim files and directories Git needs to begin a session.
    for name in ["HEAD", "index", "packed-refs", "shallow", "config"] {
        copy_regular(&host, OsStr::new(name), &plan.shadow_git.join(name))?;
    }
    copy_tree(&host, OsStr::new("refs"), &plan.shadow_git.join("refs"))?;
    copy_tree(&host, OsStr::new("hooks"), &plan.shadow_git.join("hooks"))?;

    let info = plan.shadow_git.join("info");
    create_private_dir(&info)?;
    if let Ok(host_info) = openat(
        &host,
        OsStr::new("info"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        copy_regular(&host_info, OsStr::new("exclude"), &info.join("exclude"))?;
    }

    let objects = plan.shadow_git.join("objects");
    create_private_dir(&objects)?;
    let objects_info = objects.join("info");
    create_private_dir(&objects_info)?;
    write_file(
        &objects_info.join("alternates"),
        SHADOW_GUEST_OBJECTS.as_bytes(),
    )?;

    if plan.host_modules.is_some() {
        create_private_dir(&plan.shadow_git.join("modules"))?;
    }
    Ok(crate::git_harvest::ShadowLaunch {
        plan,
        snapshot,
        _lock: lock,
    })
}

fn create_private_parents(parent: &Path) -> Result<()> {
    if let Some(grand) = parent.parent()
        && !grand.exists()
    {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(grand)
            .with_context(|| format!("creating {}", crate::one_line::path(grand)))?;
    }
    if !parent.exists() {
        DirBuilder::new()
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("creating {}", crate::one_line::path(parent)))?;
    }
    let meta = fs::symlink_metadata(parent)?;
    if !meta.is_dir() {
        bail!("{} is not a directory", crate::one_line::path(parent));
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating {}", crate::one_line::path(path)))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", crate::one_line::path(path)))?;
    use std::io::Write;
    file.write_all(bytes)?;
    Ok(())
}

fn open_dir_nofollow(path: &Path) -> Result<OwnedFd> {
    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Into::into)
}

fn skip_errno(error: Errno) -> bool {
    matches!(
        error,
        Errno::NOENT | Errno::LOOP | Errno::NOTDIR | Errno::OPNOTSUPP | Errno::ISDIR
    )
}

fn copy_regular(parent: &OwnedFd, name: &OsStr, dst: &Path) -> Result<()> {
    let fd = match openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(error) if skip_errno(error) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let stat = fstat(&fd)?;
    let mode = u64::from(stat.st_mode);
    if mode & u64::from(libc::S_IFMT) != u64::from(libc::S_IFREG) {
        return Ok(());
    }
    copy_file_fd_with_mode(fd, mode, dst)
}

fn copy_file_fd_with_mode(fd: OwnedFd, mode: u64, dst: &Path) -> Result<()> {
    let mut file = File::from(fd);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode((mode & 0o777) as u32)
        .open(dst)
        .with_context(|| format!("creating {}", crate::one_line::path(dst)))?;
    io::copy(&mut file, &mut out)
        .with_context(|| format!("copying to {}", crate::one_line::path(dst)))?;
    Ok(())
}

fn copy_tree(parent: &OwnedFd, name: &OsStr, dst: &Path) -> Result<()> {
    let fd = match openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(error) if skip_errno(error) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    create_private_dir(dst)?;
    copy_dir_contents(&fd, dst, 0)
}

fn copy_dir_contents(dir: &OwnedFd, dst: &Path, depth: u32) -> Result<()> {
    if depth >= MAX_DEPTH {
        return Ok(());
    }
    let mut entries = Vec::new();
    let reader = Dir::read_from(dir.as_fd())?;
    for entry in reader {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        entries.push(OsString::from(OsStr::from_bytes(name.to_bytes())));
    }
    for name in entries {
        let stat = match statat(dir, name.as_os_str(), rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(error) if skip_errno(error) => continue,
            Err(error) => return Err(error.into()),
        };
        let kind = u64::from(stat.st_mode) & u64::from(libc::S_IFMT);
        let child = dst.join(&name);
        if kind == u64::from(libc::S_IFREG) {
            copy_regular(dir, &name, &child)?;
        } else if kind == u64::from(libc::S_IFDIR) {
            let fd = match openat(
                dir,
                &name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(error) if skip_errno(error) => continue,
                Err(error) => return Err(error.into()),
            };
            create_private_dir(&child)?;
            copy_dir_contents(&fd, &child, depth + 1)?;
        }
        // Symlinks, sockets, FIFOs, devices and other special nodes are omitted.
    }
    Ok(())
}
