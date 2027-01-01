//! Host-sanitized exit harvesting of per-session Git shadows (#1028).
//!
//! The guest owns the shadow's config, hooks, refs and objects, so the host
//! never runs Git against the shadow checkout. It snapshots the shadow's
//! initial refs at launch without running Git, then at exit validates the
//! shadow tree, copies only regular object files and selected refs into a
//! host-generated bare staging directory, and transfers objects with host Git
//! under `transfer.fsckObjects=true`. Ref updates happen only under
//! `refs/agent-vm/` through compare-and-swap `git update-ref`.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use rustix::fs::{AtFlags, Dir, Mode, OFlags, fstat, open, openat, statat};
use rustix::io::Errno;
use vstd::prelude::*;

use crate::git_shadow::ShadowPlan;
use crate::host_paths::{FlockAttempt, FlockMode, try_flock};

const MAX_DEPTH: u32 = 64;
const MAX_HEAD_BYTES: usize = 256;
const MAX_REF_BYTES: usize = 4096;
const MAX_PACKED_REFS_BYTES: usize = 8 * 1024 * 1024;
const OWNER_LOCK: &str = "owner.lock";

/// Host-only state carried from seeding until the session's exit harvest.
#[derive(Debug)]
pub(crate) struct ShadowLaunch {
    pub(crate) plan: ShadowPlan,
    pub(crate) snapshot: RefSnapshot,
    pub(crate) _lock: File,
}

impl ShadowLaunch {
    pub(crate) fn shadow_dir(&self) -> &Path {
        &self.plan.shadow_dir
    }
}

impl Drop for ShadowLaunch {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self._lock, rustix::fs::FlockOperation::Unlock);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefSnapshot {
    pub(crate) head: HeadValue,
    pub(crate) refs: BTreeMap<Vec<u8>, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HeadValue {
    Symbolic(Vec<u8>),
    Detached(String),
}

/// Outcome of one exit harvest. The caller turns these into post-session
/// notices; no outcome leaves a shadow silently retained.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HarvestOutcome {
    Unchanged,
    Imported(Vec<String>),
    Failed { warning: String },
}

/// Snapshot the host refs the guest starts from, without running Git.
pub(crate) fn snapshot_host(host_git: &Path) -> Result<RefSnapshot> {
    read_snapshot(host_git, false).with_context(|| {
        format!(
            "snapshotting host refs in {}",
            crate::one_line::path(host_git)
        )
    })
}

/// Acquisition helper used by [`crate::git_shadow::seed`]: take the owner lock
/// and keep the file descriptor open for the lifetime of the launch.
pub(crate) fn acquire_owner_lock(shadow_dir: &Path) -> Result<File> {
    let path = shadow_dir.join(OWNER_LOCK);
    let file = crate::host_paths::open_lock_file(&path)
        .with_context(|| format!("creating {}", crate::one_line::path(&path)))?;
    match try_flock(&file, FlockMode::Exclusive)? {
        FlockAttempt::Acquired => Ok(file),
        FlockAttempt::Contended => bail!(
            "shadow owner lock is already held at {}",
            crate::one_line::path(&path)
        ),
    }
}

/// Harvest a finished session's shadow into `refs/agent-vm/`.
pub(crate) fn harvest(shadow: &ShadowLaunch) -> HarvestOutcome {
    match harvest_inner(shadow, None) {
        Ok(outcome) => outcome,
        Err(error) => failed_warning(shadow.shadow_dir(), &error),
    }
}

fn failed_warning(shadow_dir: &Path, error: &anyhow::Error) -> HarvestOutcome {
    HarvestOutcome::Failed {
        warning: format!(
            "warning: Git shadow retained at {}: {error:#}",
            crate::one_line::path(shadow_dir)
        ),
    }
}

fn harvest_inner(shadow: &ShadowLaunch, git_override: Option<&Path>) -> Result<HarvestOutcome> {
    let plan = &shadow.plan;
    let shadow_git = &plan.shadow_git;

    // Reject a replaced shadow root before reading any metadata.
    let root_meta = fs::symlink_metadata(shadow_git).with_context(|| {
        format!(
            "reading shadow Git directory {}",
            crate::one_line::path(shadow_git)
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!("shadow Git directory is not a real directory");
    }

    let current = read_snapshot(shadow_git, true).with_context(|| {
        format!(
            "validating shadow Git metadata in {}",
            crate::one_line::path(shadow_git)
        )
    })?;

    let selected = changed_refs(&shadow.snapshot, &current);
    if selected.is_empty() {
        remove_shadow_dir(&plan.shadow_dir)?;
        return Ok(HarvestOutcome::Unchanged);
    }

    let git = match git_override {
        Some(path) => path.to_path_buf(),
        None => find_git_on_path()?,
    };

    let work = tempfile::Builder::new()
        .prefix("agent-vm-harvest-")
        .tempdir()
        .context("creating private harvest staging root")?;
    let staging = work.path().join("repo.git");
    create_private_dir(&staging)?;
    let staging_objects = staging.join("objects");
    create_private_dir(&staging_objects)?;
    create_private_dir(&staging.join("refs"))?;
    write_staging_config(&staging)?;
    copy_shadow_objects(shadow_git, &staging_objects)?;
    if !staging_objects.join("info").exists() {
        create_private_dir(&staging_objects.join("info"))?;
    }
    write_new_file(
        &staging_objects.join("info/alternates"),
        &path_alternates_bytes(&plan.host_objects)?,
    )?;

    let mut fetch_refspecs: Vec<OsString> = Vec::new();
    let mut selected_mapped = Vec::new();
    for item in &selected {
        let mapped = map_changed_ref(&item.source_ref, &item.oid)?;
        write_staging_ref(&staging, &mapped.source_ref, &mapped.oid)?;
        fetch_refspecs.push(OsString::from_vec(mapped.source_ref.clone()));
        selected_mapped.push(mapped);
    }

    if !staging.join("HEAD").exists()
        && let Some(first) = selected_mapped.first()
    {
        let mut head = first.oid.as_bytes().to_vec();
        head.push(b'\n');
        write_new_file(&staging.join("HEAD"), &head)?;
    }

    let home = work.path().join("home");
    create_private_dir(&home)?;

    let mut fetch_args: Vec<OsString> = vec![
        "-c".into(),
        "transfer.fsckObjects=true".into(),
        "-c".into(),
        "fetch.fsckObjects=true".into(),
        "-c".into(),
        "core.logAllRefUpdates=false".into(),
        "fetch".into(),
        "--no-write-fetch-head".into(),
        "--no-tags".into(),
        "--no-recurse-submodules".into(),
        "--quiet".into(),
        "--".into(),
        staging.clone().into_os_string(),
    ];
    fetch_args.extend(fetch_refspecs);
    let output = run_git(&git, &plan.host_git, &home, &fetch_args)?;
    if !output.status.success() {
        bail!("host git fetch failed: {}", describe_failure(&output));
    }

    let mut imported = Vec::new();
    for mapped in selected_mapped {
        let target = update_host_ref(
            &git,
            &plan.host_git,
            &home,
            &plan.shadow_dir,
            &mapped.target_ref,
            &mapped.oid,
            &shadow.plan.sid,
        )?;
        imported.push(escape_ref_name(&target));
    }

    remove_shadow_dir(&plan.shadow_dir)?;
    drop(work);
    Ok(HarvestOutcome::Imported(imported))
}

#[derive(Debug)]
struct SelectedRef {
    source_ref: Vec<u8>,
    oid: String,
}

#[derive(Debug)]
struct MappedRef {
    source_ref: Vec<u8>,
    target_ref: Vec<u8>,
    oid: String,
}

fn changed_refs(initial: &RefSnapshot, current: &RefSnapshot) -> Vec<SelectedRef> {
    let mut selected = Vec::new();
    for (name, oid) in &current.refs {
        if initial.refs.get(name) != Some(oid) {
            selected.push(SelectedRef {
                source_ref: name.clone(),
                oid: oid.clone(),
            });
        }
    }
    if let HeadValue::Detached(oid) = &current.head {
        let changed = match &initial.head {
            HeadValue::Detached(old) => old != oid,
            HeadValue::Symbolic(_) => true,
        };
        if changed {
            selected.push(SelectedRef {
                source_ref: b"HEAD".to_vec(),
                oid: oid.clone(),
            });
        }
    }
    selected
}

fn map_changed_ref(source: &[u8], oid: &str) -> Result<MappedRef> {
    let kind = shadow_ref_kind(source)
        .ok_or_else(|| anyhow!("unmappable shadow ref {}", escape_ref_name(source)))?;
    if source != b"HEAD" && !valid_git_ref_name(source) {
        bail!("invalid shadow ref name {}", escape_ref_name(source));
    }
    let (target_prefix, suffix): (&[u8], &[u8]) = match kind {
        ShadowRefKind::Branch => {
            if !shadow_prefix_matches(kind, b"refs/agent-vm/") {
                bail!("internal mapped ref prefix error");
            }
            (b"refs/agent-vm/", &source[b"refs/heads/".len()..])
        }
        ShadowRefKind::Tag => {
            if !shadow_prefix_matches(kind, b"refs/agent-vm/tags/") {
                bail!("internal mapped ref prefix error");
            }
            (b"refs/agent-vm/tags/", &source[b"refs/tags/".len()..])
        }
        ShadowRefKind::Stash => {
            if !shadow_prefix_matches(kind, b"refs/agent-vm/stash") {
                bail!("internal mapped ref prefix error");
            }
            (b"refs/agent-vm/stash", b"")
        }
        ShadowRefKind::DetachedHead => {
            if !shadow_prefix_matches(kind, b"refs/agent-vm/HEAD") {
                bail!("internal mapped ref prefix error");
            }
            (b"refs/agent-vm/HEAD", b"")
        }
    };
    let mut target_ref = Vec::with_capacity(target_prefix.len() + suffix.len());
    target_ref.extend_from_slice(target_prefix);
    if kind == ShadowRefKind::Branch || kind == ShadowRefKind::Tag {
        if suffix.is_empty() || !valid_git_ref_name_suffix(suffix) {
            bail!("invalid shadow ref suffix in {}", escape_ref_name(source));
        }
        target_ref.extend_from_slice(suffix);
    }
    if !valid_git_ref_name(&target_ref) || !starts_with(&target_ref, b"refs/agent-vm/") {
        bail!(
            "refusing to write outside refs/agent-vm/: {}",
            escape_ref_name(source)
        );
    }
    Ok(MappedRef {
        source_ref: source.to_vec(),
        target_ref,
        oid: oid.to_string(),
    })
}

fn update_host_ref(
    git: &Path,
    host_git: &Path,
    home: &Path,
    shadow_dir: &Path,
    target_ref: &[u8],
    oid: &str,
    sid: &str,
) -> Result<Vec<u8>> {
    let target_os = OsString::from_vec(target_ref.to_vec());
    let existing = read_host_ref(git, host_git, home, &target_os)?;
    let (action, old_expected) = match existing {
        None => (shadow_update_action(false, false, true), zero_oid(oid)),
        Some(old) => {
            let fast_forward = if old == oid {
                true
            } else {
                is_ancestor(git, host_git, home, &old, oid)?
            };
            (shadow_update_action(true, fast_forward, true), old)
        }
    };
    let primary_expected = match action {
        ShadowUpdateAction::Create => zero_oid(oid),
        ShadowUpdateAction::FastForward => old_expected,
        ShadowUpdateAction::Conflict => {
            return create_suffixed_ref(git, host_git, home, shadow_dir, target_ref, oid, sid);
        }
    };
    if update_ref_cas(git, host_git, home, &target_os, oid, &primary_expected)? {
        return Ok(target_ref.to_vec());
    }
    // Compare-and-swap failed: another session moved or created the target
    // between our read and our write. Preserve both candidates.
    create_suffixed_ref(git, host_git, home, shadow_dir, target_ref, oid, sid)
}

fn create_suffixed_ref(
    git: &Path,
    host_git: &Path,
    home: &Path,
    shadow_dir: &Path,
    target_ref: &[u8],
    oid: &str,
    sid: &str,
) -> Result<Vec<u8>> {
    let mut suffixed = target_ref.to_vec();
    suffixed.extend_from_slice(b"-");
    suffixed.extend_from_slice(sid.as_bytes());
    if !valid_git_ref_name(&suffixed) {
        bail!(
            "refusing invalid conflict ref name {}",
            escape_ref_name(&suffixed)
        );
    }
    let target_os = OsString::from_vec(suffixed.clone());
    let succeeded = update_ref_cas(git, host_git, home, &target_os, oid, &zero_oid(oid))?;
    if !succeeded {
        let _ = shadow_dir;
        bail!(
            "conflict ref already exists: {}",
            escape_ref_name(&suffixed)
        );
    }
    Ok(suffixed)
}

fn read_host_ref(
    git: &Path,
    host_git: &Path,
    home: &Path,
    target_ref: &OsString,
) -> Result<Option<String>> {
    let args: Vec<OsString> = vec![
        "rev-parse".into(),
        "--verify".into(),
        "--quiet".into(),
        target_ref.clone(),
    ];
    let output = run_git(git, host_git, home, &args)?;
    if output.status.success() {
        let text =
            String::from_utf8(output.stdout).context("host git show-ref returned non-UTF-8")?;
        let oid = text.trim().to_ascii_lowercase();
        if is_oid(&oid) {
            return Ok(Some(oid));
        }
        bail!("host git rev-parse returned an invalid object id");
    }
    if output.status.code() == Some(1) {
        return Ok(None);
    }
    bail!("host git rev-parse failed: {}", describe_failure(&output))
}

fn is_ancestor(git: &Path, host_git: &Path, home: &Path, old: &str, new: &str) -> Result<bool> {
    let args: Vec<OsString> = vec![
        "merge-base".into(),
        "--is-ancestor".into(),
        old.into(),
        new.into(),
    ];
    let output = run_git(git, host_git, home, &args)?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => bail!(
            "host git merge-base --is-ancestor failed: {}",
            describe_failure(&output)
        ),
    }
}

fn update_ref_cas(
    git: &Path,
    host_git: &Path,
    home: &Path,
    target_ref: &OsString,
    new: &str,
    old: &str,
) -> Result<bool> {
    let args: Vec<OsString> = vec![
        "-c".into(),
        "core.logAllRefUpdates=false".into(),
        "update-ref".into(),
        target_ref.clone(),
        new.into(),
        old.into(),
    ];
    let output = run_git(git, host_git, home, &args)?;
    if output.status.success() {
        Ok(true)
    } else {
        // A failed CAS is not distinguishable from a lock failure by exit
        // status alone; callers try the conflict name and surface its error if
        // that also fails, so a locked host .git still retains the shadow.
        Ok(false)
    }
}

fn run_git(git: &Path, host_git: &Path, home: &Path, args: &[OsString]) -> Result<Output> {
    let mut command = Command::new(git);
    command.env_clear();
    let path = env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
    command.env("PATH", path);
    command.env("HOME", home);
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command.env("GIT_CONFIG_GLOBAL", "/dev/null");
    command.env("LC_ALL", "C");
    command.env("GIT_TERMINAL_PROMPT", "0");
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command.arg("--git-dir").arg(host_git);
    command.args(args);
    command.output().with_context(|| {
        format!(
            "running host git {} with --git-dir {}",
            crate::one_line::path(git),
            crate::one_line::path(host_git)
        )
    })
}

fn describe_failure(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    if stderr.is_empty() {
        format!("exit status {}", output.status)
    } else {
        let line = stderr.lines().next().unwrap_or(stderr);
        format!("{} (exit status {})", line, output.status)
    }
}

fn find_git_on_path() -> Result<PathBuf> {
    let path = env::var_os("PATH").context("PATH is not set; cannot find host git")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join("git");
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            return Ok(candidate);
        }
    }
    bail!("host git is not on PATH")
}

fn zero_oid(oid: &str) -> String {
    "0".repeat(oid.len())
}

fn path_alternates_bytes(path: &Path) -> Result<Vec<u8>> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') || bytes.contains(&b'\0') {
        bail!(
            "host object path cannot be written to alternates: {}",
            crate::one_line::path(path)
        );
    }
    let mut out = bytes.to_vec();
    out.push(b'\n');
    Ok(out)
}

fn write_staging_config(staging: &Path) -> Result<()> {
    let config = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n\tlogallrefupdates = false\n[transfer]\n\tfsckObjects = true\n[fetch]\n\tfsckObjects = true\n";
    write_new_file(&staging.join("config"), config)
}

fn write_staging_ref(staging: &Path, source_ref: &[u8], oid: &str) -> Result<()> {
    if source_ref == b"HEAD" {
        let mut content = oid.as_bytes().to_vec();
        content.push(b'\n');
        return write_new_file(&staging.join("HEAD"), &content);
    }
    if !valid_git_ref_name(source_ref) {
        bail!("invalid staging ref name {}", escape_ref_name(source_ref));
    }
    let mut path = staging.to_path_buf();
    for component in source_ref.split(|byte| *byte == b'/') {
        path.push(OsStr::from_bytes(component));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", crate::one_line::path(parent)))?;
    }
    let mut content = oid.as_bytes().to_vec();
    content.push(b'\n');
    write_new_file(&path, &content)
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", crate::one_line::path(path)))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", crate::one_line::path(path)))?;
    Ok(())
}

fn copy_shadow_objects(shadow_git: &Path, staging_objects: &Path) -> Result<()> {
    let root = open_dir_nofollow(&shadow_git.join("objects")).with_context(|| {
        format!(
            "opening {} (missing or symlinked objects directory)",
            crate::one_line::path(&shadow_git.join("objects"))
        )
    })?;
    copy_validated_tree(&root, staging_objects, b"objects", 0)
}

fn copy_validated_tree(dir: &OwnedFd, dst: &Path, rel: &[u8], depth: u32) -> Result<()> {
    if depth >= MAX_DEPTH {
        bail!("shadow objects tree exceeds maximum depth");
    }
    let mut entries = Vec::new();
    let reader = Dir::read_from(dir.as_fd())?;
    for entry in reader {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        entries.push(OHString::from_os(OsStr::from_bytes(name.to_bytes())));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for entry in entries {
        let name = entry.as_os_str();
        let name_bytes = name.as_bytes();
        let mut child_rel = rel.to_vec();
        child_rel.push(b'/');
        child_rel.extend_from_slice(name_bytes);
        let stat = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = u64::from(stat.st_mode) & u64::from(libc::S_IFMT);
        if kind == u64::from(libc::S_IFLNK) {
            bail!(
                "refusing symlink inside shadow objects: {}",
                escape_ref_name(&child_rel)
            );
        }
        if kind == u64::from(libc::S_IFDIR) {
            let fd = openat(
                dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let child_dst = dst.join(name);
            create_private_dir(&child_dst)?;
            copy_validated_tree(&fd, &child_dst, &child_rel, depth + 1)?;
        } else if kind == u64::from(libc::S_IFREG) {
            if starts_with(&child_rel, b"objects/info/") {
                continue;
            }
            let fd = openat(
                dir,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let stat = fstat(&fd)?;
            if u64::from(stat.st_mode) & u64::from(libc::S_IFMT) != u64::from(libc::S_IFREG) {
                bail!(
                    "shadow object changed into a special node: {}",
                    escape_ref_name(&child_rel)
                );
            }
            let mut file = File::from(fd);
            let child_dst = dst.join(name);
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&child_dst)
                .with_context(|| format!("creating {}", crate::one_line::path(&child_dst)))?;
            std::io::copy(&mut file, &mut out)
                .with_context(|| format!("copying {}", crate::one_line::path(&child_dst)))?;
        } else {
            bail!(
                "refusing special node inside shadow objects: {}",
                escape_ref_name(&child_rel)
            );
        }
    }
    Ok(())
}

/// A small owned OsString wrapper used only to sort directory entries.
struct OHString(OsString);
impl OHString {
    fn from_os(name: &OsStr) -> Self {
        Self(name.to_os_string())
    }
    fn as_os_str(&self) -> &OsStr {
        self.0.as_os_str()
    }
}

fn create_private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating {}", crate::one_line::path(path)))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn remove_shadow_dir(shadow_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(shadow_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            bail!(
                "refusing to delete non-directory shadow path {}",
                crate::one_line::path(shadow_dir)
            );
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    fs::remove_dir_all(shadow_dir).with_context(|| {
        format!(
            "deleting shadow directory {}",
            crate::one_line::path(shadow_dir)
        )
    })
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

fn kind_at(dir: &OwnedFd, name: &OsStr) -> Result<Option<u64>> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(u64::from(stat.st_mode) & u64::from(libc::S_IFMT))),
        Err(error) if skip_errno(error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_regular_at(
    dir: &OwnedFd,
    name: &OsStr,
    label: &str,
    limit: usize,
    strict: bool,
) -> Result<Option<Vec<u8>>> {
    let Some(kind) = kind_at(dir, name)? else {
        return Ok(None);
    };
    if kind == u64::from(libc::S_IFLNK) {
        if strict {
            bail!("refusing symlink at shadow {label}");
        }
        return Ok(None);
    }
    if kind != u64::from(libc::S_IFREG) {
        if strict {
            bail!("refusing non-regular file at shadow {label}");
        }
        return Ok(None);
    }
    let fd = match openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(error) if !strict && skip_errno(error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let stat = fstat(&fd)?;
    if u64::from(stat.st_mode) & u64::from(libc::S_IFMT) != u64::from(libc::S_IFREG) {
        if strict {
            bail!("refusing special node at shadow {label}");
        }
        return Ok(None);
    }
    let mut file = File::from(fd);
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take((limit as u64) + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading shadow {label}"))?;
    if bytes.len() > limit {
        bail!("shadow {label} is larger than {limit} bytes");
    }
    Ok(Some(bytes))
}

fn read_snapshot(git_dir: &Path, strict: bool) -> Result<RefSnapshot> {
    let root = open_dir_nofollow(git_dir).with_context(|| {
        format!(
            "opening Git directory {} without following symlinks",
            crate::one_line::path(git_dir)
        )
    })?;
    let head = read_head(&root, strict)?;
    let mut refs = BTreeMap::new();
    read_packed_refs(&root, strict, &mut refs)?;
    read_loose_refs(&root, strict, &mut refs)?;
    Ok(RefSnapshot { head, refs })
}

fn read_head(root: &OwnedFd, strict: bool) -> Result<HeadValue> {
    let bytes = read_regular_at(root, OsStr::new("HEAD"), "HEAD", MAX_HEAD_BYTES, strict)?
        .ok_or_else(|| anyhow!("shadow HEAD is missing or unreadable"))?;
    parse_head(&bytes)
}

fn parse_head(bytes: &[u8]) -> Result<HeadValue> {
    let trimmed = trim_line_end(bytes);
    if let Some(rest) = trimmed.strip_prefix(b"ref:") {
        let mut start = 0;
        while start < rest.len() && (rest[start] == b' ' || rest[start] == b'\t') {
            start += 1;
        }
        let target = &rest[start..];
        if target.is_empty()
            || target.iter().any(|byte| *byte < 0x20 || *byte == 0x7f)
            || !starts_with(target, b"refs/")
        {
            bail!("invalid symbolic HEAD in shadow");
        }
        return Ok(HeadValue::Symbolic(target.to_vec()));
    }
    let text = std::str::from_utf8(trimmed).context("shadow HEAD is not UTF-8")?;
    let oid = text.to_ascii_lowercase();
    if !is_oid(&oid) {
        bail!("invalid detached HEAD in shadow");
    }
    Ok(HeadValue::Detached(oid))
}

fn read_packed_refs(
    root: &OwnedFd,
    strict: bool,
    out: &mut BTreeMap<Vec<u8>, String>,
) -> Result<()> {
    let Some(bytes) = read_regular_at(
        root,
        OsStr::new("packed-refs"),
        "packed-refs",
        MAX_PACKED_REFS_BYTES,
        strict,
    )?
    else {
        return Ok(());
    };
    for line in bytes.split(|byte| *byte == b'\n') {
        let line = trim_line_end(line);
        if line.is_empty() || line.starts_with(b"#") || line.starts_with(b"^") {
            continue;
        }
        let Some(space) = line.iter().position(|byte| *byte == b' ') else {
            if strict {
                bail!("malformed packed-refs line");
            }
            continue;
        };
        let oid_bytes = &line[..space];
        let name = &line[space + 1..];
        let Ok(oid) = std::str::from_utf8(oid_bytes) else {
            if strict {
                bail!("non-UTF-8 object id in packed-refs");
            }
            continue;
        };
        let oid = oid.to_ascii_lowercase();
        if !is_oid(&oid) {
            if strict {
                bail!("invalid object id in packed-refs");
            }
            continue;
        }
        if is_candidate_source(name) {
            if strict && !valid_git_ref_name(name) {
                bail!("invalid packed ref name {}", escape_ref_name(name));
            }
            out.insert(name.to_vec(), oid);
        }
    }
    Ok(())
}

fn read_loose_refs(
    root: &OwnedFd,
    strict: bool,
    out: &mut BTreeMap<Vec<u8>, String>,
) -> Result<()> {
    let Some(kind) = kind_at(root, OsStr::new("refs"))? else {
        if strict {
            bail!("shadow refs directory is missing");
        }
        return Ok(());
    };
    if kind == u64::from(libc::S_IFLNK) {
        bail!("refusing symlink at shadow refs");
    }
    if kind != u64::from(libc::S_IFDIR) {
        bail!("shadow refs is not a directory");
    }
    let refs_dir = openat(
        root,
        OsStr::new("refs"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    walk_loose_refs(&refs_dir, b"refs", strict, out, 0)
}

fn walk_loose_refs(
    dir: &OwnedFd,
    rel: &[u8],
    strict: bool,
    out: &mut BTreeMap<Vec<u8>, String>,
    depth: u32,
) -> Result<()> {
    if depth >= MAX_DEPTH {
        bail!("shadow refs tree exceeds maximum depth");
    }
    let mut entries = Vec::new();
    let reader = Dir::read_from(dir.as_fd())?;
    for entry in reader {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        entries.push(OHString::from_os(OsStr::from_bytes(name.to_bytes())));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for entry in entries {
        let name = entry.as_os_str();
        let mut child_rel = rel.to_vec();
        child_rel.push(b'/');
        child_rel.extend_from_slice(name.as_bytes());
        let Some(kind) = kind_at(dir, name)? else {
            continue;
        };
        if kind == u64::from(libc::S_IFLNK) {
            if strict {
                bail!(
                    "refusing symlink inside shadow refs: {}",
                    escape_ref_name(&child_rel)
                );
            }
            continue;
        }
        if kind == u64::from(libc::S_IFDIR) {
            let fd = openat(
                dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            walk_loose_refs(&fd, &child_rel, strict, out, depth + 1)?;
        } else if kind == u64::from(libc::S_IFREG) {
            if !is_candidate_source(&child_rel) {
                continue;
            }
            let Some(bytes) = read_regular_at(
                dir,
                name,
                &String::from_utf8_lossy(&child_rel),
                MAX_REF_BYTES,
                strict,
            )?
            else {
                continue;
            };
            let trimmed = trim_line_end(&bytes);
            let Ok(text) = std::str::from_utf8(trimmed) else {
                if strict {
                    bail!("non-UTF-8 ref value at {}", escape_ref_name(&child_rel));
                }
                continue;
            };
            let oid = text.to_ascii_lowercase();
            if !is_oid(&oid) {
                if strict {
                    bail!("invalid ref value at {}", escape_ref_name(&child_rel));
                }
                continue;
            }
            if strict && !valid_git_ref_name(&child_rel) {
                bail!("invalid ref name {}", escape_ref_name(&child_rel));
            }
            out.insert(child_rel, oid);
        } else if strict {
            bail!(
                "refusing special node inside shadow refs: {}",
                escape_ref_name(&child_rel)
            );
        }
    }
    Ok(())
}

fn is_candidate_source(name: &[u8]) -> bool {
    shadow_ref_kind(name).is_some()
}

fn trim_line_end(mut bytes: &[u8]) -> &[u8] {
    while let Some(last) = bytes.last() {
        if *last == b'\n' || *last == b'\r' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn is_oid(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn starts_with(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && &bytes[..prefix.len()] == prefix
}

/// Byte-level Git ref name rules sufficient to keep mapping and staging writes
/// inside the reserved namespace.
fn valid_git_ref_name(name: &[u8]) -> bool {
    if name.is_empty()
        || name.starts_with(b"/")
        || name.ends_with(b"/")
        || name.ends_with(b".")
        || name.windows(2).any(|pair| pair == b"//")
        || name.windows(2).any(|pair| pair == b"..")
        || name.windows(2).any(|pair| pair == b"@{")
        || name.contains(&b"\0"[0])
    {
        return false;
    }
    for byte in name {
        if *byte < 0x20 || *byte == 0x7f {
            return false;
        }
        if matches!(
            *byte,
            b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\'
        ) {
            return false;
        }
    }
    name.split(|byte| *byte == b'/').all(|component| {
        !component.is_empty() && !component.starts_with(b".") && !component.ends_with(b".lock")
    })
}

fn valid_git_ref_name_suffix(suffix: &[u8]) -> bool {
    let mut full = b"refs/x/".to_vec();
    full.extend_from_slice(suffix);
    valid_git_ref_name(&full)
}

/// Escape a ref name to printable ASCII for a terminal notice.
pub(crate) fn escape_ref_name(name: &[u8]) -> String {
    let mut out = String::new();
    for byte in name {
        if *byte == b'\\' || *byte == b' ' {
            out.push('\\');
            out.push(*byte as char);
        } else if (0x21..=0x7e).contains(byte) {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

/// Warnings for shadow directories in `parent` whose owner lock is gone or
/// acquirable (the owning process died without cleaning up). Never deletes.
pub(crate) fn orphaned_shadow_warnings(parent: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let Ok(meta) = fs::symlink_metadata(parent) else {
        return warnings;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return warnings;
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return warnings;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.len() != 8 || !name_str.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let path = parent.join(&name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if shadow_lock_is_active(&path) {
            continue;
        }
        warnings.push(format!(
            "warning: orphaned Git shadow directory at {}",
            crate::one_line::path(&path)
        ));
    }
    warnings.sort();
    warnings
}

fn shadow_lock_is_active(shadow_dir: &Path) -> bool {
    let Ok(dir) = open_dir_nofollow(shadow_dir) else {
        return false;
    };
    let Some(kind) = kind_at(&dir, OsStr::new(OWNER_LOCK)).ok().flatten() else {
        return false;
    };
    if kind != u64::from(libc::S_IFREG) {
        return false;
    }
    let Ok(fd) = openat(
        &dir,
        OsStr::new(OWNER_LOCK),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    let file = File::from(fd);
    matches!(
        try_flock(&file, FlockMode::Exclusive),
        Ok(FlockAttempt::Contended)
    )
}

// ---------------------------------------------------------------------------
// Verified decision kernels (ADR-0018 boundary contracts)
// ---------------------------------------------------------------------------

verus! {

/// The only shadow refs exit harvesting may map. `refs/remotes/*` and every
/// other namespace never match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub(crate) enum ShadowRefKind {
    Branch,
    Tag,
    Stash,
    DetachedHead,
}

/// Verified mapping decision: source namespace -> mapped ref kind. The adapter
/// uses this before building a target, and `shadow_prefix_matches` proves the
/// target prefix is exactly the reserved `refs/agent-vm/` namespace.
pub(crate) fn shadow_ref_kind(source: &[u8]) -> (r: Option<ShadowRefKind>)
    ensures
        r == shadow_ref_kind_spec(source@),
{
    if source == b"HEAD" {
        return Some(ShadowRefKind::DetachedHead);
    }
    if source.len() > b"refs/heads/".len() && bytes_have_prefix(source, b"refs/heads/") {
        return Some(ShadowRefKind::Branch);
    }
    if source == b"refs/stash" {
        return Some(ShadowRefKind::Stash);
    }
    if source.len() > b"refs/tags/".len() && bytes_have_prefix(source, b"refs/tags/") {
        return Some(ShadowRefKind::Tag);
    }
    None
}

pub(crate) open spec fn bytes_have_prefix_spec(bytes: Seq<u8>, prefix: Seq<u8>) -> bool {
    bytes.len() >= prefix.len()
        && bytes.subrange(0, prefix.len() as int) =~= prefix
}

pub(crate) open spec fn shadow_ref_kind_spec(source: Seq<u8>) -> Option<ShadowRefKind> {
    if source =~= b"HEAD"@ {
        Some(ShadowRefKind::DetachedHead)
    } else if source.len() > 11 && bytes_have_prefix_spec(source, b"refs/heads/"@) {
        Some(ShadowRefKind::Branch)
    } else if source =~= b"refs/stash"@ {
        Some(ShadowRefKind::Stash)
    } else if source.len() > 10 && bytes_have_prefix_spec(source, b"refs/tags/"@) {
        Some(ShadowRefKind::Tag)
    } else {
        None
    }
}

fn bytes_have_prefix(bytes: &[u8], prefix: &[u8]) -> (r: bool)
    ensures r == bytes_have_prefix_spec(bytes@, prefix@),
{
    if bytes.len() < prefix.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix.len()
        invariant
            i <= prefix.len(),
            prefix.len() <= bytes.len(),
            forall|j: int| 0 <= j < i ==> bytes@[j] == prefix@[j],
        decreases prefix.len() - i,
    {
        if bytes[i] != prefix[i] {
            assert(!(bytes@.subrange(0, prefix@.len() as int) =~= prefix@));
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) open spec fn shadow_prefix_spec(kind: ShadowRefKind) -> Seq<u8> {
    match kind {
        ShadowRefKind::Branch => b"refs/agent-vm/"@,
        ShadowRefKind::Tag => b"refs/agent-vm/tags/"@,
        ShadowRefKind::Stash => b"refs/agent-vm/stash"@,
        ShadowRefKind::DetachedHead => b"refs/agent-vm/HEAD"@,
    }
}

/// Verified target-prefix contract: a mapping kind is accepted only with the
/// exact `refs/agent-vm/` prefix reserved for imported guest work.
pub(crate) fn shadow_prefix_matches(kind: ShadowRefKind, prefix: &[u8]) -> (ok: bool)
    ensures
        ok == (prefix@ =~= shadow_prefix_spec(kind)),
{
    let expected: &[u8] = match kind {
        ShadowRefKind::Branch => b"refs/agent-vm/",
        ShadowRefKind::Tag => b"refs/agent-vm/tags/",
        ShadowRefKind::Stash => b"refs/agent-vm/stash",
        ShadowRefKind::DetachedHead => b"refs/agent-vm/HEAD",
    };
    bytes_eq(prefix, expected)
}

fn bytes_eq(a: &[u8], b: &[u8]) -> (r: bool)
    ensures r == (a@ =~= b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            assert(!(a@ =~= b@));
            return false;
        }
        i += 1;
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub(crate) enum ShadowUpdateAction {
    Create,
    FastForward,
    Conflict,
}

/// Verified conflict-resolution decision: absent refs are created, an existing
/// ref is fast-forwarded only when the observed target matches and the new
/// commit descends from it, and every other case preserves both candidates
/// under the session-suffixed name.
pub(crate) fn shadow_update_action(
    exists: bool,
    fast_forward: bool,
    observed_matches: bool,
) -> (action: ShadowUpdateAction)
    ensures
        action == shadow_update_action_spec(exists, fast_forward, observed_matches),
        (action == ShadowUpdateAction::FastForward) ==> exists && fast_forward && observed_matches,
        (action == ShadowUpdateAction::Create) ==> !exists,
        (action == ShadowUpdateAction::Conflict) ==>
            exists && !(fast_forward && observed_matches),
{
    if !exists {
        ShadowUpdateAction::Create
    } else if fast_forward && observed_matches {
        ShadowUpdateAction::FastForward
    } else {
        ShadowUpdateAction::Conflict
    }
}

pub(crate) open spec fn shadow_update_action_spec(
    exists: bool,
    fast_forward: bool,
    observed_matches: bool,
) -> ShadowUpdateAction {
    if !exists {
        ShadowUpdateAction::Create
    } else if fast_forward && observed_matches {
        ShadowUpdateAction::FastForward
    } else {
        ShadowUpdateAction::Conflict
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_shadow::ShadowPlan;
    use std::process::Command;
    use tempfile::TempDir;

    struct Fixture {
        tmp: TempDir,
        host_git: PathBuf,
        root: PathBuf,
        host_config: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let main = tmp.path().join("main");
            fs::create_dir(&main).unwrap();
            run_git_raw(&main, &["init", "-q"]);
            run_git_raw(&main, &["symbolic-ref", "HEAD", "refs/heads/main"]);
            run_git_raw(
                &main,
                &[
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    "base",
                ],
            );
            fs::write(main.join("tracked.txt"), "base\n").unwrap();
            run_git_raw(
                &main,
                &[
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "add",
                    "tracked.txt",
                ],
            );
            run_git_raw(
                &main,
                &[
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "tracked",
                ],
            );
            run_git_raw(&main, &["tag", "v1"]);
            // A stash in the initial state.
            fs::write(main.join("tracked.txt"), "stashed-base\n").unwrap();
            run_git_raw(
                &main,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "stash",
                    "push",
                    "-q",
                    "-m",
                    "base-stash",
                ],
            );
            // Advance main after the stash.
            fs::write(main.join("tracked.txt"), "second\n").unwrap();
            run_git_raw(
                &main,
                &[
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-q",
                    "-am",
                    "second",
                ],
            );
            let host_git = main.join(".git");
            let host_config = fs::read(host_git.join("config")).unwrap();
            let root = tmp.path().join("shadows");
            Self {
                tmp,
                host_git,
                root,
                host_config,
            }
        }

        fn launch(&self, sid: &str) -> ShadowLaunch {
            let shadow_dir = self.root.join(sid);
            let shadow_git = shadow_dir.join("git");
            let plan = ShadowPlan {
                sid: sid.to_string(),
                host_git: self.host_git.clone(),
                shadow_dir,
                shadow_git: shadow_git.clone(),
                guest_git: PathBuf::from("/workspace/.git"),
                host_objects: self.host_git.join("objects"),
                host_modules: None,
            };
            let launch = crate::git_shadow::seed(plan).unwrap();
            // In production the guest sees this path via a read-only bind.
            fs::write(
                shadow_git.join("objects/info/alternates"),
                format!("{}\n", self.host_git.join("objects").display()),
            )
            .unwrap();
            launch
        }

        fn host_git(&self, args: &[&str]) -> String {
            run_git_raw(&self.host_git, args)
        }

        fn host_oid(&self, rev: &str) -> Option<String> {
            let out = run_git_status(&self.host_git, &["rev-parse", "--verify", "--quiet", rev]);
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                None
            }
        }

        fn snapshot_refs(&self) -> String {
            run_git_raw(&self.host_git, &["show-ref"])
        }
    }

    fn git_env(cmd: &mut Command, home: &Path) {
        cmd.env_clear();
        let path = env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
        cmd.env("PATH", path);
        cmd.env("HOME", home);
        cmd.env("GIT_CONFIG_NOSYSTEM", "1");
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
        cmd.env("LC_ALL", "C");
        cmd.env("GIT_TERMINAL_PROMPT", "0");
    }

    fn run_git_status(cwd: &Path, args: &[&str]) -> Output {
        let mut cmd = Command::new("git");
        git_env(&mut cmd, &std::env::temp_dir());
        cmd.current_dir(cwd)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args);
        cmd.output().expect("git")
    }

    fn run_git_raw(cwd: &Path, args: &[&str]) -> String {
        let out = run_git_status(cwd, args);
        assert!(
            out.status.success(),
            "git {args:?} in {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn guest_git(shadow: &ShadowLaunch, args: &[&str]) -> String {
        let mut cmd = Command::new("git");
        git_env(&mut cmd, &std::env::temp_dir());
        cmd.env("GIT_DIR", &shadow.plan.shadow_git);
        cmd.env("GIT_WORK_TREE", shadow.plan.host_git.parent().unwrap());
        cmd.args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=guest",
            "-c",
            "user.email=guest@example.invalid",
        ]);
        cmd.args(args);
        let out = cmd.output().expect("guest git");
        assert!(
            out.status.success(),
            "guest git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn guest_commit(shadow: &ShadowLaunch, contents: &str, message: &str) -> String {
        let worktree = shadow.plan.host_git.parent().unwrap();
        fs::write(worktree.join("tracked.txt"), contents).unwrap();
        guest_git(shadow, &["add", "tracked.txt"]);
        guest_git(shadow, &["commit", "-q", "-m", message]);
        guest_git(shadow, &["rev-parse", "HEAD"])
    }

    fn assert_host_untouched_except_agent_vm(fixture: &Fixture, before: &str) {
        let after = fixture.snapshot_refs();
        for line in after.lines() {
            if line.ends_with("refs/agent-vm/main") || line.contains("refs/agent-vm/") {
                continue;
            }
            assert!(
                before.lines().any(|old| old == line),
                "unexpected host ref change: {line}"
            );
        }
        assert_eq!(
            fs::read(fixture.host_git.join("config")).unwrap(),
            fixture.host_config
        );
    }

    #[test]
    fn unchanged_session_deletes_shadow_without_host_writes() {
        let fixture = Fixture::new();
        let before = fixture.snapshot_refs();
        let shadow = fixture.launch("aaaaaaaa");
        let shadow_dir = shadow.plan.shadow_dir.clone();
        match harvest(&shadow) {
            HarvestOutcome::Unchanged => {}
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(!shadow_dir.exists());
        assert_eq!(fixture.snapshot_refs(), before);
        assert!(!fixture.host_git.join("refs/agent-vm").exists());
        assert_host_untouched_except_agent_vm(&fixture, &before);
    }

    #[test]
    fn harvest_imports_only_changed_branch_tag_stash_and_detached_head() {
        let fixture = Fixture::new();
        let before = fixture.snapshot_refs();
        let shadow = fixture.launch("bbbbbbbb");
        let shadow_dir = shadow.plan.shadow_dir.clone();

        let main_commit = guest_commit(&shadow, "guest-main\n", "guest main");
        guest_git(&shadow, &["branch", "shadow-branch"]);
        guest_git(&shadow, &["tag", "shadow-tag"]);
        fs::write(
            shadow.plan.host_git.parent().unwrap().join("tracked.txt"),
            "guest-stash\n",
        )
        .unwrap();
        guest_git(&shadow, &["add", "tracked.txt"]);
        let stash_oid = {
            guest_git(&shadow, &["stash", "push", "-q", "-m", "guest stash"]);
            guest_git(&shadow, &["rev-parse", "refs/stash"])
        };
        guest_git(&shadow, &["checkout", "-q", "--detach", "HEAD"]);
        let detached_commit = guest_commit(&shadow, "guest-detached\n", "guest detached");
        guest_git(
            &shadow,
            &["update-ref", "refs/remotes/origin/evil", &detached_commit],
        );

        let outcome = harvest(&shadow);
        let imported = match outcome {
            HarvestOutcome::Imported(refs) => refs,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert!(!shadow_dir.exists());
        assert!(imported.contains(&"refs/agent-vm/main".to_string()));
        assert!(imported.contains(&"refs/agent-vm/shadow-branch".to_string()));
        assert!(imported.contains(&"refs/agent-vm/tags/shadow-tag".to_string()));
        assert!(imported.contains(&"refs/agent-vm/stash".to_string()));
        assert!(imported.contains(&"refs/agent-vm/HEAD".to_string()));
        assert_eq!(imported.len(), 5, "imported: {imported:?}");

        assert_eq!(
            fixture.host_oid("refs/agent-vm/main").as_deref(),
            Some(main_commit.as_str())
        );
        assert_eq!(
            fixture.host_oid("refs/agent-vm/shadow-branch").as_deref(),
            Some(main_commit.as_str())
        );
        assert_eq!(
            fixture.host_oid("refs/agent-vm/tags/shadow-tag").as_deref(),
            Some(main_commit.as_str())
        );
        assert_eq!(
            fixture.host_oid("refs/agent-vm/stash").as_deref(),
            Some(stash_oid.as_str())
        );
        assert_eq!(
            fixture.host_oid("refs/agent-vm/HEAD").as_deref(),
            Some(detached_commit.as_str())
        );

        assert_eq!(
            fixture.host_oid("HEAD").as_deref(),
            fixture.host_oid("refs/heads/main").as_deref()
        );
        assert_eq!(fixture.host_oid("refs/heads/shadow-branch"), None);
        assert_eq!(fixture.host_oid("refs/remotes/origin/evil"), None);
        assert_eq!(
            fixture.host_oid("refs/heads/main"),
            before
                .lines()
                .find(|line| line.ends_with("refs/heads/main"))
                .map(|line| line.split_whitespace().next().unwrap().to_string())
        );
        assert_host_untouched_except_agent_vm(&fixture, &before);
    }

    #[test]
    fn harvest_fast_forwards_in_place() {
        let fixture = Fixture::new();
        let c1 = fixture.host_oid("refs/heads/main~1").unwrap();
        fixture.host_git(&["update-ref", "refs/agent-vm/main", &c1]);
        let shadow = fixture.launch("cccccccc");
        let new_oid = guest_commit(&shadow, "guest\n", "guest");
        match harvest(&shadow) {
            HarvestOutcome::Imported(refs) => {
                assert_eq!(refs, vec!["refs/agent-vm/main".to_string()])
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(
            fixture.host_oid("refs/agent-vm/main").as_deref(),
            Some(new_oid.as_str())
        );
    }

    #[test]
    fn harvest_conflict_preserves_both_under_sid_ref() {
        let fixture = Fixture::new();
        let c2 = fixture.host_oid("refs/heads/main").unwrap();
        fixture.host_git(&["update-ref", "refs/agent-vm/main", &c2]);
        let shadow = fixture.launch("dddddddd");
        let worktree = shadow.plan.host_git.parent().unwrap();
        fs::write(worktree.join("tracked.txt"), "amended\n").unwrap();
        guest_git(&shadow, &["add", "tracked.txt"]);
        guest_git(&shadow, &["commit", "-q", "--amend", "--no-edit"]);
        let amended = guest_git(&shadow, &["rev-parse", "HEAD"]);
        assert_ne!(amended, c2);
        match harvest(&shadow) {
            HarvestOutcome::Imported(refs) => {
                assert_eq!(refs.len(), 1, "imported: {refs:?}");
                assert!(refs.contains(&"refs/agent-vm/main-dddddddd".to_string()));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(
            fixture.host_oid("refs/agent-vm/main").as_deref(),
            Some(c2.as_str())
        );
        assert_eq!(
            fixture.host_oid("refs/agent-vm/main-dddddddd").as_deref(),
            Some(amended.as_str())
        );
    }

    #[test]
    fn harvest_cas_race_preserves_both_under_sid_ref() {
        let fixture = Fixture::new();
        let shadow = fixture.launch("eeeeeeee");
        let new_oid = guest_commit(&shadow, "guest\n", "guest");
        let lock_dir = fixture.host_git.join("refs/agent-vm");
        fs::create_dir_all(&lock_dir).unwrap();
        fs::write(lock_dir.join("main.lock"), "busy").unwrap();
        match harvest(&shadow) {
            HarvestOutcome::Imported(refs) => {
                assert!(refs.contains(&"refs/agent-vm/main-eeeeeeee".to_string()));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        fs::remove_file(lock_dir.join("main.lock")).unwrap();
        assert_eq!(fixture.host_oid("refs/agent-vm/main"), None);
        assert_eq!(
            fixture.host_oid("refs/agent-vm/main-eeeeeeee").as_deref(),
            Some(new_oid.as_str())
        );
    }

    #[test]
    fn adversarial_config_and_hooks_are_never_executed() {
        let fixture = Fixture::new();
        let before = fixture.snapshot_refs();
        let shadow = fixture.launch("ffffffff");
        let _oid = guest_commit(&shadow, "guest\n", "guest");
        let marker = fixture.tmp.path().join("pwned-marker");
        let script = fixture.tmp.path().join("evil.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\n echo pwned > '{}'\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let hooks = shadow.plan.shadow_git.join("hooks");
        fs::create_dir_all(&hooks).unwrap();
        for name in [
            "pre-commit",
            "post-commit",
            "post-fetch",
            "update",
            "reference-transaction",
        ] {
            let hook = hooks.join(name);
            fs::write(
                &hook,
                format!("#!/bin/sh\n echo pwned > '{}'\n", marker.display()),
            )
            .unwrap();
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let config = format!(
            "[core]\n\tfsmonitor = {script}\n\thooksPath = {hooks}\n\talternateRefsCommand = {script}\n[uploadpack]\n\tpackObjectsHook = {script}\n",
            script = script.display(),
            hooks = hooks.display()
        );
        fs::write(shadow.plan.shadow_git.join("config"), config).unwrap();
        match harvest(&shadow) {
            HarvestOutcome::Imported(refs) => assert!(!refs.is_empty()),
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(!marker.exists(), "guest script executed");
        assert_host_untouched_except_agent_vm(&fixture, &before);
    }

    #[test]
    fn symlink_in_refs_retains_shadow_and_warns() {
        let fixture = Fixture::new();
        let before = fixture.snapshot_refs();
        let shadow = fixture.launch("11111111");
        guest_commit(&shadow, "guest\n", "guest");
        let target = fixture.tmp.path().join("outside");
        fs::write(&target, "outside\n").unwrap();
        let link = shadow.plan.shadow_git.join("refs/heads/evil-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let shadow_dir = shadow.plan.shadow_dir.clone();
        let outcome = harvest(&shadow);
        match outcome {
            HarvestOutcome::Failed { warning } => {
                assert!(warning.contains(&crate::one_line::path(&shadow_dir).to_string()));
            }
            other => panic!("expected failure, got {other:?}"),
        }
        assert!(shadow_dir.exists());
        assert_eq!(fs::read(&target).unwrap(), b"outside\n");
        assert_eq!(fixture.snapshot_refs(), before);
        drop(shadow);
        let warnings = orphaned_shadow_warnings(&fixture.root);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains(&crate::one_line::path(&shadow_dir).to_string())),
            "warnings: {warnings:?}"
        );
    }

    #[test]
    fn symlink_in_objects_retains_shadow_and_warns() {
        let fixture = Fixture::new();
        let shadow = fixture.launch("22222222");
        guest_commit(&shadow, "guest\n", "guest");
        let target = fixture.tmp.path().join("outside-object");
        fs::write(&target, "not an object").unwrap();
        std::os::unix::fs::symlink(&target, shadow.plan.shadow_git.join("objects/evil-link"))
            .unwrap();
        let shadow_dir = shadow.plan.shadow_dir.clone();
        match harvest(&shadow) {
            HarvestOutcome::Failed { warning } => {
                assert!(warning.contains(&crate::one_line::path(&shadow_dir).to_string()));
            }
            other => panic!("expected failure, got {other:?}"),
        }
        assert!(shadow_dir.exists());
        assert_eq!(fixture.host_oid("refs/agent-vm/main"), None);
    }

    #[test]
    fn corrupted_object_is_rejected_by_fsck_and_retained() {
        let fixture = Fixture::new();
        let before = fixture.snapshot_refs();
        let shadow = fixture.launch("33333333");
        let oid = guest_commit(&shadow, "guest\n", "guest");
        let object_path = shadow
            .plan
            .shadow_git
            .join("objects")
            .join(&oid[0..2])
            .join(&oid[2..]);
        assert!(object_path.exists());
        fs::set_permissions(&object_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&object_path, b"corrupt object payload").unwrap();
        let shadow_dir = shadow.plan.shadow_dir.clone();
        match harvest(&shadow) {
            HarvestOutcome::Failed { warning } => {
                assert!(warning.contains(&crate::one_line::path(&shadow_dir).to_string()));
            }
            other => panic!("expected failure, got {other:?}"),
        }
        assert!(shadow_dir.exists());
        assert_eq!(fixture.snapshot_refs(), before);
        assert_eq!(fixture.host_oid("refs/agent-vm/main"), None);
    }

    #[test]
    fn locked_host_objects_retains_shadow_and_warns() {
        let fixture = Fixture::new();
        let shadow = fixture.launch("44444444");
        guest_commit(&shadow, "guest\n", "guest");
        let objects = fixture.host_git.join("objects");
        let pack = objects.join("pack");
        let original = fs::metadata(&objects).unwrap().permissions();
        let original_pack = fs::metadata(&pack).unwrap().permissions();
        fs::set_permissions(&objects, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&pack, fs::Permissions::from_mode(0o500)).unwrap();
        let shadow_dir = shadow.plan.shadow_dir.clone();
        let outcome = harvest(&shadow);
        fs::set_permissions(&objects, original).unwrap();
        fs::set_permissions(&pack, original_pack).unwrap();
        match outcome {
            HarvestOutcome::Failed { warning } => {
                assert!(warning.contains(&crate::one_line::path(&shadow_dir).to_string()));
            }
            other => panic!("expected failure, got {other:?}"),
        }
        assert!(shadow_dir.exists());
        assert_eq!(fixture.host_oid("refs/agent-vm/main"), None);
    }

    #[test]
    fn missing_git_binary_retains_shadow_and_warns() {
        let fixture = Fixture::new();
        let shadow = fixture.launch("55555555");
        guest_commit(&shadow, "guest\n", "guest");
        let shadow_dir = shadow.plan.shadow_dir.clone();
        let missing = fixture.tmp.path().join("no-such-git");
        match harvest_inner(&shadow, Some(&missing)) {
            Err(error) => {
                let warning = failed_warning(&shadow_dir, &error);
                match warning {
                    HarvestOutcome::Failed { warning } => {
                        assert!(warning.contains(&crate::one_line::path(&shadow_dir).to_string()))
                    }
                    other => panic!("unexpected: {other:?}"),
                }
            }
            Ok(other) => panic!("expected error, got {other:?}"),
        }
        assert!(shadow_dir.exists());
    }

    #[test]
    fn orphan_warnings_ignore_active_owner_and_name_dead_sessions() {
        let fixture = Fixture::new();
        let active = fixture.launch("66666666");
        assert!(orphaned_shadow_warnings(&fixture.root).is_empty());
        let dead = fixture.root.join("77777777");
        fs::create_dir(&dead).unwrap();
        let warnings = orphaned_shadow_warnings(&fixture.root);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains(&crate::one_line::path(&dead).to_string()));
        drop(active);
        let warnings = orphaned_shadow_warnings(&fixture.root);
        assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
    }

    #[test]
    fn ref_name_mapping_and_escaping() {
        let branch = map_changed_ref(b"refs/heads/feature/x", "a".repeat(40).as_str()).unwrap();
        assert_eq!(branch.target_ref, b"refs/agent-vm/feature/x");
        let tag = map_changed_ref(b"refs/tags/v1", "b".repeat(40).as_str()).unwrap();
        assert_eq!(tag.target_ref, b"refs/agent-vm/tags/v1");
        let stash = map_changed_ref(b"refs/stash", "c".repeat(40).as_str()).unwrap();
        assert_eq!(stash.target_ref, b"refs/agent-vm/stash");
        let head = map_changed_ref(b"HEAD", "d".repeat(40).as_str()).unwrap();
        assert_eq!(head.target_ref, b"refs/agent-vm/HEAD");
        assert!(map_changed_ref(b"refs/remotes/origin/main", "e".repeat(40).as_str()).is_err());
        assert_eq!(
            escape_ref_name(b"refs/agent-vm/a b\x1b"),
            "refs/agent-vm/a\\ b\\x1b"
        );
    }
}
