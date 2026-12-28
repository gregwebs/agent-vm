//! Host and descriptor-relative guest-state path helpers.

use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{Read, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use rustix::{
    fs::{self as rfs, AtFlags, FileType, Mode, OFlags, RawMode},
    io::{self as rio, Errno},
};

use crate::one_line::{self, Line, PathInLine, path_in_line};

pub(crate) const MAX_GUEST_STATE_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum entries retained from one guest-controlled directory listing.
///
/// Callers that need a complete listing must refuse an over-limit directory
/// rather than silently inspecting only a prefix.
pub(crate) const MAX_GUEST_STATE_DIRECTORY_ENTRIES: usize = 4096;
pub(crate) const MAX_HOST_CREDENTIAL_FILE_BYTES: u64 = 1024 * 1024;
const ATOMIC_WRITE_RETRIES: usize = 16;

/// The variable [`state_root`] reads. Named so the single list of launcher
/// configuration variables below, and every report that must name the variable
/// a path derives from (#353), spell it once.
pub(crate) const STATE_ROOT_ENV_NAME: &str = "XDG_STATE_HOME";
/// The variable [`cache_root`] reads. See [`STATE_ROOT_ENV_NAME`].
pub(crate) const CACHE_ROOT_ENV_NAME: &str = "XDG_CACHE_HOME";
/// The override [`state_root`] reads first. See [`STATE_ROOT_ENV_NAME`].
pub(crate) const AGENT_VM_STATE_DIR_ENV_NAME: &str = "AGENT_VM_STATE_DIR";

/// The host variable that supplied a root [`state_root`] or [`cache_root`]
/// resolved.
///
/// A report that would print the path must name this variable instead of the
/// value whenever the value could be a credential (#353), so the fact is
/// exposed by the resolver rather than guessed at the reporting site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootSource {
    /// `AGENT_VM_STATE_DIR`, agent-vm's own override (state root only).
    AgentVmStateDir,
    /// [`STATE_ROOT_ENV_NAME`], when it holds an absolute path (state root only).
    XdgStateHome,
    /// [`CACHE_ROOT_ENV_NAME`], when it holds an absolute path (cache root only).
    XdgCacheHome,
    /// `$HOME`, the default both roots fall back to.
    Home,
}

impl RootSource {
    /// The variable's *name* — all of it a report may print, because the value
    /// is what a credential configuration could hold.
    pub(crate) fn variable(self) -> &'static str {
        match self {
            Self::AgentVmStateDir => AGENT_VM_STATE_DIR_ENV_NAME,
            Self::XdgStateHome => STATE_ROOT_ENV_NAME,
            Self::XdgCacheHome => CACHE_ROOT_ENV_NAME,
            Self::Home => "HOME",
        }
    }
}

/// `$AGENT_VM_STATE_DIR` → `$XDG_STATE_HOME/agent-vm` → `$HOME/.local/state/agent-vm`,
/// always absolute (#437).
///
/// Every caller joins, hashes, persists or prints the value, so a spelling
/// relative to the cwd agent-vm happened to run in is a trap: `doctor`'s undo
/// instruction only worked from the directory it was printed in (#433), and
/// [`crate::session::ProjectSession::for_project`] hashes the project but not
/// the root. Each source therefore keeps its own contract, once:
///
/// - `AGENT_VM_STATE_DIR` is agent-vm's own override. A set but empty or
///   relative value is an error naming it — the discipline
///   [`crate::config::host_home_dir`] applies to `$HOME` — because falling back
///   would move every state path somewhere the operator did not ask for.
/// - `XDG_STATE_HOME` is the XDG basedir spec's: "all paths set in these
///   environment variables must be absolute. If an implementation encounters a
///   relative path in any of these variables it should consider the path
///   invalid and ignore it". [`cache_root_from`] applies the same rule to
///   `XDG_CACHE_HOME`. Ignoring changes which root is used, so
///   [`state_root`] says so on stderr.
/// - `$HOME` takes [`crate::config::host_home_dir`]'s discipline, so the
///   documented default is absolute too rather than only under a launch.
///
/// `None` means only that `$HOME` is unset; an `Err` is a refused value, never a
/// path this function would use anyway.
pub fn state_root() -> Result<Option<PathBuf>> {
    let (root, ignored, _source) = state_root_from(
        std::env::var_os(AGENT_VM_STATE_DIR_ENV_NAME).as_deref(),
        std::env::var_os(STATE_ROOT_ENV_NAME).as_deref(),
        std::env::var_os("HOME").as_deref(),
    )?;
    if let (Some(ignored), Some(root)) = (ignored, root.as_deref()) {
        // A launch asks for the root more than once; say it once. stderr, because
        // no machine-readable output is allowed to gain a line for this, and
        // best-effort because a closed stderr must not turn a valid fallback into
        // a panic. The notice names the state root, not `MSB_HOME`: on macOS the
        // latter is the short default, and the report of whatever moved names that
        // path itself. The ignored *value* is never repeated — it can be a
        // credential (#353) — so the variable is the only thing named.
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = writeln!(
                std::io::stderr(),
                "agent-vm: ignoring {ignored} because it is not an absolute path; using the state \
                 root {}",
                one_line::path(root),
            );
        });
    }
    Ok(root)
}

/// Which variable supplied [`state_root`]'s path, so a report names that
/// variable instead of printing a path whose value could be a credential (#353).
/// A refused `AGENT_VM_STATE_DIR` is the same error [`state_root`] gives: that run
/// has no root to describe.
///
/// The answer comes from [`state_root_from`], the one implementation of the
/// precedence; like [`state_root_overridden`] this reads the environment again
/// rather than threading the answer through every caller.
pub(crate) fn state_root_source() -> Result<RootSource> {
    Ok(state_root_from(
        std::env::var_os(AGENT_VM_STATE_DIR_ENV_NAME).as_deref(),
        std::env::var_os(STATE_ROOT_ENV_NAME).as_deref(),
        std::env::var_os("HOME").as_deref(),
    )?
    .2)
}

/// Pure core of [`state_root`]: the precedence, both relative-value rules and
/// which variable supplied the root, with the environment already read. A
/// skipped value is reported as its variable's name, never as the value.
fn state_root_from(
    agent_vm_state_dir: Option<&OsStr>,
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<(Option<PathBuf>, Option<&'static str>, RootSource)> {
    if let Some(dir) = agent_vm_state_dir {
        let dir = PathBuf::from(dir);
        if !dir.is_absolute() {
            // The value itself is not repeated: it can be a credential (#353).
            return Err(anyhow!(
                "{AGENT_VM_STATE_DIR_ENV_NAME} is not an absolute path; set it to an absolute \
                 directory, or unset it to use the default"
            ));
        }
        return Ok((Some(dir), None, RootSource::AgentVmStateDir));
    }
    let mut ignored = None;
    if let Some(dir) = xdg_state_home {
        let dir = PathBuf::from(dir);
        if dir.is_absolute() {
            return Ok((Some(dir.join("agent-vm")), None, RootSource::XdgStateHome));
        }
        ignored = Some(STATE_ROOT_ENV_NAME);
    }
    let root =
        crate::config::absolute_home_from(home)?.map(|home| home.join(".local/state/agent-vm"));
    Ok((root, ignored, RootSource::Home))
}

/// Whether [`state_root`] would take its value from an environment override
/// rather than the `$HOME` default.
///
/// One rule with [`state_root_from`]: a relative `XDG_STATE_HOME` is ignored
/// there, so it is not an override here either — otherwise macOS would skip its
/// short default root for a value that was never used. A relative
/// `AGENT_VM_STATE_DIR` does count, because [`state_root`] refuses it and
/// substituting the default would hide that.
pub(crate) fn state_root_overridden() -> bool {
    state_root_overridden_from(
        std::env::var_os(AGENT_VM_STATE_DIR_ENV_NAME).as_deref(),
        std::env::var_os(STATE_ROOT_ENV_NAME).as_deref(),
    )
}

fn state_root_overridden_from(
    agent_vm_state_dir: Option<&OsStr>,
    xdg_state_home: Option<&OsStr>,
) -> bool {
    agent_vm_state_dir.is_some() || xdg_state_home.is_some_and(|dir| Path::new(dir).is_absolute())
}

/// Cache derived only from this binary, never launch state (ADR-0041).
/// Deliberately ignores AGENT_VM_STATE_DIR and XDG_STATE_HOME.
pub fn cache_root() -> Option<PathBuf> {
    cache_root_from(
        std::env::var_os(CACHE_ROOT_ENV_NAME).as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
    .0
}

/// Which variable supplied [`cache_root`]'s path. See [`state_root_source`].
pub(crate) fn cache_root_source() -> RootSource {
    cache_root_from(
        std::env::var_os(CACHE_ROOT_ENV_NAME).as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
    .1
}

fn cache_root_from(
    xdg_cache_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> (Option<PathBuf>, RootSource) {
    if let Some(dir) = xdg_cache_home.filter(|p| Path::new(p).is_absolute()) {
        return (
            Some(PathBuf::from(dir).join("agent-vm")),
            RootSource::XdgCacheHome,
        );
    }
    (
        home.filter(|p| Path::new(p).is_absolute())
            .map(|p| PathBuf::from(p).join(".cache/agent-vm")),
        RootSource::Home,
    )
}

/// Host environment variables this module reads as agent-vm's own
/// configuration, so no `source: env` credential may name one.
///
/// A launch removes a captured env source from its own environment, so claiming
/// a configuration variable would break the launcher; worse, the diagnostics
/// that read the variable as a path (`doctor`'s state and cache sections) would
/// print the credential's value. Two rules cover that, and neither covers the
/// other's half: this list makes an *accepted* configuration refuse the name
/// (#163), and `doctor` names [`RootSource::variable`] instead of printing a path
/// whose *actual* source is one of these while `credentials.yaml` is unusable
/// (#353) — the only state in which a claim can exist, because the parser refuses
/// these names. A path none of `AGENT_VM_STATE_DIR`, `XDG_STATE_HOME` or
/// `XDG_CACHE_HOME` supplied is printed as before, which is what keeps a
/// `$HOME`-derived row byte-identical on an unusable file. One exception is
/// documented with the report: `doctor --reset-msb-db` names the db it moves,
/// because withholding it would make the recovery command useless.
///
/// Kept here, next to the readers, as one list on purpose: a new `var_os` read
/// added to this module must be added here too, or it silently reopens the
/// hole. This constant, [`STATE_ROOT_ENV_NAME`]/[`CACHE_ROOT_ENV_NAME`] (the
/// names the readers themselves use) and [`is_launcher_config_env`] are that
/// single source of truth for credential parsing and for the reports that must
/// name the variable a withheld path derives from. `AGENT_VM_STATE_DIR` is read
/// as one of those paths but is not repeated here: the `AGENT_VM_` prefix that
/// [`is_launcher_config_env`] also matches already covers it.
pub(crate) const LAUNCHER_CONFIG_ENV_NAMES: &[&str] = &[STATE_ROOT_ENV_NAME, CACHE_ROOT_ENV_NAME];

/// Whether `name` is one of the host variables agent-vm itself reads as
/// configuration ([`LAUNCHER_CONFIG_ENV_NAMES`], or the `AGENT_VM_` prefix).
pub(crate) fn is_launcher_config_env(name: &str) -> bool {
    name.starts_with("AGENT_VM_") || LAUNCHER_CONFIG_ENV_NAMES.contains(&name)
}

/// Reads a regular host credential file without allowing a FIFO or oversized
/// file to consume a launcher or validated interception request.
pub(crate) fn read_bounded_regular_file(path: &Path, max: u64) -> Result<Vec<u8>> {
    read_regular_fd(open_following_read(path)?, max, path)
}

/// The opening half of a following credential read, shared so the wiping reader
/// cannot drift from the plain one on flags or on the `opening …` message.
pub(crate) fn open_following_read(path: &Path) -> Result<OwnedFd> {
    rfs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}", path_in_line(path)))
}

/// The `(device, inode)` pair an open descriptor's `fstat` reported.
///
/// Two reads of one file agree on it whatever spelling, symlink or hard link
/// reached it, so it is how `config::load` recognises a source that is really the
/// project config (ADR-0076 R4.2) without canonicalizing a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

/// Ownership and mode facts read off an **opened descriptor** — never a second
/// path lookup, which could observe a different file than the bytes did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostFileFacts {
    pub(crate) uid: u32,
    /// Raw `st_mode`, including the file-type bits.
    ///
    /// Typed as the platform's own raw mode (`u16` on macOS, `u32` on Linux),
    /// which is also what [`FileType::from_raw_mode`] takes, so the value
    /// crosses from `stat` without a conversion that `clippy` rejects as
    /// redundant on the platform where it is already the wider type.
    pub(crate) mode: RawMode,
    pub(crate) size: u64,
    pub(crate) nlink: u64,
    /// The descriptor's own device and inode, for identity comparisons.
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

impl HostFileFacts {
    pub(crate) fn identity(&self) -> FileIdentity {
        FileIdentity {
            dev: self.dev,
            ino: self.ino,
        }
    }
}

/// [`read_bounded_regular_file`] with `O_NOFOLLOW`, returning the descriptor's
/// own ownership/mode facts alongside the bytes.
///
/// The credential *authorization* file (`credentials.yaml`, #161) is the caller:
/// a symlink at its final component would let whatever is on the other end
/// decide which origins receive a real value, so `O_NOFOLLOW` refuses it
/// outright (`ELOOP`) instead of stat-then-open, which races.
///
/// This reader and the following reader (`read_regular_fd_checkpointed`) are
/// deliberately separate implementations: their type/size/read checks are
/// duplicate bodies, and they already differ on a negative `st_size` (this one
/// clamps to 0, the other rejects it) and on the test hook — only
/// `read_regular_fd_checkpointed` carries the `after_fstat` seam. Only the
/// differential test
/// `noting_symlink_matches_the_following_reader_on_every_shape` holds them
/// together, so a change to one must be reflected in the other by hand.
pub(crate) fn read_bounded_regular_file_no_follow(
    path: &Path,
    max: u64,
) -> Result<(Vec<u8>, HostFileFacts)> {
    match read_bounded_regular_file_no_follow_checkpointed(path, max, || {})? {
        NoFollowRead::File(bytes, facts) => Ok((bytes, facts)),
        NoFollowRead::Symlink => Err(symlink_refusal(path)),
    }
}

/// How [`read_bounded_regular_file_no_follow_checkpointed`] ended.
///
/// A final symlink is a distinct outcome rather than an error, because a caller
/// that decides *why* it will not use the file (ADR-0065's project allowance
/// record calls a symlink untrusted, never damaged) cannot recover that from an
/// `anyhow` chain.
pub(crate) enum NoFollowRead {
    File(Vec<u8>, HostFileFacts),
    Symlink,
}

/// [`read_bounded_regular_file_no_follow`] with a checkpoint between `open` and
/// the descriptor's own `fstat`.
///
/// The seam exists for one reader-side race: a rename over the path after
/// `open` leaves a valid descriptor whose `nlink` is 0, which is a healthy
/// replacement and not distrust (ADR-0065 AC7). A test needs the replacement to
/// happen at exactly that moment; production passes a no-op, so there is still
/// one read path.
pub(crate) fn read_bounded_regular_file_no_follow_checkpointed(
    path: &Path,
    max: u64,
    after_open: impl FnOnce(),
) -> Result<NoFollowRead> {
    match open_regular_no_follow_checkpointed(path, after_open)? {
        Some(file) => {
            let facts = file.facts();
            file.read_bounded(max)
                .map(|bytes| NoFollowRead::File(bytes, facts))
        }
        None => Ok(NoFollowRead::Symlink),
    }
}

/// An opened regular file with the descriptor's own facts, *before* any size
/// policy is applied.
///
/// The project allowance reader must decide trust and version before it can
/// decide size: an oversized file that is also group-writable is a write by
/// someone else, not damage, and an oversized file a later release wrote is
/// `Newer`, not damage (ADR-0065 AC4). A reader that conflated the three could
/// only tell them apart by opening the file, which is what this type is for.
///
/// The bytes are read with `pread`, so the descriptor is measured once and the
/// version probe and the body come from the same file even if the name is
/// replaced underneath.
/// Why a bounded read did not return the whole file.
#[derive(Debug)]
pub(crate) enum ReadBoundedError {
    /// `fstat` saw a size, or the streaming read reached, more than the bound.
    TooLarge,
    Io(anyhow::Error),
}

#[derive(Debug)]
pub(crate) struct OpenedRegularFile {
    file: fs::File,
    path: PathBuf,
    facts: HostFileFacts,
}

impl OpenedRegularFile {
    pub(crate) fn facts(&self) -> HostFileFacts {
        self.facts
    }

    /// The size of **this** descriptor now, for a reader that must notice the file
    /// changing under it.
    ///
    /// [`Self::facts`] is what the descriptor measured when it was opened; a file
    /// that grew or shrank afterwards keeps the same identity and the same
    /// descriptor, so only a fresh `fstat` of the descriptor already held can see
    /// it. `None` means the descriptor could not be measured, which a reader must
    /// treat as a refusal rather than as an unchanged size.
    pub(crate) fn size_now(&self) -> Option<u64> {
        rfs::fstat(&self.file)
            .ok()
            .map(|stat| stat.st_size.max(0) as u64)
    }

    pub(crate) fn identity(&self) -> FileIdentity {
        self.facts.identity()
    }

    /// Up to `limit` bytes from the start, with no size policy: a truncated
    /// prefix is a legitimate answer, because reading it is how the version is
    /// established for a file too large to read whole.
    pub(crate) fn prefix(&self, limit: usize) -> Result<Vec<u8>> {
        use std::os::unix::fs::FileExt as _;
        let want = limit.min(usize::try_from(self.facts.size).unwrap_or(usize::MAX));
        let mut buffer = vec![0u8; want];
        let mut read = 0;
        while read < want {
            match self.file.read_at(&mut buffer[read..], read as u64) {
                Ok(0) => break,
                Ok(count) => read += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(anyhow!(error))
                        .with_context(|| format!("reading {}", path_in_line(&self.path)));
                }
            }
        }
        buffer.truncate(read);
        Ok(buffer)
    }

    /// The whole file, refusing one larger than `max`.
    pub(crate) fn read_bounded(self, max: u64) -> Result<Vec<u8>> {
        let display = path_in_line(&self.path).to_string();
        self.read_bounded_classified(max)
            .map_err(|error| match error {
                ReadBoundedError::TooLarge => anyhow!("{display} exceeds its size limit"),
                ReadBoundedError::Io(error) => error,
            })
    }

    /// [`Self::read_bounded`] with the too-large outcome as its own variant.
    ///
    /// A caller that classifies a read (`config_pins::store` reports a file that
    /// grew past its bound as damage, not as an unreadable file) cannot recover
    /// that distinction from an `anyhow` chain, and must not re-measure the
    /// descriptor to guess it.
    pub(crate) fn read_bounded_classified(
        self,
        max: u64,
    ) -> std::result::Result<Vec<u8>, ReadBoundedError> {
        self.read_bounded_measured(max).map(|(data, _)| data)
    }

    /// [`Self::read_bounded_classified`] plus the descriptor's own size **after** the
    /// read.
    ///
    /// The project config writer compares three numbers — the size measured when the
    /// descriptor was opened, the number of bytes the read returned, and this one —
    /// so a file that grew by less than the reader's ceiling is a change rather than
    /// an accepted read. `None` means the descriptor could no longer be measured,
    /// which is a refusal and not "unchanged".
    pub(crate) fn read_bounded_measured(
        self,
        max: u64,
    ) -> std::result::Result<(Vec<u8>, Option<u64>), ReadBoundedError> {
        let display = path_in_line(&self.path);
        if self.facts.size > max {
            return Err(ReadBoundedError::TooLarge);
        }
        let mut data = Vec::with_capacity(usize::try_from(self.facts.size).unwrap_or(0));
        (&self.file)
            .take(max + 1)
            .read_to_end(&mut data)
            .with_context(|| format!("reading {display}"))
            .map_err(ReadBoundedError::Io)?;
        if data.len() as u64 > max {
            return Err(ReadBoundedError::TooLarge);
        }
        Ok((data, self.size_now()))
    }

    /// The bytes plus the descriptor's own facts, as one [`VerifiedRead`].
    ///
    /// The readings that must measure *before* deciding take this shape: the
    /// already-open no-follow descriptor supplies both, so there is no second
    /// path lookup that could observe a different file than the bytes came from.
    pub(crate) fn into_verified_read(self, max: u64) -> Result<VerifiedRead> {
        let path = self.path.clone();
        let final_component = FinalComponent::Regular(self.facts);
        let identity = self.facts.identity();
        let bytes = self.read_bounded(max)?;
        Ok(VerifiedRead {
            path,
            bytes,
            final_component,
            identity,
        })
    }
}

/// [`open_regular_no_follow_checkpointed`]'s success is `None` for a final
/// symlink, which the caller classifies (ADR-0065: untrusted, never damaged).
pub(crate) fn open_regular_no_follow_checkpointed(
    path: &Path,
    after_open: impl FnOnce(),
) -> Result<Option<OpenedRegularFile>> {
    match open_no_follow(path)? {
        NoFollowOpen::File(fd) => {
            after_open();
            opened_regular_from_descriptor(fd, path).map(Some)
        }
        NoFollowOpen::Symlink => Ok(None),
    }
}

/// [`open_regular_no_follow_checkpointed`] relative to an already-verified directory
/// descriptor: the same flags, the same `ELOOP` → `None`, the same error contexts.
pub(crate) fn open_regular_no_follow_at_checkpointed(
    dir_fd: &OwnedFd,
    name: &OsStr,
    path: &Path,
    after_open: impl FnOnce(),
) -> Result<Option<OpenedRegularFile>> {
    match rfs::openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            after_open();
            opened_regular_from_descriptor(fd, path).map(Some)
        }
        Err(Errno::LOOP) => Ok(None),
        Err(error) => Err(anyhow!(error).context(format!("opening {}", path_in_line(path)))),
    }
}

/// How [`open_regular_no_follow_at_classified_checkpointed`] ended.
///
/// The classifications are values rather than errors because the pin store
/// renders each one differently (`ThroughSymlink` is distrust, `NotAFile` is
/// damage, `NotFound` is a retry) and cannot recover that from an `anyhow`
/// chain.
#[cfg_attr(not(test), allow(dead_code))] // Phase 4's pin store reader
pub(crate) enum OpenNoFollowOutcome {
    File(OpenedRegularFile),
    Symlink,
    NotRegular(FileType),
    NotFound,
}

/// Open one name inside an already-verified directory descriptor, no-follow and
/// non-blocking, classifying every outcome a store reader distinguishes.
///
/// `before_open` runs immediately before the `openat`, `after_open` immediately
/// after it: two distinct seams because a test must be able to inject both an
/// open-time transition to a symlink/non-regular entry and a post-open unlink or
/// rename.
#[cfg_attr(not(test), allow(dead_code))] // Phase 4's pin store reader
pub(crate) fn open_regular_no_follow_at_classified_checkpointed(
    dir_fd: &OwnedFd,
    name: &OsStr,
    path: &Path,
    before_open: impl FnOnce(),
    after_open: impl FnOnce(),
) -> Result<OpenNoFollowOutcome> {
    before_open();
    let fd = match rfs::openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Ok(OpenNoFollowOutcome::Symlink),
        Err(Errno::NOENT) => return Ok(OpenNoFollowOutcome::NotFound),
        Err(error) => {
            return Err(anyhow!(error)).with_context(|| format!("opening {}", path_in_line(path)));
        }
    };
    after_open();
    let display = path_in_line(path);
    let stat = rfs::fstat(&fd)
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("stating {display}"))?;
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if file_type != FileType::RegularFile {
        return Ok(OpenNoFollowOutcome::NotRegular(file_type));
    }
    opened_regular_from_descriptor(fd, path).map(OpenNoFollowOutcome::File)
}

/// An [`OpenedRegularFile`] for a descriptor the caller opened itself with
/// `openat(O_NOFOLLOW)`, measured by `fstat` on that very descriptor.
///
/// `path` is the spelling the caller is reporting; the facts come from the
/// descriptor, so a path swapped between the open and the measurement cannot
/// change what the facts describe (ADR-0076 R2.2).
pub(crate) fn opened_regular_from_descriptor(
    fd: OwnedFd,
    path: &Path,
) -> Result<OpenedRegularFile> {
    let display = path_in_line(path);
    let facts = descriptor_facts(&fd, &display)?;
    Ok(OpenedRegularFile {
        file: fs::File::from(fd),
        path: path.to_path_buf(),
        facts,
    })
}

/// `fstat` of an already-open **directory** descriptor: `(dev, ino)`, uid and mode.
///
/// Used by the ADR-0076 whole-route walk, which must judge each component from the
/// descriptor it opened rather than from a second path lookup.
pub(crate) struct OpenedDirFacts {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) uid: u32,
    pub(crate) mode: u32,
}

impl OpenedDirFacts {
    pub(crate) fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

/// `fstat` of a directory descriptor, refusing anything that is not a directory.
pub(crate) fn opened_dir_facts(
    fd: &OwnedFd,
    display: &impl std::fmt::Display,
) -> Result<OpenedDirFacts> {
    let stat = rfs::fstat(fd)
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("stating {display}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(anyhow!("{display} is not a directory"));
    }
    Ok(OpenedDirFacts {
        #[allow(clippy::useless_conversion)]
        dev: u64::try_from(stat.st_dev).unwrap_or(0),
        ino: stat.st_ino,
        uid: stat.st_uid,
        mode: crate::config_authority::raw_mode_u32(stat.st_mode),
    })
}

fn symlink_refusal(path: &Path) -> anyhow::Error {
    anyhow!(
        "{} is a symbolic link; refusing to follow it",
        path_in_line(path)
    )
}

enum NoFollowOpen {
    File(OwnedFd),
    Symlink,
}

fn open_no_follow(path: &Path) -> Result<NoFollowOpen> {
    match rfs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(NoFollowOpen::File(fd)),
        Err(Errno::LOOP) => Ok(NoFollowOpen::Symlink),
        Err(error) => Err(anyhow!(error).context(format!("opening {}", path_in_line(path)))),
    }
}

/// The descriptor's own facts, refusing anything that is not a regular file.
fn descriptor_facts(fd: &OwnedFd, display: &impl std::fmt::Display) -> Result<HostFileFacts> {
    let stat = rfs::fstat(fd)
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("stating {display}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(anyhow!("{display} is not a regular file"));
    }
    Ok(HostFileFacts {
        uid: stat.st_uid,
        mode: stat.st_mode,
        size: stat.st_size.max(0) as u64,
        // nlink_t is u16 on macOS, u32 on Linux aarch64, u64 on Linux x86_64.
        #[allow(clippy::useless_conversion)]
        nlink: u64::from(stat.st_nlink),
        #[allow(clippy::useless_conversion)]
        dev: u64::try_from(stat.st_dev).unwrap_or(0),
        ino: stat.st_ino,
    })
}

fn read_regular_no_follow_fd(
    fd: OwnedFd,
    path: &Path,
    max: u64,
) -> Result<(Vec<u8>, HostFileFacts)> {
    let display = path_in_line(path);
    let facts = descriptor_facts(&fd, &display)?;
    if facts.size > max {
        return Err(anyhow!("{display} exceeds its size limit"));
    }
    let mut data = Vec::with_capacity(facts.size as usize);
    fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("reading {display}"))?;
    if data.len() as u64 > max {
        return Err(anyhow!("{display} exceeds its size limit"));
    }
    Ok((data, facts))
}

/// [`read_bounded_regular_file_no_follow`] where only `ENOENT` is "absent".
///
/// Cache receipts are optional but must never be reached through a symlink or an
/// unbounded read: an absent file is `Ok(None)`, and every other failure —
/// including `ELOOP`, a non-regular entry and an oversized file — is an error.
pub(crate) fn read_optional_bounded_regular_file_no_follow(
    path: &Path,
    max: u64,
) -> Result<Option<Vec<u8>>> {
    match rfs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => read_regular_no_follow_fd(fd, path, max).map(|(bytes, _)| Some(bytes)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(anyhow!(error).context(format!("opening {}", path_in_line(path)))),
    }
}

/// No descriptor facts vouch for bytes reached through a final symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalComponent {
    Regular(HostFileFacts),
    Symlink,
}

/// A coherent bounded read, not authority: symlink bytes carry no descriptor facts.
/// Parent lookup remains path-based; the supplied path spelling is preserved.
#[derive(Debug)]
pub(crate) struct VerifiedRead {
    path: PathBuf,
    bytes: Vec<u8>,
    final_component: FinalComponent,
    /// The opened descriptor's `(dev, ino)`, taken by `fstat` on the same
    /// descriptor the bytes came from — including when the read followed a final
    /// symlink. Never a second path lookup.
    identity: FileIdentity,
}

impl VerifiedRead {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn final_component(&self) -> &FinalComponent {
        &self.final_component
    }
    pub(crate) fn identity(&self) -> FileIdentity {
        self.identity
    }
}

#[cfg_attr(not(test), allow(dead_code))] // retained for the read-path tests
pub(crate) fn read_bounded_regular_file_noting_symlink(
    path: &Path,
    max: u64,
) -> Result<VerifiedRead> {
    read_bounded_regular_file_noting_symlink_checkpointed(path, max, || {})
}

/// [`read_bounded_regular_file_noting_symlink`] for a caller that has already
/// established the final component *is* a symlink and has decided to follow it:
/// the target is read with a bounded regular read and carries no descriptor facts.
///
/// Separated from the sniffing reader so a caller whose decision depends on the
/// final component (ADR-0040's user tier, ADR-0074's `:trust` source) states that
/// decision instead of letting a reader re-observe it.
pub(crate) fn read_bounded_symlink_target(path: &Path, max: u64) -> Result<VerifiedRead> {
    read_bounded_regular_file_with_identity(path, max).map(|(bytes, identity)| VerifiedRead {
        path: path.to_path_buf(),
        bytes,
        final_component: FinalComponent::Symlink,
        identity,
    })
}

/// [`read_bounded_regular_file`] that also reports the opened descriptor's
/// identity, so a caller can compare the file a spelling reached with another
/// open descriptor. The `fstat` happens between `open` and the read, on the same
/// descriptor the bytes come from.
fn read_bounded_regular_file_with_identity(
    path: &Path,
    max: u64,
) -> Result<(Vec<u8>, FileIdentity)> {
    let fd = rfs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}", path_in_line(path)))?;
    let stat = rfs::fstat(&fd)
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("stating {}", path_in_line(path)))?;
    let identity = FileIdentity {
        #[allow(clippy::useless_conversion)]
        dev: u64::try_from(stat.st_dev).unwrap_or(0),
        ino: stat.st_ino,
    };
    read_regular_fd(fd, max, path).map(|bytes| (bytes, identity))
}

// The checkpoint tests replacement without introducing a second production read path.
#[cfg_attr(not(test), allow(dead_code))]
fn read_bounded_regular_file_noting_symlink_checkpointed(
    path: &Path,
    max: u64,
    after_open: impl FnOnce(),
) -> Result<VerifiedRead> {
    match open_no_follow(path)? {
        NoFollowOpen::File(fd) => {
            after_open();
            read_regular_no_follow_fd(fd, path, max).map(|(bytes, facts)| VerifiedRead {
                path: path.to_path_buf(),
                bytes,
                final_component: FinalComponent::Regular(facts),
                identity: facts.identity(),
            })
        }
        NoFollowOpen::Symlink => {
            read_bounded_regular_file_with_identity(path, max).map(|(bytes, identity)| {
                VerifiedRead {
                    path: path.to_path_buf(),
                    bytes,
                    final_component: FinalComponent::Symlink,
                    identity,
                }
            })
        }
    }
}

/// euid is the identity the kernel checked when it opened the file.
/// The identity a path currently names, following nothing: the caller decides
/// whether a symlink is acceptable. Read-only.
pub(crate) fn identity_of_path(path: &Path) -> Result<FileIdentity> {
    let metadata = fs::metadata(path)?;
    use std::os::unix::fs::MetadataExt as _;
    Ok(FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

/// The identity of an already-open file handle.
pub(crate) fn identity_of_file(file: &fs::File) -> Result<FileIdentity> {
    let metadata = file.metadata()?;
    use std::os::unix::fs::MetadataExt as _;
    Ok(FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

/// `fstat` facts of any already-open descriptor, without the regular-file
/// precondition: the staging consumers classify type, owner and size themselves.
pub(crate) fn fd_facts(fd: &OwnedFd, display: &impl std::fmt::Display) -> Result<HostFileFacts> {
    let stat = rfs::fstat(fd)
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("stating {display}"))?;
    Ok(HostFileFacts {
        uid: stat.st_uid,
        mode: stat.st_mode,
        size: stat.st_size.max(0) as u64,
        #[allow(clippy::useless_conversion)]
        nlink: u64::from(stat.st_nlink),
        #[allow(clippy::cast_sign_loss)]
        dev: stat.st_dev as u64,
        #[allow(clippy::cast_sign_loss)]
        ino: stat.st_ino as u64,
    })
}

pub(crate) fn current_euid() -> u32 {
    // SAFETY: geteuid is an argument-free libc call with no preconditions.
    unsafe { libc::geteuid() }
}

/// Writes trusted-host files atomically. The initial parent open intentionally
/// follows trusted-host symlinks; guest-relative no-follow rules belong to
/// `GuestStateDir` only.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent", path_in_line(path)))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path_in_line(path)))?;
    let parent_fd = rfs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening parent {}", path_in_line(parent)))?;
    atomic_write_at(&parent_fd, name, data, mode, path)
}

/// Take a blocking exclusive `flock(2)` on `file`, looping on `EINTR` (a signal
/// during the wait) and with no timeout: a peer that truly hangs inside the
/// locked section is a bug to surface as a stuck command, not to bypass.
///
/// The lock is released when the caller drops `file` (the fd closes) or by the
/// kernel on process death, so a crashed process cannot wedge the resource.
/// Callers whose holder may wait outside agent-vm (the secret inventory lock,
/// #291) use [`flock_exclusive_within`] instead. `secrets::ProjectLock` keeps
/// its blocking copy and `oauth_refresh::RefreshLock` its polling one;
/// migrating them is a deliberate follow-up.
pub fn flock_exclusive(file: &std::fs::File) -> Result<()> {
    loop {
        match rustix::fs::flock(file, rustix::fs::FlockOperation::LockExclusive) {
            Ok(()) => return Ok(()),
            Err(Errno::INTR) => continue,
            Err(error) => {
                return Err(anyhow!(error)).context("flock(LOCK_EX) failed");
            }
        }
    }
}

/// The first and the longest pause between attempts in [`flock_exclusive_within`].
/// The cap bounds the requested pause, not scheduler delay or acquisition
/// latency. Doubling avoids starting with the full cap for a short critical
/// section; polling still has no fairness guarantee.
const FLOCK_POLL_FIRST: Duration = Duration::from_millis(1);
const FLOCK_POLL_MAX: Duration = Duration::from_millis(50);

/// How a bounded `flock` wait ended. `TimedOut` means a contended attempt at
/// or after the deadline; it does not identify a holder or establish that the
/// lock was continuously held. Only the caller knows how to render it.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlockWait {
    Acquired,
    TimedOut,
}

/// The `flock(2)` mode a caller wants. Shared locks coexist; at most one
/// exclusive lock is held at a time. A held shared lock is never upgraded in
/// place — that would deadlock two upgraders — so callers release and retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlockMode {
    Shared,
    Exclusive,
}

impl FlockMode {
    fn operation(self) -> rustix::fs::FlockOperation {
        match self {
            Self::Shared => rustix::fs::FlockOperation::NonBlockingLockShared,
            Self::Exclusive => rustix::fs::FlockOperation::NonBlockingLockExclusive,
        }
    }
}

/// One non-blocking `flock` attempt in `mode`.
///
/// `Contended` means the attempt was refused with `WOULDBLOCK`; an interrupted
/// attempt is reported as its own error rather than as contention, because only
/// `WOULDBLOCK` proves another holder exists.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlockAttempt {
    Acquired,
    Contended,
}

/// Open a stable coordination lock file: create-if-missing, no truncation, no
/// final-component symlink, close-on-exec, mode 0600.
///
/// The inode must stay stable (never unlinked or truncated): a lock file that a
/// peer recreates is a different inode, so two holders would not contend at all.
pub(crate) fn open_lock_file(path: &Path) -> Result<std::fs::File> {
    let fd = rfs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|error| anyhow!(error))
    .context("opening a coordination lock file")?;
    let stat = rfs::fstat(&fd)
        .map_err(|error| anyhow!(error))
        .context("stating a coordination lock file")?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(anyhow!("the coordination lock path is not a regular file"));
    }
    Ok(std::fs::File::from(fd))
}

/// An opened coordination lock whose descriptor facts were verified.
#[cfg_attr(not(test), allow(dead_code))] // Phase 4's pin store writer
#[derive(Debug)]
pub(crate) struct OpenedLock {
    pub(crate) file: std::fs::File,
    pub(crate) identity: FileIdentity,
}

/// Verify a lock descriptor's own facts: a regular file this user owns, no
/// group/other write bit, and exactly one name.
///
/// Checked by `fstat` on the descriptor the lock is taken on, not by a second
/// path lookup: a name swapped after the open must not be able to make the
/// verified facts describe a different inode than the one being locked.
#[cfg_attr(not(test), allow(dead_code))] // Phase 4's pin store writer
fn verified_lock(fd: OwnedFd, euid: u32, display: &Path) -> Result<OpenedLock> {
    let name = path_in_line(display);
    let stat = rfs::fstat(&fd)
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("stating {name}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(anyhow!("{name} is not a regular file"));
    }
    if stat.st_uid != euid {
        return Err(anyhow!("{name} is owned by another user"));
    }
    if crate::config_authority::raw_mode_u32(stat.st_mode) & 0o022 != 0 {
        return Err(anyhow!("{name} is group- or other-writable"));
    }
    // nlink_t is u16 on macOS, u32 on Linux aarch64, u64 on Linux x86_64.
    #[allow(clippy::useless_conversion)]
    let nlink = u64::from(stat.st_nlink);
    if nlink != 1 {
        return Err(anyhow!("{name} has {nlink} hard links"));
    }
    let identity = FileIdentity {
        #[allow(clippy::useless_conversion)]
        dev: u64::try_from(stat.st_dev).unwrap_or(0),
        ino: stat.st_ino,
    };
    Ok(OpenedLock {
        file: std::fs::File::from(fd),
        identity,
    })
}

/// Open or create a coordination lock inside an already-verified directory
/// descriptor (`O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, 0600).
///
/// `dir_fd` is the anchor: the lock name is resolved by the kernel relative to
/// the directory that was verified, never re-resolved from a path.
#[cfg_attr(not(test), allow(dead_code))] // Phase 4's pin store writer
pub(crate) fn open_verified_lock_at(
    dir_fd: &OwnedFd,
    name: &OsStr,
    euid: u32,
    display: &Path,
) -> Result<OpenedLock> {
    open_verified_lock_at_with_create_mode(dir_fd, name, euid, display, Mode::RUSR | Mode::WUSR)
}

/// [`open_verified_lock_at`] with a caller-chosen creation mode.
///
/// Production asks for `0600`; the project writer's tests pass a mode a masking
/// umask could have produced, because the process umask cannot be staged inside
/// the test binary without racing parallel tests.
pub(crate) fn open_verified_lock_at_with_create_mode(
    dir_fd: &OwnedFd,
    name: &OsStr,
    euid: u32,
    display: &Path,
    create_mode: Mode,
) -> Result<OpenedLock> {
    // Open first, then create exclusively: a plain `O_CREAT` open raced by a
    // second creator can report `ENOENT` on macOS, and a create that loses the
    // race must never truncate the winner's header. Both paths stay
    // `O_NOFOLLOW`, so a link swapped in is refused rather than followed.
    for _ in 0..8 {
        match rfs::openat(
            dir_fd,
            name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => return verified_lock(fd, euid, display),
            Err(Errno::NOENT) => {}
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| format!("opening {}", path_in_line(display)));
            }
        }
        match rfs::openat(
            dir_fd,
            name,
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            create_mode,
        ) {
            Ok(fd) => {
                // The mode is re-applied here because a masking umask could make
                // the permanent lock unusable for the next process, and this is
                // the one path that knows the entry is ours: a create that loses
                // the race takes the branch above and never chmods a peer's inode.
                rfs::fchmod(&fd, Mode::RUSR | Mode::WUSR)
                    .map_err(|error| anyhow!(error))
                    .with_context(|| format!("chmodding {}", path_in_line(display)))?;
                return verified_lock(fd, euid, display);
            }
            Err(Errno::EXIST) => continue,
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| format!("creating {}", path_in_line(display)));
            }
        }
    }
    Err(anyhow!(
        "a coordination lock at {} kept appearing and disappearing",
        path_in_line(display)
    ))
}

/// Open an existing coordination lock inside `dir_fd` without creating it;
/// `ENOENT` is `Ok(None)`.
#[cfg_attr(not(test), allow(dead_code))] // Phase 4's pin store reader
pub(crate) fn open_verified_lock_if_present_at(
    dir_fd: &OwnedFd,
    name: &OsStr,
    euid: u32,
    display: &Path,
) -> Result<Option<OpenedLock>> {
    match rfs::openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => verified_lock(fd, euid, display).map(Some),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => {
            Err(anyhow!(error)).with_context(|| format!("opening {}", path_in_line(display)))
        }
    }
}

/// Attempt `flock` in `mode` without waiting.
pub(crate) fn try_flock(file: &std::fs::File, mode: FlockMode) -> Result<FlockAttempt> {
    loop {
        match rustix::fs::flock(file, mode.operation()) {
            Ok(()) => return Ok(FlockAttempt::Acquired),
            Err(Errno::WOULDBLOCK) => return Ok(FlockAttempt::Contended),
            // A signal during a non-blocking acquisition attempt is not
            // contention; retry immediately rather than failing the caller.
            Err(Errno::INTR) => continue,
            Err(error) => return Err(anyhow!(error)).context("flock(LOCK_NB) failed"),
        }
    }
}

/// Take an exclusive `flock(2)` on `file`, waiting at most `wait` for a peer to
/// release it.
///
/// Polls `LOCK_EX | LOCK_NB` rather than blocking: a blocking `flock` can only
/// be abandoned by a signal, and a blocking call on a helper thread would take
/// the lock after the caller gave up and keep it with nobody left to release
/// it. The deadline is checked after a contended attempt; when it passed after
/// an attempt that began before it, one final attempt is made without
/// sleeping, so the last attempt is at or after the deadline. A zero `wait` is
/// exactly one attempt. Interrupted attempts also check the deadline;
/// exhaustion on interruption is an I/O error, not evidence of contention.
/// Scheduler/OS delays may overshoot the requested wait; there is no hard
/// real-time guarantee. Release semantics are [`flock_exclusive`]'s.
///
/// `on_contention` observes a still-contended attempt made before the deadline,
/// with the time elapsed since acquisition started (#377). It is a synchronous
/// callback on this thread, repeatable while contention continues, and should
/// be quick; it cannot influence acquisition policy. A notice it emits is
/// valid even if a later attempt acquires the lock: a contention sample does
/// not prove continuous ownership.
pub(crate) fn flock_exclusive_within(
    file: &std::fs::File,
    wait: Duration,
    on_contention: impl FnMut(Duration),
) -> Result<FlockWait> {
    flock_within(file, FlockMode::Exclusive, wait, on_contention)
}

/// [`flock_exclusive_within`] for either [`FlockMode`].
pub(crate) fn flock_within(
    file: &std::fs::File,
    mode: FlockMode,
    wait: Duration,
    on_contention: impl FnMut(Duration),
) -> Result<FlockWait> {
    flock_within_using(
        wait,
        || rustix::fs::flock(file, mode.operation()),
        || {},
        on_contention,
    )
}

/// Internal seam: production supplies the real syscall, a no-op checkpoint and
/// the caller's observer. Tests inject errno sequences, pause after the first
/// contended attempt as the pin gate's *_with_checkpoint helpers do, or
/// record the observer's elapsed samples.
fn flock_within_using(
    wait: Duration,
    mut attempt: impl FnMut() -> std::result::Result<(), Errno>,
    after_first_contention: impl FnOnce(),
    mut on_contention: impl FnMut(Duration),
) -> Result<FlockWait> {
    let started = Instant::now();
    let deadline = started
        .checked_add(wait)
        .ok_or_else(|| anyhow!("the flock wait {wait:?} overflows the clock"))?;
    let mut pause = FLOCK_POLL_FIRST;
    let mut checkpoint = Some(after_first_contention);
    loop {
        // When the attempt began, not when it returned: a slow attempt, the
        // tracing event, or the checkpoint after it can cross the deadline.
        // `TimedOut` must rest on a contended attempt made at or after the
        // deadline, or the promise that a lock free at the deadline is
        // acquired would be false.
        let attempt_started = Instant::now();
        match attempt() {
            Ok(()) => return Ok(FlockWait::Acquired),
            Err(Errno::INTR) => {
                if Instant::now() >= deadline {
                    return Err(anyhow!(Errno::INTR))
                        .context("flock(LOCK_EX | LOCK_NB) interrupted at the wait deadline");
                }
                continue;
            }
            Err(Errno::WOULDBLOCK) => {}
            Err(error) => {
                return Err(anyhow!(error)).context("flock(LOCK_EX | LOCK_NB) failed");
            }
        }
        if let Some(checkpoint) = checkpoint.take() {
            tracing::debug!(
                ?wait,
                "flock contended; polling until released or the wait expires"
            );
            checkpoint();
        }
        // Sampled before the deadline on purpose: a sample taken after it says
        // nothing a wait at or below its own budget could still act on. The
        // argument is elapsed since acquisition started, so a notice can say
        // when the whole wait expires rather than promise extra seconds.
        let observed_at = Instant::now();
        if observed_at < deadline {
            on_contention(observed_at.duration_since(started));
        }
        // Resampled: the checkpoint or the observer may have crossed the
        // deadline, and a stale `deadline - now` would sleep past it.
        let now = Instant::now();
        if now >= deadline {
            if attempt_started >= deadline {
                return Ok(FlockWait::TimedOut);
            }
            // The deadline passed after an attempt that began before it, so
            // that attempt cannot justify `TimedOut`. Make one final attempt
            // now, without sleeping, so the timeout is reported only if that
            // post-deadline attempt is still contended.
            continue;
        }
        std::thread::sleep(pause.min(deadline - now));
        pause = (pause * 2).min(FLOCK_POLL_MAX);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreateOutcome {
    Created,
    AlreadyExists,
}

pub(crate) struct GuestStateDir {
    root: OwnedFd,
    display_root: PathBuf,
}

impl GuestStateDir {
    pub(crate) fn open(root: &Path) -> Result<Self> {
        let fd = rfs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening guest state root {}", path_in_line(root)))?;
        Ok(Self {
            root: fd,
            display_root: root.to_path_buf(),
        })
    }

    /// Like [`Self::open`], but a *missing* state root is `Ok(None)` rather
    /// than an error, so a read-only scanner can treat "no project state yet"
    /// as a normal absent result without matching on a formatted error. Any
    /// other failure — a symlinked, non-directory or unreadable root — still
    /// fails closed with the same no-follow open.
    pub(crate) fn open_if_present(root: &Path) -> Result<Option<Self>> {
        match rfs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(Self {
                root: fd,
                display_root: root.to_path_buf(),
            })),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(anyhow!(error))
                .with_context(|| format!("opening guest state root {}", path_in_line(root))),
        }
    }

    pub(crate) fn read(&self, relative: &Path) -> Result<Option<Vec<u8>>> {
        self.read_with_checkpoints(relative, || {}, || {})
    }

    /// Like [`Self::read`], but returns the descriptor identity alongside the
    /// bytes, so a later content-scoped removal can tell the classified file
    /// from a replacement written after the read.
    pub(crate) fn read_with_identity(
        &self,
        relative: &Path,
    ) -> Result<Option<(Vec<u8>, FileIdentity)>> {
        let parts = validated_components(relative)?;
        let Some((parent, name)) = self.parent_for(&parts, false)? else {
            return Ok(None);
        };
        let fd = match rfs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| self.operation_path("opening", relative));
            }
        };
        let display = self.root_path(relative);
        let facts = fd_facts(&fd, &one_line::path(&display))?;
        let bytes = read_regular_fd_checkpointed(fd, MAX_GUEST_STATE_FILE_BYTES, &display, || {})?;
        Ok(Some((bytes, facts.identity())))
    }

    /// `after_parent_open` fires once the parent directory descriptor is
    /// held (before the final component is opened); `after_final_open`
    /// fires once the final entry has been opened, `fstat`-validated as
    /// a regular file within the size limit, but before its bytes are
    /// read. [`Self::read`] passes no-ops for both; tests use this
    /// directly to prove operations stay anchored to the originally
    /// opened descriptors even if a guest-controlled entry is swapped
    /// out from under the path in between.
    pub(crate) fn read_with_checkpoints(
        &self,
        relative: &Path,
        after_parent_open: impl FnOnce(),
        after_final_open: impl FnOnce(),
    ) -> Result<Option<Vec<u8>>> {
        let parts = validated_components(relative)?;
        let Some((parent, name)) = self.parent_for(&parts, false)? else {
            return Ok(None);
        };
        after_parent_open();
        let fd = match rfs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| self.operation_path("opening", relative));
            }
        };
        read_regular_fd_checkpointed(
            fd,
            MAX_GUEST_STATE_FILE_BYTES,
            &self.root_path(relative),
            after_final_open,
        )
        .map(Some)
    }

    /// Test-only seam mirroring [`Self::read_with_checkpoints`] for the
    /// write path: `after_parent_open` fires once the parent directory
    /// descriptor is held (and any missing directories created), before
    /// the atomic replace of `relative` begins.
    #[cfg(test)]
    pub(crate) fn atomic_write_with_checkpoint(
        &self,
        relative: &Path,
        data: &[u8],
        mode: u32,
        after_parent_open: impl FnOnce(),
    ) -> Result<()> {
        let parts = validated_components(relative)?;
        let (parent, name) = self
            .parent_for(&parts, true)?
            .expect("writer creates missing parent directories");
        after_parent_open();
        atomic_write_at(&parent, name, data, mode, &self.root_path(relative))
    }

    pub(crate) fn create(&self, relative: &Path, data: &[u8], mode: u32) -> Result<CreateOutcome> {
        let parts = validated_components(relative)?;
        let (parent, name) = self
            .parent_for(&parts, true)?
            .expect("writer creates missing parent directories");
        let fd = match rfs::openat(
            &parent,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            unix_mode(mode),
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => return Ok(CreateOutcome::AlreadyExists),
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| self.operation_path("creating", relative));
            }
        };
        let result = write_and_chmod(fd, data, mode, &self.root_path(relative));
        if result.is_err() {
            let _ = rfs::unlinkat(&parent, name, AtFlags::empty());
        }
        result.map(|()| CreateOutcome::Created)
    }

    pub(crate) fn atomic_write(&self, relative: &Path, data: &[u8], mode: u32) -> Result<()> {
        let parts = validated_components(relative)?;
        let (parent, name) = self
            .parent_for(&parts, true)?
            .expect("writer creates missing parent directories");
        atomic_write_at(&parent, name, data, mode, &self.root_path(relative))
    }

    pub(crate) fn remove_file(&self, relative: &Path) -> Result<bool> {
        let parts = validated_components(relative)?;
        let Some((parent, name)) = self.parent_for(&parts, false)? else {
            return Ok(false);
        };
        match rfs::unlinkat(&parent, name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => {
                Err(anyhow!(error)).with_context(|| self.operation_path("removing", relative))
            }
        }
    }

    /// Remove `relative` only when its current entry is still a regular file
    /// with `expected` identity and `expected_bytes`. A recreated path that
    /// reuses the inode or an in-place rewrite (`O_TRUNC`) with different
    /// content is refused; an in-place same-content rewrite still matches, and
    /// a writer racing after the check and before `unlinkat` is also outside
    /// the guarantee. Callers therefore treat removal as best-effort against
    /// concurrent guest writers.
    ///
    /// `after_parent_pinned` fires after the parent descriptor is pinned and
    /// before the identity and content re-check, so a test can deterministically
    /// swap the file between the caller's read and this removal.
    pub(crate) fn remove_file_matching_identity_with_checkpoint(
        &self,
        relative: &Path,
        expected: FileIdentity,
        expected_bytes: &[u8],
        after_parent_pinned: impl FnOnce(),
    ) -> Result<bool> {
        let parts = validated_components(relative)?;
        let Some((parent, name)) = self.parent_for(&parts, false)? else {
            return Ok(false);
        };
        after_parent_pinned();
        let fd = match rfs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(false),
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| self.operation_path("opening", relative));
            }
        };
        let display = self.root_path(relative);
        let facts = fd_facts(&fd, &one_line::path(&display))?;
        if facts.identity() != expected {
            return Ok(false);
        }
        let current =
            read_regular_fd_checkpointed(fd, MAX_GUEST_STATE_FILE_BYTES, &display, || {})?;
        if current != expected_bytes {
            return Ok(false);
        }
        match rfs::unlinkat(&parent, name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => {
                Err(anyhow!(error)).with_context(|| self.operation_path("removing", relative))
            }
        }
    }

    /// Create the directory `relative` and any missing ancestor, refusing a
    /// symlink in any component.
    pub(crate) fn create_dir_all(&self, relative: &Path) -> Result<()> {
        self.walk_dirs(&validated_components(relative)?, true)?;
        Ok(())
    }

    /// Create a symlink at `relative` that stores `target` verbatim. The parent
    /// must exist and the entry must not.
    pub(crate) fn symlink(&self, target: &str, relative: &Path) -> Result<()> {
        let parts = validated_components(relative)?;
        let (parent, name) = self
            .parent_for(&parts, false)?
            .ok_or_else(|| anyhow!("{} has no parent directory", self.display_path(relative)))?;
        rfs::symlinkat(target, &parent, name)
            .map_err(|error| anyhow!(error))
            .with_context(|| {
                format!(
                    "symlinking {} -> {}",
                    self.display_path(relative),
                    one_line::text(target)
                )
            })
    }

    pub(crate) fn remove_empty_dir(&self, relative: &Path) -> Result<bool> {
        let parts = validated_components(relative)?;
        let Some((parent, name)) = self.parent_for(&parts, false)? else {
            return Ok(false);
        };
        match rfs::unlinkat(&parent, name, AtFlags::REMOVEDIR) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(anyhow!(error))
                .with_context(|| self.operation_path("removing directory", relative)),
        }
    }

    /// The type of the entry at `relative` (relative to the opened state
    /// root), without following a symlink in *any* component -- the final
    /// entry is `lstat`ed, and every ancestor is opened `O_NOFOLLOW`. `None`
    /// when the entry is absent; a symlinked ancestor is an error (never
    /// silently resolved through it).
    pub(crate) fn entry_type(&self, relative: &Path) -> Result<Option<EntryType>> {
        let parts = validated_components(relative)?;
        let Some((parent, name)) = self.parent_for(&parts, false)? else {
            return Ok(None);
        };
        match rfs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(EntryType::from_file_type(FileType::from_raw_mode(
                stat.st_mode,
            )))),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => {
                Err(anyhow!(error)).with_context(|| self.operation_path("stating", relative))
            }
        }
    }

    /// Whether the directory at `relative` is empty, opened no-follow. Errors
    /// when it is absent or not a directory, so a caller that has already
    /// confirmed [`EntryType::Directory`] never has to guess.
    pub(crate) fn dir_is_empty(&self, relative: &Path) -> Result<bool> {
        let parts = validated_components(relative)?;
        let (parent, name) = self
            .parent_for(&parts, false)?
            .ok_or_else(|| anyhow!("{} does not exist", self.display_path(relative)))?;
        let fd = rfs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| anyhow!(error))
        .with_context(|| self.operation_path("opening directory", relative))?;
        let mut entries = rfs::Dir::read_from(&fd)
            .map_err(|error| anyhow!(error))
            .with_context(|| self.operation_path("reading directory", relative))?;
        for entry in &mut entries {
            let entry = entry
                .map_err(|error| anyhow!(error))
                .with_context(|| self.operation_path("reading directory", relative))?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// List the direct entries of `relative`, opened no-follow.
    ///
    /// The returned names are bounded and sorted for deterministic callers. A
    /// missing directory is `Ok(None)`. Other failures, including a directory
    /// that exceeds [`MAX_GUEST_STATE_DIRECTORY_ENTRIES`], are errors so a
    /// scanner cannot mistake an incomplete listing for a complete one.
    pub(crate) fn list_dir(&self, relative: &Path) -> Result<Option<Vec<OsString>>> {
        let parts = validated_components(relative)?;
        let Some((parent, name)) = self.parent_for(&parts, false)? else {
            return Ok(None);
        };
        let fd = match rfs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| self.operation_path("opening directory", relative));
            }
        };
        let mut entries = rfs::Dir::read_from(&fd)
            .map_err(|error| anyhow!(error))
            .with_context(|| self.operation_path("reading directory", relative))?;
        let mut names = Vec::new();
        for entry in &mut entries {
            let entry = entry
                .map_err(|error| anyhow!(error))
                .with_context(|| self.operation_path("reading directory", relative))?;
            let name = entry.file_name();
            let bytes = name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if names.len() >= MAX_GUEST_STATE_DIRECTORY_ENTRIES {
                return Err(anyhow!("guest state directory exceeds entry limit"))
                    .with_context(|| self.operation_path("reading directory", relative));
            }
            names.push(OsStr::from_bytes(bytes).to_os_string());
        }
        names.sort();
        Ok(Some(names))
    }

    /// Rename `from` onto `to` within the state root. Both parent directories
    /// are opened `O_NOFOLLOW` (so a symlinked ancestor is refused, and the
    /// rename is performed against the pinned descriptors rather than a
    /// pathname re-resolved after validation).
    pub(crate) fn rename_entry(&self, from: &Path, to: &Path) -> Result<()> {
        self.rename_entry_impl(from, to, || {})
    }

    fn rename_entry_impl(
        &self,
        from: &Path,
        to: &Path,
        after_parents_pinned: impl FnOnce(),
    ) -> Result<()> {
        let from_parts = validated_components(from)?;
        let to_parts = validated_components(to)?;
        let (from_parent, from_name) = self
            .parent_for(&from_parts, false)?
            .ok_or_else(|| anyhow!("{} does not exist", self.display_path(from)))?;
        let (to_parent, to_name) = self
            .parent_for(&to_parts, false)?
            .ok_or_else(|| anyhow!("{} does not exist", self.display_path(to)))?;
        after_parents_pinned();
        rfs::renameat(&from_parent, from_name, &to_parent, to_name)
            .map_err(|error| anyhow!(error))
            .with_context(|| {
                format!(
                    "renaming {} to {}",
                    self.display_path(from),
                    self.display_path(to)
                )
            })
    }

    /// Test-only seam: `after_parents_pinned` fires once both parent
    /// directories are opened (no-follow), immediately before `renameat`.
    /// Tests swap a guest-controlled ancestor in that window to prove the
    /// rename stays anchored to the pinned descriptors.
    #[cfg(test)]
    pub(crate) fn rename_entry_with_checkpoint(
        &self,
        from: &Path,
        to: &Path,
        after_parents_pinned: impl FnOnce(),
    ) -> Result<()> {
        self.rename_entry_impl(from, to, after_parents_pinned)
    }

    fn parent_for<'a>(
        &self,
        parts: &'a [OsString],
        create: bool,
    ) -> Result<Option<(OwnedFd, &'a OsStr)>> {
        let (final_name, ancestors) = parts
            .split_last()
            .expect("validated path has a final component");
        Ok(self
            .walk_dirs(ancestors, create)?
            .map(|parent| (parent, final_name.as_os_str())))
    }

    /// Open the directory `parts` names, one `O_NOFOLLOW` component at a time.
    /// `None` when a component is missing and `create` is false.
    fn walk_dirs(&self, parts: &[OsString], create: bool) -> Result<Option<OwnedFd>> {
        let mut current = rio::dup(&self.root).context("duplicating guest state root")?;
        let mut walked = PathBuf::new();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        for component in parts {
            walked.push(component);
            let mut opened = rfs::openat(&current, component, flags, Mode::empty());
            if create && matches!(opened, Err(Errno::NOENT)) {
                match rfs::mkdirat(&current, component, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => {
                        return Err(anyhow!(error))
                            .with_context(|| self.operation_path("creating directory", &walked));
                    }
                }
                opened = rfs::openat(&current, component, flags, Mode::empty());
            }
            current = match opened {
                Ok(next) => next,
                Err(Errno::NOENT) if !create => return Ok(None),
                Err(error) => {
                    let is_symlink = rfs::statat(&current, component, AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|stat| {
                            FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
                        });
                    let mut error = anyhow!(error);
                    if is_symlink {
                        error = error.context(one_line::text(&format!(
                            "{} is a symlink, and agent-vm does not follow symlinks in guest \
                             state; remove it on the host and re-run",
                            self.display_path(&walked)
                        )));
                    }
                    return Err(error)
                        .with_context(|| self.operation_path("opening directory", &walked));
                }
            };
        }
        Ok(Some(current))
    }

    /// The host-side spelling of `relative`, for a caller that measures the path
    /// itself (the descriptor readers and writers take a `Path`, not a string).
    fn root_path(&self, relative: &Path) -> PathBuf {
        self.display_root.join(relative)
    }

    /// That spelling rendered for a single terminal line.
    fn display_path(&self, relative: &Path) -> Line {
        one_line::path(&self.root_path(relative))
    }

    /// The owned context a `with_context` can carry directly. The prefix is
    /// agent-vm's own text and the path is already a [`Line`], so re-applying the
    /// policy in [`one_line::text`] is an identity on bytes that contain no
    /// control character; it is done so that the whole message — not just its
    /// path — is a `Line` by construction.
    fn operation_path(&self, operation: &str, relative: &Path) -> Line {
        one_line::text(&format!(
            "{operation} guest state {}",
            self.display_path(relative)
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryType {
    Directory,
    RegularFile,
    Symlink,
    Other,
}

impl EntryType {
    fn from_file_type(file_type: FileType) -> Self {
        match file_type {
            FileType::Directory => Self::Directory,
            FileType::RegularFile => Self::RegularFile,
            FileType::Symlink => Self::Symlink,
            _ => Self::Other,
        }
    }
}

fn validated_components(relative: &Path) -> Result<Vec<OsString>> {
    if relative.as_os_str().is_empty() {
        return Err(anyhow!("guest state path is empty"));
    }
    let mut parts = Vec::new();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(anyhow!(
                "guest state path must contain only normal relative components"
            ));
        };
        if name.as_bytes().contains(&0) {
            return Err(anyhow!("guest state path contains NUL"));
        }
        parts.push(name.to_os_string());
    }
    if parts.is_empty() {
        return Err(anyhow!("guest state path is empty"));
    }
    Ok(parts)
}

fn read_regular_fd(fd: OwnedFd, max: u64, path: &Path) -> Result<Vec<u8>> {
    read_regular_fd_checkpointed(fd, max, path, || {})
}

/// A following credential read whose bytes are owned by a wiping buffer (#809).
///
/// Same flags, descriptor checks, caps and diagnostics as
/// [`read_bounded_regular_file`]; the only difference is that the whole
/// `max + 1` window is reserved and initialised **before** the first byte is
/// read. Growth is accepted up to that window, so a file that grew after its
/// `fstat` still reads, and the sentinel decides the cap.
///
/// Not for guest-state paths: their size policy, no-follow variant and plain
/// readers are deliberately unchanged, and a wipe is not their guarantee.
pub(crate) fn read_bounded_secret_file(
    path: &Path,
    max: u64,
) -> Result<crate::secret_bytes::SecretBytes> {
    read_secret_checkpointed(open_following_read(path)?, max, path, || {})
}

fn read_secret_checkpointed(
    fd: OwnedFd,
    max: u64,
    path: &Path,
    after_fstat: impl FnOnce(),
) -> Result<crate::secret_bytes::SecretBytes> {
    let display = path_in_line(path);
    checked_regular_size(&fd, max, &display)?;
    after_fstat();
    // Reserve the requested window, not the `fstat` size: a file that grows
    // between the two is still bounded by the sentinel, and nothing reallocates
    // once the first credential byte is in the buffer.
    let limit = crate::secret_bytes::checked_read_limit(max)
        .with_context(|| format!("reading {display}"))?;
    let mut data = crate::secret_bytes::SecretBytes::try_with_limit(limit)
        .with_context(|| format!("reading {display}"))?;
    fill_secret_file(fs::File::from(fd), &mut data, &display)?;
    Ok(data)
}

fn fill_secret_file(
    mut reader: impl Read,
    data: &mut crate::secret_bytes::SecretBytes,
    display: &PathInLine<'_>,
) -> Result<()> {
    data.read_from(&mut reader)
        .with_context(|| format!("reading {display}"))?;
    if data.is_full() {
        return Err(anyhow!("{display} exceeds its size limit"));
    }
    Ok(())
}

/// `after_fstat` fires after the opened descriptor has been validated
/// (regular file, within `max`) but before its bytes are read — the
/// exact TOCTOU-relevant window a guest-controlled path could try to
/// exploit if these operations were not descriptor-anchored. Only
/// [`GuestStateDir::read_with_checkpoints`] passes a non-trivial
/// closure; every other caller behaves exactly as before.
///
/// The path arrives as a `Path`, not as a rendered `String`: a caller that has
/// only the path can measure it here, where the message is built, and the
/// borrowed [`path_in_line`] renders it through `one_line` instead of
/// `display()`.
fn read_regular_fd_checkpointed(
    fd: OwnedFd,
    max: u64,
    path: &Path,
    after_fstat: impl FnOnce(),
) -> Result<Vec<u8>> {
    let display = path_in_line(path);
    let size = checked_regular_size(&fd, max, &display)?;
    after_fstat();
    let mut data = Vec::with_capacity(size.min(max) as usize);
    let file = fs::File::from(fd);
    file.take(max + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("reading {display}"))?;
    if data.len() as u64 > max {
        return Err(anyhow!("{display} exceeds its size limit"));
    }
    Ok(data)
}

/// Validate an opened descriptor as a regular file within `max`, and report its
/// `st_size`.
///
/// The descriptor, never a second path lookup, is what is checked: a path swapped
/// after the open must not change what these bytes are.
fn checked_regular_size(fd: &OwnedFd, max: u64, display: &PathInLine<'_>) -> Result<u64> {
    let stat = rfs::fstat(fd)
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("stating {display}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(anyhow!("{display} is not a regular file"));
    }
    if stat.st_size < 0 || stat.st_size as u64 > max {
        return Err(anyhow!("{display} exceeds its size limit"));
    }
    Ok(stat.st_size as u64)
}

fn unix_mode(mode: u32) -> Mode {
    Mode::from_raw_mode((mode & 0o7777) as _)
}

fn write_and_chmod(fd: OwnedFd, data: &[u8], mode: u32, path: &Path) -> Result<()> {
    let display = path_in_line(path);
    let mut file = fs::File::from(fd);
    file.write_all(data)
        .with_context(|| format!("writing {display}"))?;
    rfs::fchmod(&file, unix_mode(mode))
        .map_err(|error| anyhow!(error))
        .with_context(|| format!("chmodding {display}"))?;
    file.flush().with_context(|| format!("flushing {display}"))
}

struct TempEntry<'a> {
    parent: BorrowedFd<'a>,
    name: OsString,
    armed: bool,
}

impl Drop for TempEntry<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = rfs::unlinkat(self.parent, &self.name, AtFlags::empty());
        }
    }
}

/// Which step of a replacement failed, as a value rather than a phrase.
///
/// An ordinary-error row asserts the stage its fault was injected at plus the errno
/// the failure carried, so a mutant that moves a failure to another step — or that
/// reports a different errno — is caught without matching the rendered text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteStage {
    Write,
    Chmod,
    Rename,
}

impl WriteStage {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Chmod => "chmod",
            Self::Rename => "rename",
        }
    }
}

/// A failed publication step: its stage plus the `errno` the failure carried.
///
/// Attached to the error the one writer core returns, beneath the step's own
/// context sentence, so the rendered message is unchanged while the structured
/// facts remain reachable through the chain.
#[cfg_attr(not(test), allow(dead_code))] // read by the writer's ordinary-error rows
#[derive(Debug)]
pub(crate) struct StageFailure {
    stage: WriteStage,
    errno: Option<i32>,
    /// The step's own failure, rendered once: `StageFailure` is the outermost error
    /// object, so the rendering it replaces stays in the message a user reads.
    detail: String,
}

#[cfg_attr(not(test), allow(dead_code))] // read by the writer's ordinary-error rows
impl StageFailure {
    pub(crate) fn stage(&self) -> WriteStage {
        self.stage
    }

    /// The raw `errno` of the failure, when the step's error carried one.
    pub(crate) fn errno(&self) -> Option<i32> {
        self.errno
    }
}

impl std::fmt::Display for StageFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the {} step failed: {}",
            self.stage.label(),
            self.detail
        )
    }
}

impl std::error::Error for StageFailure {}

/// [`StageFailure`] for `error`, with the errno taken from whatever the step's own
/// failure carried (an [`std::io::Error`] or a rustix [`Errno`]).
///
/// The stage error is the **object** rather than a `context` layer: anyhow renders a
/// context through a private wrapper, which a caller could not downcast back to the
/// stage it came from.
fn stage_failure(stage: WriteStage, error: anyhow::Error) -> anyhow::Error {
    let errno = error.chain().find_map(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return io.raw_os_error();
        }
        cause
            .downcast_ref::<Errno>()
            .map(|errno| errno.raw_os_error())
    });
    anyhow::Error::new(StageFailure {
        stage,
        errno,
        detail: format!("{error:#}"),
    })
}

/// The stage a failed replacement stopped at, for a caller's assertions.
#[cfg_attr(not(test), allow(dead_code))] // read by the writer's ordinary-error rows
pub(crate) fn write_stage(error: &anyhow::Error) -> Option<&StageFailure> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<StageFailure>())
}

/// One replacement: where it is published, what bytes, and the spelling a
/// diagnostic prints. A named value rather than five positional arguments, two of
/// which are paths the callee could not tell apart.
struct Replacement<'a> {
    parent: &'a OwnedFd,
    final_name: &'a OsStr,
    data: &'a [u8],
    mode: u32,
    display: &'a Path,
}

fn atomic_write_at(
    parent: &OwnedFd,
    final_name: &OsStr,
    data: &[u8],
    mode: u32,
    path: &Path,
) -> Result<()> {
    atomic_write_with_random(
        Replacement {
            parent,
            final_name,
            data,
            mode,
            display: path,
        },
        random_temp_name,
    )
    .map(|_| ())
}

/// [`atomic_write_at`] with a caller-chosen temporary-name prefix.
///
/// The pin store writes beside `config.toml`; a pin temporary that shared the
/// `.agent-vm-tmp-*` namespace would be indistinguishable from an abandoned
/// config write, and the two stores sweep different prefixes. The algorithm,
/// mode handling and rename are exactly [`atomic_write_at`]'s.
#[cfg_attr(not(test), allow(dead_code))] // Phase 4's pin store writer
pub(crate) fn atomic_write_at_with_prefix(
    parent: &OwnedFd,
    temp_prefix: &str,
    final_name: &OsStr,
    data: &[u8],
    mode: u32,
    path: &Path,
) -> Result<()> {
    atomic_write_with_random(
        Replacement {
            parent,
            final_name,
            data,
            mode,
            display: path,
        },
        || random_temp_name_with_prefix(temp_prefix),
    )
    .map(|_| ())
}

/// [`atomic_write_at_with_prefix`] with a `before_rename` step, run after the
/// temporary is completely written, chmodded and flushed and immediately before
/// the `renameat` that publishes it.
///
/// The project config writer (#737) passes its final store-incarnation check
/// here: the temporary holds the completely written, chmodded and flushed bytes
/// (no power-loss promise — `flush` is not `fsync`) and the destination name is
/// still the one it read under its lock. Returning `Err` leaves the temporary
/// armed, so [`TempEntry`]'s `Drop` unlinks it and the destination keeps its old
/// bytes, identity, mode and mtime.
#[allow(dead_code)] // the identity-returning variant is the one #739 uses
pub(crate) fn atomic_write_at_with_prefix_and_pre_rename(
    parent: &OwnedFd,
    temp_prefix: &str,
    final_name: &OsStr,
    data: &[u8],
    mode: u32,
    path: &Path,
    before_rename: impl FnOnce() -> Result<()>,
) -> Result<()> {
    atomic_write_at_with_prefix_pre_rename_and_identity(
        parent,
        temp_prefix,
        final_name,
        data,
        mode,
        path,
        before_rename,
    )
    .map(|_| ())
}

/// [`atomic_write_at_with_prefix_and_pre_rename`], also reporting the identity
/// the published inode had while it was still the staged `0600` temporary.
///
/// The identity is measured by `fstat` on the temporary's own descriptor, after
/// every byte, the mode and the flush and **before** the rename that publishes
/// it. Measured there it needs no pathname re-open and no fallible step after the
/// commit point, which is what a caller reporting "the revision I published"
/// must have: a name-based re-read after the rename could observe a peer's
/// replacement. `renameat` keeps the inode, so the identity that was staged is
/// the identity that is now live.
#[cfg_attr(not(test), allow(dead_code))] // the #739 `config edit` publication
pub(crate) fn atomic_write_at_with_prefix_pre_rename_and_identity(
    parent: &OwnedFd,
    temp_prefix: &str,
    final_name: &OsStr,
    data: &[u8],
    mode: u32,
    path: &Path,
    before_rename: impl FnOnce() -> Result<()>,
) -> Result<FileIdentity> {
    atomic_write_with_steps(
        Replacement {
            parent,
            final_name,
            data,
            mode,
            display: path,
        },
        || random_temp_name_with_prefix(temp_prefix),
        WriteSteps::production(),
        before_rename,
    )
}

/// The three operations a replacement performs on the exclusively created
/// temporary, each a parameter instead of a direct call.
///
/// A caller that must prove what a *failed* write, chmod or rename leaves behind
/// substitutes one step and runs this same algorithm, so there is one
/// publication path: production and the fault tests cannot drift apart.
struct WriteSteps<W, C, N>
where
    W: FnMut(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
    C: FnMut(&std::fs::File, u32) -> Result<()>,
    N: FnMut(&OwnedFd, &OsStr, &OsStr) -> Result<()>,
{
    write: W,
    chmod: C,
    rename: N,
}

type ProductionWrite = fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>;
type ProductionChmod = fn(&std::fs::File, u32) -> Result<()>;
type ProductionRename = fn(&OwnedFd, &OsStr, &OsStr) -> Result<()>;

impl WriteSteps<ProductionWrite, ProductionChmod, ProductionRename> {
    /// `write_all`, `fchmod` to the requested mode, and the descriptor-relative
    /// `renameat` that publishes the temporary.
    fn production() -> Self {
        Self {
            write: |file, data| std::io::Write::write_all(file, data),
            chmod: |file, mode| rfs::fchmod(file, unix_mode(mode)).map_err(|error| anyhow!(error)),
            rename: |parent, from, to| {
                rfs::renameat(parent, from, parent, to).map_err(|error| anyhow!(error))
            },
        }
    }
}

/// One operation of a replacement injected to fail, so a caller can prove the
/// atomicity and temporary-cleanup invariants of the real algorithm.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteFault {
    /// Writes a real non-empty prefix of the bytes to the temporary, then fails
    /// with `ENOSPC` — the shape a full filesystem produces.
    PartialWriteThenNoSpace,
    /// Writes the whole temporary, then the `0600` chmod fails with `EPERM`.
    ChmodRefused,
    /// Writes and chmods the whole temporary, then the rename fails with `EIO`.
    RenameFailed,
}

/// [`atomic_write_at_with_prefix_and_pre_rename`] with one step failing at a
/// fixed point, for the create-and-update fault rows of a real writer.
#[cfg(test)]
pub(crate) fn atomic_write_at_with_prefix_and_fault(
    parent: &OwnedFd,
    temp_prefix: &str,
    final_name: &OsStr,
    data: &[u8],
    mode: u32,
    path: &Path,
    fault: WriteFault,
) -> Result<FileIdentity> {
    let steps = WriteSteps {
        write: |file: &mut std::fs::File, data: &[u8]| match fault {
            WriteFault::PartialWriteThenNoSpace => {
                std::io::Write::write_all(file, &data[..data.len() / 2])?;
                Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
            }
            _ => std::io::Write::write_all(file, data),
        },
        chmod: |file: &std::fs::File, mode: u32| match fault {
            WriteFault::ChmodRefused => {
                Err(anyhow!(std::io::Error::from_raw_os_error(libc::EPERM)))
            }
            _ => rfs::fchmod(file, unix_mode(mode)).map_err(|error| anyhow!(error)),
        },
        rename: |parent: &OwnedFd, from: &OsStr, to: &OsStr| match fault {
            WriteFault::RenameFailed => Err(anyhow!(std::io::Error::from_raw_os_error(libc::EIO))),
            _ => rfs::renameat(parent, from, parent, to).map_err(|error| anyhow!(error)),
        },
    };
    atomic_write_with_steps(
        Replacement {
            parent,
            final_name,
            data,
            mode,
            display: path,
        },
        || random_temp_name_with_prefix(temp_prefix),
        steps,
        || Ok(()),
    )
}

fn atomic_write_with_random(
    replacement: Replacement<'_>,
    random_name: impl FnMut() -> Result<OsString>,
) -> Result<FileIdentity> {
    atomic_write_with_steps(
        replacement,
        random_name,
        WriteSteps::production(),
        || Ok(()),
    )
}

/// The one replacement algorithm: exclusively create a random temporary inside
/// `parent`, write it, chmod it, flush it, run `before_rename`, and publish it
/// with a descriptor-relative rename.
fn atomic_write_with_steps<W, C, N>(
    replacement: Replacement<'_>,
    mut random_name: impl FnMut() -> Result<OsString>,
    mut steps: WriteSteps<W, C, N>,
    before_rename: impl FnOnce() -> Result<()>,
) -> Result<FileIdentity>
where
    W: FnMut(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
    C: FnMut(&std::fs::File, u32) -> Result<()>,
    N: FnMut(&OwnedFd, &OsStr, &OsStr) -> Result<()>,
{
    let Replacement {
        parent,
        final_name,
        data,
        mode,
        display,
    } = replacement;
    let display = path_in_line(display);
    for _ in 0..ATOMIC_WRITE_RETRIES {
        let temp_name = random_name()?;
        let fd = match rfs::openat(
            parent,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            unix_mode(mode),
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => continue,
            Err(error) => {
                return Err(anyhow!(error))
                    .with_context(|| format!("creating temporary file for {display}"));
            }
        };
        let mut cleanup = TempEntry {
            parent: parent.as_fd(),
            name: temp_name,
            armed: true,
        };
        let mut file = fs::File::from(fd);
        (steps.write)(&mut file, data)
            .map_err(|error| stage_failure(WriteStage::Write, error.into()))
            .with_context(|| format!("writing {display}"))?;
        (steps.chmod)(&file, mode)
            .map_err(|error| stage_failure(WriteStage::Chmod, error))
            .with_context(|| format!("chmodding {display}"))?;
        file.flush()
            .with_context(|| format!("flushing {display}"))?;
        // Measured on the staged descriptor, before the commit point: the caller
        // that reports a published revision gets an identity no later pathname
        // lookup or read can misattribute.
        let staged = rfs::fstat(&file)
            .map_err(|error| anyhow!(error))
            .with_context(|| format!("stating the temporary for {display}"))?;
        let identity = FileIdentity {
            dev: staged.st_dev as u64,
            ino: staged.st_ino as u64,
        };
        before_rename()?;
        (steps.rename)(parent, &cleanup.name, final_name)
            .map_err(|error| stage_failure(WriteStage::Rename, error))
            .with_context(|| format!("replacing {display}"))?;
        cleanup.armed = false;
        return Ok(identity);
    }
    Err(anyhow!("exhausted random temporary names for {display}"))
}

fn random_temp_name() -> Result<OsString> {
    random_temp_name_with_prefix(".agent-vm-tmp-")
}

fn random_temp_name_with_prefix(prefix: &str) -> Result<OsString> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).context("getting random temporary-file name")?;
    let mut name = String::from(prefix);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut name, "{byte:02x}").expect("writing into String cannot fail");
    }
    Ok(name.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_root_prefers_absolute_xdg_cache_home() {
        assert_eq!(
            cache_root_from(Some(OsStr::new("/cache")), Some(OsStr::new("/home/u"))),
            (
                Some(PathBuf::from("/cache/agent-vm")),
                RootSource::XdgCacheHome
            )
        );
    }
    #[test]
    fn cache_root_ignores_empty_or_relative_xdg_cache_home() {
        for xdg in ["", "relative"] {
            assert_eq!(
                cache_root_from(Some(OsStr::new(xdg)), Some(OsStr::new("/home/u"))),
                (
                    Some(PathBuf::from("/home/u/.cache/agent-vm")),
                    RootSource::Home
                )
            );
        }
    }
    #[test]
    fn cache_root_falls_back_to_home_dot_cache() {
        assert_eq!(
            cache_root_from(None, Some(OsStr::new("/home/u"))),
            (
                Some(PathBuf::from("/home/u/.cache/agent-vm")),
                RootSource::Home
            )
        );
    }
    #[test]
    fn cache_root_none_without_usable_home() {
        for home in [None, Some(OsStr::new("")), Some(OsStr::new("relative"))] {
            assert_eq!(
                cache_root_from(None, home),
                (None, RootSource::Home),
                "{home:?}"
            );
        }
    }

    #[test]
    fn state_root_takes_an_absolute_agent_vm_state_dir_verbatim() {
        let (root, ignored, source) = state_root_from(
            Some(OsStr::new("/state")),
            Some(OsStr::new("/xdg")),
            Some(OsStr::new("/home/u")),
        )
        .unwrap();
        assert_eq!(root, Some(PathBuf::from("/state")));
        assert_eq!(source, RootSource::AgentVmStateDir);
        // The override wins outright: the lower sources are never consulted, so
        // there is nothing to ignore and nothing to report.
        assert!(ignored.is_none());
    }

    #[test]
    fn state_root_refuses_an_empty_or_relative_agent_vm_state_dir() {
        for value in ["", "state", "./state", "../state", "sk-ant-api03-CANARY"] {
            let error = state_root_from(
                Some(OsStr::new(value)),
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/home/u")),
            )
            .expect_err("a relative override must not be used");
            let message = format!("{error}");
            assert!(message.contains("AGENT_VM_STATE_DIR"), "{message}");
            assert!(message.contains("not an absolute path"), "{message}");
            assert!(message.contains("unset it"), "no remedy named: {message}");
            // The value is never repeated: it can be a credential (#353), so
            // naming it would disclose the thing this refusal exists for.
            assert!(
                !message.contains(value) || value.is_empty(),
                "the refused value is named: {message}"
            );
            assert!(!message.contains('"'), "a quoted value leaked: {message}");
        }
    }

    #[test]
    fn state_root_prefers_an_absolute_xdg_state_home() {
        let (root, ignored, source) =
            state_root_from(None, Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u"))).unwrap();
        assert_eq!(root, Some(PathBuf::from("/xdg/agent-vm")));
        assert_eq!(source, RootSource::XdgStateHome);
        assert!(ignored.is_none());
    }

    #[test]
    fn state_root_ignores_a_relative_xdg_state_home_and_reports_its_name_only() {
        for value in ["", "xdg-state"] {
            let (root, ignored, source) =
                state_root_from(None, Some(OsStr::new(value)), Some(OsStr::new("/home/u")))
                    .unwrap();
            assert_eq!(root, Some(PathBuf::from("/home/u/.local/state/agent-vm")));
            // The ignored variable is reported by name, and the root it supplied
            // is `$HOME`'s: nothing that a claim could hold reaches a caller.
            assert_eq!(ignored, Some("XDG_STATE_HOME"));
            assert_eq!(source, RootSource::Home);
        }
    }

    #[test]
    fn state_root_uses_the_home_default_and_shares_homes_discipline() {
        let (root, ignored, source) =
            state_root_from(None, None, Some(OsStr::new("/home/u"))).unwrap();
        assert_eq!(root, Some(PathBuf::from("/home/u/.local/state/agent-vm")));
        assert_eq!(source, RootSource::Home);
        assert!(ignored.is_none());
        for home in ["", "home/u"] {
            let error = state_root_from(None, None, Some(OsStr::new(home)))
                .expect_err("an unusable $HOME must not yield a relative root");
            assert!(format!("{error}").contains("$HOME"), "{error}");
        }
    }

    #[test]
    fn state_root_is_none_only_when_home_is_unset() {
        assert_eq!(
            state_root_from(None, None, None).unwrap(),
            (None, None, RootSource::Home)
        );
    }

    /// The variable a report names is the one that supplied the path, so a
    /// `$HOME`-derived row is never withheld and a claimed variable is never
    /// named for a path it did not supply (#353).
    #[test]
    fn the_source_names_the_variable_the_root_came_from() {
        for (agent_vm, xdg, expected) in [
            (Some("/state"), Some("/xdg"), RootSource::AgentVmStateDir),
            (None, Some("/xdg"), RootSource::XdgStateHome),
            (None, Some("xdg"), RootSource::Home),
            (None, Some(""), RootSource::Home),
            (None, None, RootSource::Home),
        ] {
            let (root, _, source) = state_root_from(
                agent_vm.map(OsStr::new),
                xdg.map(OsStr::new),
                Some(OsStr::new("/home/u")),
            )
            .unwrap();
            assert_eq!(source, expected, "agent_vm={agent_vm:?} xdg={xdg:?}");
            assert!(root.is_some(), "agent_vm={agent_vm:?} xdg={xdg:?}");
            // `state_root_overridden_from` is the same rule without the path.
            assert_eq!(
                state_root_overridden_from(agent_vm.map(OsStr::new), xdg.map(OsStr::new)),
                expected != RootSource::Home,
                "agent_vm={agent_vm:?} xdg={xdg:?}"
            );
        }

        // A refused override has no root and no report: `state_root_source`
        // propagates the same error `state_root` gives, so no path is printed
        // under a variable it did not supply.
        assert!(
            state_root_from(
                Some(OsStr::new("state")),
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/home/u")),
            )
            .is_err()
        );
        assert!(state_root_overridden_from(Some(OsStr::new("state")), None));
    }

    #[test]
    fn every_source_names_the_variable_it_read() {
        assert_eq!(RootSource::AgentVmStateDir.variable(), "AGENT_VM_STATE_DIR");
        assert_eq!(RootSource::XdgStateHome.variable(), STATE_ROOT_ENV_NAME);
        assert_eq!(RootSource::XdgCacheHome.variable(), CACHE_ROOT_ENV_NAME);
        assert_eq!(RootSource::Home.variable(), "HOME");
        // Every source but `$HOME` is one credential parsing must refuse.
        for source in [
            RootSource::AgentVmStateDir,
            RootSource::XdgStateHome,
            RootSource::XdgCacheHome,
        ] {
            assert!(is_launcher_config_env(source.variable()), "{source:?}");
        }
        assert!(!is_launcher_config_env(RootSource::Home.variable()));
    }

    /// The invariant #437 exists for: no branch can hand out a relative root.
    #[test]
    fn every_resolved_state_root_is_absolute() {
        for (agent_vm, xdg, home) in [
            (Some("/state"), None, None),
            (None, Some("/xdg"), None),
            (None, None, Some("/home/u")),
        ] {
            let (root, _, _) = state_root_from(
                agent_vm.map(OsStr::new),
                xdg.map(OsStr::new),
                home.map(OsStr::new),
            )
            .unwrap();
            assert!(root.unwrap().is_absolute());
        }
    }

    #[test]
    fn state_root_override_follows_the_same_rules() {
        assert!(state_root_overridden_from(Some(OsStr::new("/state")), None));
        assert!(state_root_overridden_from(Some(OsStr::new("state")), None));
        assert!(state_root_overridden_from(None, Some(OsStr::new("/xdg"))));
        assert!(!state_root_overridden_from(None, Some(OsStr::new("xdg"))));
        assert!(!state_root_overridden_from(None, None));
    }

    use std::fs;

    #[test]
    fn noting_symlink_reports_regular_facts_including_nlink() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        fs::write(&path, b"original").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        for links in [1, 2] {
            if links == 2 {
                fs::hard_link(&path, root.path().join("alias")).unwrap();
            }
            let read = read_bounded_regular_file_noting_symlink(&path, 100).unwrap();
            assert_eq!(read.path(), path);
            let FinalComponent::Regular(facts) = read.final_component() else {
                panic!("regular file")
            };
            assert_eq!(read.bytes(), b"original");
            assert_eq!(facts.nlink, links);
            assert_eq!(facts.uid, current_euid());
            assert_eq!(facts.mode & 0o777, 0o644);
        }
    }

    #[test]
    fn noting_symlink_follows_a_final_symlink_and_tags_it() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        let path = root.path().join("config.toml");
        fs::write(&target, b"dotfile").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let read = read_bounded_regular_file_noting_symlink(&path, 100).unwrap();
        assert_eq!(read.path(), path);
        assert_eq!(read.bytes(), b"dotfile");
        assert_eq!(read.final_component(), &FinalComponent::Symlink);
    }

    #[test]
    fn noting_symlink_matches_the_following_reader_on_every_shape() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("regular"), b"original").unwrap();
        fs::write(root.path().join("large"), vec![0; 101]).unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        std::os::unix::fs::symlink("regular", root.path().join("link")).unwrap();
        std::os::unix::fs::symlink("absent", root.path().join("dangling")).unwrap();
        let fifo = root.path().join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a live, NUL-terminated path; mode is valid.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        for shape in ["regular", "link", "dangling", "fifo", "dir", "large"] {
            let path = root.path().join(shape);
            let old = read_bounded_regular_file(&path, 100);
            let new = read_bounded_regular_file_noting_symlink(&path, 100);
            match (old, new) {
                (Ok(old), Ok(new)) => assert_eq!(old, new.bytes(), "{shape}"),
                (Err(_), Err(_)) => {}
                results => panic!("readers disagree for {shape}: {results:?}"),
            }
        }
    }

    #[test]
    fn noting_symlink_takes_bytes_and_facts_from_the_opened_descriptor() {
        use std::os::unix::fs::PermissionsExt;
        for symlink_replacement in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("config.toml");
            fs::write(&path, b"original").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let read = read_bounded_regular_file_noting_symlink_checkpointed(&path, 100, || {
                fs::rename(&path, root.path().join("moved")).unwrap();
                let replacement = if symlink_replacement {
                    let target = root.path().join("canary");
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                    target
                } else {
                    path.clone()
                };
                fs::write(&replacement, b"replacement!").unwrap();
                fs::set_permissions(&replacement, fs::Permissions::from_mode(0o666)).unwrap();
                fs::hard_link(&replacement, root.path().join("alias")).unwrap();
            })
            .unwrap();
            let FinalComponent::Regular(facts) = read.final_component() else {
                panic!("original descriptor")
            };
            assert_eq!(read.bytes(), b"original");
            assert_eq!(facts.nlink, 1);
            assert_eq!(facts.mode & 0o777, 0o600);
            assert_eq!(facts.size, 8);
            assert_eq!(read.path(), path);
        }
    }

    #[test]
    fn noting_symlink_keeps_distinct_reads_associated() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        for (name, bytes, mode) in [
            ("first", b"one".as_slice(), 0o600),
            ("second", b"two!".as_slice(), 0o644),
        ] {
            let path = root.path().join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let read = read_bounded_regular_file_noting_symlink(&path, 100).unwrap();
            assert_eq!(read.path(), path);
            assert_eq!(read.bytes(), bytes);
            let FinalComponent::Regular(facts) = read.final_component() else {
                panic!("direct read")
            };
            assert_eq!(facts.mode & 0o777, mode as rustix::fs::RawMode);
            assert_eq!(facts.size, bytes.len() as u64);
        }
    }

    const SHORT: Duration = Duration::from_millis(200);
    const SHORT_UPPER: Duration = Duration::from_secs(2);

    fn second_handle(path: &Path) -> fs::File {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    fn within<T: Send + 'static>(
        what: &'static str,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(value) => value,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("{what} was not bounded: no result after 30s")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                panic!("{what} worker disconnected or panicked before returning a result")
            }
        }
    }

    fn assert_short(elapsed: Duration) {
        assert!(
            SHORT <= elapsed && elapsed < SHORT_UPPER,
            "elapsed: {elapsed:?}"
        );
    }

    #[test]
    fn a_held_flock_times_out_after_the_wait() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let a = second_handle(&path);
        rfs::flock(&a, rfs::FlockOperation::NonBlockingLockExclusive).unwrap();
        let b = second_handle(&path);
        let (outcome, elapsed) = within("held flock", move || {
            let started = Instant::now();
            (
                flock_exclusive_within(&b, SHORT, |_| {}).unwrap(),
                started.elapsed(),
            )
        });
        assert_eq!(outcome, FlockWait::TimedOut);
        assert_short(elapsed);
    }

    #[test]
    fn a_flock_released_during_the_wait_is_acquired() {
        use std::sync::mpsc;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let a = second_handle(&path);
        rfs::flock(&a, rfs::FlockOperation::NonBlockingLockExclusive).unwrap();
        let b = second_handle(&path);
        let (contended_tx, contended_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = flock_within_using(
                Duration::from_secs(5),
                || rfs::flock(&b, rfs::FlockOperation::NonBlockingLockExclusive),
                || {
                    contended_tx.send(()).unwrap();
                    proceed_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                },
                |_| {},
            )
            .unwrap();
            let _ = tx.send((outcome, b));
        });
        contended_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        drop(a);
        proceed_tx.send(()).unwrap();
        let (outcome, b) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(outcome, FlockWait::Acquired);
        let c = second_handle(&path);
        assert_eq!(
            rfs::flock(&c, rfs::FlockOperation::NonBlockingLockExclusive),
            Err(Errno::WOULDBLOCK)
        );
        drop(b);
    }

    /// A contention sample taken before the deadline must not justify
    /// `TimedOut`: the holder can release while the first contended attempt is
    /// still the most recent one. The checkpoint holds that attempt open across
    /// the deadline, then the peer releases, and the waiter must make the
    /// promised post-deadline attempt and acquire.
    ///
    /// The peer is a flag the attempt closure consults, not a second descriptor
    /// this test closes. A child forked by any other test inherits every
    /// descriptor the process holds, so it keeps the lock alive for the
    /// microseconds between this process's release and the next attempt —
    /// measured as 9,604 contended fresh locks in 387,538 attempts under a
    /// process-spawning load (#413, #496, #516). The single attempt the contract
    /// promises cannot wait that window out, so asserting on a real release
    /// makes the outcome a coin flip. The lock the waiter takes is still real.
    ///
    /// Finite: every receive has a 30 s deadline, so a wrong fix fails rather
    /// than hangs.
    #[test]
    fn a_release_that_crosses_the_deadline_is_still_acquired() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, mpsc};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let released = Arc::new(AtomicBool::new(false));
        let b = second_handle(&path);
        let gate = Arc::clone(&released);
        let (contended_tx, contended_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = flock_within_using(
                SHORT,
                || {
                    if gate.load(Ordering::SeqCst) {
                        rfs::flock(&b, rfs::FlockOperation::NonBlockingLockExclusive)
                    } else {
                        Err(Errno::WOULDBLOCK)
                    }
                },
                || {
                    contended_tx.send(()).unwrap();
                    // Keep the first contended attempt as the most recent one
                    // while the deadline passes, then let the peer release.
                    proceed_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                },
                |_| {},
            )
            .unwrap();
            let _ = tx.send((outcome, b));
        });
        contended_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        // Cross the deadline with the peer still owning the lock, then release
        // it. A pre-deadline sample cannot report `TimedOut` for a lock free at
        // the deadline.
        std::thread::sleep(SHORT + Duration::from_millis(200));
        released.store(true, Ordering::SeqCst);
        proceed_tx.send(()).unwrap();
        let (outcome, b) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(outcome, FlockWait::Acquired);
        let c = second_handle(&path);
        assert_eq!(
            rfs::flock(&c, rfs::FlockOperation::NonBlockingLockExclusive),
            Err(Errno::WOULDBLOCK)
        );
        drop(b);
    }

    #[test]
    fn a_zero_wait_is_one_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let a = second_handle(&path);
        let a = within("free zero wait", move || {
            assert_eq!(
                flock_exclusive_within(&a, Duration::ZERO, |_| {}).unwrap(),
                FlockWait::Acquired
            );
            a
        });
        let b = second_handle(&path);
        within("held zero wait", move || {
            let started = Instant::now();
            assert_eq!(
                flock_exclusive_within(&b, Duration::ZERO, |_| {}).unwrap(),
                FlockWait::TimedOut
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        });
        drop(a);
    }

    /// A notice is only meaningful for a *contended* attempt inside the wait.
    /// An immediately successful attempt, a hard error, a pure `EINTR`
    /// sequence, and a zero wait have no contention sample to report, so the
    /// observer must stay silent — and the existing outcomes and attempt
    /// counts must be unchanged.
    #[test]
    fn the_contention_observer_is_not_called_without_contention() {
        within("uncontended observer", || {
            let mut calls = 0;
            let outcome =
                flock_within_using(Duration::from_secs(5), || Ok(()), || {}, |_| calls += 1)
                    .unwrap();
            assert_eq!(outcome, FlockWait::Acquired);
            assert_eq!(calls, 0);

            let error = flock_within_using(
                Duration::from_secs(5),
                || Err(Errno::IO),
                || {},
                |_| calls += 1,
            )
            .unwrap_err();
            assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::IO));
            assert_eq!(calls, 0);

            let error =
                flock_within_using(Duration::ZERO, || Err(Errno::INTR), || {}, |_| calls += 1)
                    .unwrap_err();
            assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::INTR));
            assert_eq!(calls, 0);

            // A zero wait is exactly one attempt, and it is already at the
            // deadline, so even a contended attempt reports nothing.
            let mut attempts = 0;
            let outcome = flock_within_using(
                Duration::ZERO,
                || {
                    attempts += 1;
                    Err(Errno::WOULDBLOCK)
                },
                || {},
                |_| calls += 1,
            )
            .unwrap();
            assert_eq!(outcome, FlockWait::TimedOut);
            assert_eq!(attempts, 1);
            assert_eq!(calls, 0);
        });
    }

    /// A valid notice from earlier contention must not turn into a false
    /// timeout: the observer can hold the waiter across the deadline and the
    /// lock can be released meanwhile, so the promised post-deadline attempt
    /// must still acquire. Entry and cleanup share one absolute outer watchdog.
    ///
    /// The peer is a flag the attempt closure consults, not a descriptor this
    /// test closes, for the reason spelled out on
    /// `a_release_that_crosses_the_deadline_is_still_acquired`: a single
    /// post-deadline attempt cannot outlast the fork window that keeps a real
    /// release invisible (#413, #496, #516).
    #[test]
    fn an_observer_that_crosses_the_deadline_still_acquires_a_released_lock() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, mpsc};
        const ACQUISITION_ENTRY_BUDGET: Duration = Duration::from_secs(5);
        const OUTER_WATCHDOG: Duration = Duration::from_secs(30);
        const CHECKPOINT_OVERHEAD: Duration = Duration::from_millis(350);
        let watchdog = Instant::now() + OUTER_WATCHDOG;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let released = Arc::new(AtomicBool::new(false));
        let waiter = second_handle(&path);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        let gate = Arc::clone(&released);
        std::thread::spawn(move || {
            let outcome = flock_within_using(
                ACQUISITION_ENTRY_BUDGET,
                || {
                    if gate.load(Ordering::SeqCst) {
                        rfs::flock(&waiter, rfs::FlockOperation::NonBlockingLockExclusive)
                    } else {
                        Err(Errno::WOULDBLOCK)
                    }
                },
                // Controlled overhead exceeds the former 200 ms entry window;
                // this is not a sleep used to guess another thread's ordering.
                || std::thread::sleep(CHECKPOINT_OVERHEAD),
                |elapsed| {
                    let entered = Instant::now();
                    entered_tx
                        .send((elapsed, entered))
                        .expect("observer entry acknowledgement");
                    resume_rx
                        .recv_timeout(watchdog.saturating_duration_since(Instant::now()))
                        .expect("observer resume gate failed within the outer watchdog");
                },
            )
            .unwrap();
            let _ = tx.send((outcome, waiter));
        });
        // Entry inside the acquisition budget is a precondition: without it the
        // post-callback branch is not exercised and there is nothing to assert.
        let (elapsed, entered) = entered_rx
            .recv_timeout(watchdog.saturating_duration_since(Instant::now()))
            .expect("observer entry precondition failed within the outer watchdog");
        assert!(elapsed >= CHECKPOINT_OVERHEAD);
        assert!(
            elapsed < ACQUISITION_ENTRY_BUDGET,
            "entry was already past the acquisition budget: {elapsed:?}"
        );
        // A full configured wait after recorded entry necessarily crosses the
        // original acquisition deadline, independent of coordinator scheduling.
        let cross_deadline = entered + ACQUISITION_ENTRY_BUDGET;
        assert!(
            cross_deadline < watchdog,
            "deadline crossing exceeds outer watchdog"
        );
        std::thread::sleep(cross_deadline.saturating_duration_since(Instant::now()));
        released.store(true, Ordering::SeqCst);
        resume_tx
            .send(())
            .expect("observer resume gate disconnected");
        let (outcome, waiter) = rx
            .recv_timeout(watchdog.saturating_duration_since(Instant::now()))
            .expect("observer result/cleanup failed within the outer watchdog");
        assert_eq!(outcome, FlockWait::Acquired);
        let c = second_handle(&path);
        assert_eq!(
            rfs::flock(&c, rfs::FlockOperation::NonBlockingLockExclusive),
            Err(Errno::WOULDBLOCK)
        );
        drop(waiter);
    }

    /// The notice threshold is a *contention* age, so a holder released quickly
    /// leaves every sample under it. The release is driven by an observed
    /// sample, not by a sleep that guesses thread order; the threshold is
    /// deliberately far above the release latency, because a stalled sample can
    /// legitimately cross it and that run cannot test silence.
    #[test]
    fn a_quick_release_leaves_every_contention_sample_under_the_notice_threshold() {
        use std::sync::{Arc, Mutex, mpsc};
        const NOTICE_THRESHOLD: Duration = Duration::from_secs(5);
        const OUTER_WATCHDOG: Duration = Duration::from_secs(30);
        let watchdog = Instant::now() + OUTER_WATCHDOG;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let holder = second_handle(&path);
        rfs::flock(&holder, rfs::FlockOperation::NonBlockingLockExclusive).unwrap();
        let waiter = second_handle(&path);
        let samples = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&samples);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = flock_within_using(
                Duration::from_secs(30),
                || rfs::flock(&waiter, rfs::FlockOperation::NonBlockingLockExclusive),
                || {},
                |elapsed| {
                    recorder.lock().unwrap().push(elapsed);
                    let _ = observed_tx.send(());
                },
            )
            .unwrap();
            let _ = tx.send((outcome, waiter));
        });
        observed_rx
            .recv_timeout(watchdog.saturating_duration_since(Instant::now()))
            .expect("quick-release observer entry failed within the outer watchdog");
        drop(holder);
        let (outcome, waiter) = rx
            .recv_timeout(watchdog.saturating_duration_since(Instant::now()))
            .expect("quick-release result/cleanup failed within the outer watchdog");
        assert_eq!(outcome, FlockWait::Acquired);
        let samples = samples.lock().unwrap();
        assert!(!samples.is_empty(), "no contention sample was recorded");
        for sample in samples.iter() {
            assert!(
                *sample < NOTICE_THRESHOLD,
                "timing precondition failed, not a product defect: a contention sample reached \
                 {sample:?} with a {NOTICE_THRESHOLD:?} threshold, so a notice from it would be \
                 legitimate and this run cannot test silence"
            );
        }
        drop(waiter);
    }

    #[test]
    fn interrupted_attempts_obey_the_deadline_without_claiming_contention() {
        within("interrupted then acquired", || {
            let mut attempts = [Err(Errno::INTR), Ok(())].into_iter();
            let mut count = 0;
            let outcome = flock_within_using(
                Duration::from_secs(5),
                || {
                    count += 1;
                    attempts.next().unwrap()
                },
                || {},
                |_| {},
            )
            .unwrap();
            assert_eq!(outcome, FlockWait::Acquired);
            assert_eq!(count, 2);
        });
        for first in [Errno::INTR, Errno::WOULDBLOCK] {
            within("repeating interruption", move || {
                let mut errors = std::iter::once(first).chain(std::iter::repeat(Errno::INTR));
                let started = Instant::now();
                let error =
                    flock_within_using(SHORT, || Err(errors.next().unwrap()), || {}, |_| {})
                        .unwrap_err();
                assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::INTR));
                assert!(format!("{error:#}").contains("interrupted at the wait deadline"));
                assert_short(started.elapsed());
            });
        }
        within("zero interrupted wait", || {
            let mut count = 0;
            let error = flock_within_using(
                Duration::ZERO,
                || {
                    count += 1;
                    Err(Errno::INTR)
                },
                || {},
                |_| {},
            )
            .unwrap_err();
            assert_eq!(count, 1);
            assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::INTR));
            assert!(format!("{error:#}").contains("interrupted at the wait deadline"));
        });
    }

    #[test]
    fn guest_state_dir_rejects_unsafe_relative_paths_before_effects() {
        let root = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        for path in ["", "/absolute", ".", "..", "nested/../file"] {
            assert!(
                guest
                    .atomic_write(Path::new(path), b"secret", 0o600)
                    .is_err()
            );
        }
        assert!(fs::read_dir(root.path()).unwrap().next().is_none());
    }

    #[test]
    fn guest_state_dir_treats_missing_parent_as_missing() {
        let root = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        assert_eq!(guest.read(Path::new("missing/auth.json")).unwrap(), None);
        assert!(!guest.remove_file(Path::new("missing/auth.json")).unwrap());
        assert!(!guest.remove_empty_dir(Path::new("missing/dir")).unwrap());
    }

    #[test]
    fn guest_state_dir_refuses_final_symlink_without_reading_canary() {
        let root = tempfile::tempdir().unwrap();
        let canary = root.path().join("canary");
        fs::write(&canary, b"outside").unwrap();
        std::os::unix::fs::symlink(&canary, root.path().join("auth.json")).unwrap();

        let guest = GuestStateDir::open(root.path()).unwrap();
        assert!(guest.read(Path::new("auth.json")).is_err());
        assert_eq!(fs::read(&canary).unwrap(), b"outside");
    }

    #[test]
    fn guest_state_dir_rejects_parent_links_special_files_and_oversized_files() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("canary"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("parent")).unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        assert!(
            guest
                .atomic_write(Path::new("parent/canary"), b"changed", 0o600)
                .is_err()
        );
        assert_eq!(fs::read(outside.path().join("canary")).unwrap(), b"outside");
        let fifo = root.path().join("fifo");
        assert_eq!(
            unsafe {
                libc::mkfifo(
                    std::ffi::CString::new(fifo.as_os_str().as_bytes())
                        .unwrap()
                        .as_ptr(),
                    0o600,
                )
            },
            0
        );
        assert!(guest.read(Path::new("fifo")).is_err());
        fs::write(
            root.path().join("large"),
            vec![0_u8; MAX_GUEST_STATE_FILE_BYTES as usize + 1],
        )
        .unwrap();
        assert!(guest.read(Path::new("large")).is_err());
    }

    #[test]
    fn host_atomic_write_uses_complete_random_replacements() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("credential");
        atomic_write(&target, b"first", 0o600).unwrap();
        let inode = fs::metadata(&target).unwrap().ino();
        atomic_write(&target, b"second", 0o600).unwrap();
        let metadata = fs::metadata(&target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second");
        assert_ne!(metadata.ino(), inode);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert!(fs::read_dir(root.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".agent-vm-tmp-")
        }));
    }

    #[test]
    fn random_exclusive_temp_retry_never_follows_a_collision_symlink() {
        let root = tempfile::tempdir().unwrap();
        let parent = rfs::open(
            root.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
        let canary = root.path().join("canary");
        fs::write(&canary, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&canary, root.path().join(".agent-vm-tmp-collision")).unwrap();
        let names = std::cell::RefCell::new(vec![
            OsString::from(".agent-vm-tmp-free"),
            OsString::from(".agent-vm-tmp-collision"),
        ]);
        atomic_write_with_random(
            Replacement {
                parent: &parent,
                final_name: OsStr::new("target"),
                data: b"replacement",
                mode: 0o600,
                display: Path::new("target"),
            },
            || Ok(names.borrow_mut().pop().unwrap()),
        )
        .unwrap();
        assert_eq!(fs::read(&canary).unwrap(), b"unchanged");
        assert_eq!(
            fs::read(root.path().join("target")).unwrap(),
            b"replacement"
        );
    }

    #[test]
    fn random_name_exhaustion_leaves_no_temporary_file() {
        let root = tempfile::tempdir().unwrap();
        let parent = rfs::open(
            root.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
        let collision = OsStr::new(".agent-vm-tmp-collision");
        fs::write(root.path().join(collision), b"occupied").unwrap();
        assert!(
            atomic_write_with_random(
                Replacement {
                    parent: &parent,
                    final_name: OsStr::new("target"),
                    data: b"replacement",
                    mode: 0o600,
                    display: Path::new("target"),
                },
                || Ok(collision.to_os_string()),
            )
            .is_err()
        );
        assert_eq!(fs::read(root.path().join(collision)).unwrap(), b"occupied");
        assert!(!root.path().join("target").exists());
    }

    #[test]
    fn read_stays_anchored_to_the_originally_opened_parent_after_it_is_renamed_away() {
        // Regression test for the architecture invariant: "if an
        // attacker swaps or renames a parent after it is opened,
        // operations stay in the directory represented by the held
        // fd." Rename the whole guest-state directory out from under
        // an already-open `GuestStateDir` and replace it with a fresh
        // directory containing a symlink at the same relative name
        // pointing at an external canary — the held root fd must keep
        // resolving inside the original (now unlinked-by-name)
        // directory, never through the new symlink.
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::write(state.join("auth.json"), b"original").unwrap();
        let guest = GuestStateDir::open(&state).unwrap();

        let moved = root.path().join("state-moved-by-attacker");
        fs::rename(&state, &moved).unwrap();
        let canary = root.path().join("canary");
        fs::write(&canary, b"outside").unwrap();
        fs::create_dir(&state).unwrap();
        std::os::unix::fs::symlink(&canary, state.join("auth.json")).unwrap();

        // Read: must still see the original content via the held fd,
        // never the new symlink's target.
        let data = guest.read(Path::new("auth.json")).unwrap().unwrap();
        assert_eq!(data, b"original");
        assert_eq!(fs::read(&canary).unwrap(), b"outside");

        // Write: must replace the entry inside the original directory
        // (now reachable only via the held fd), never through the new
        // symlink at the "current" path.
        guest
            .atomic_write(Path::new("auth.json"), b"replaced", 0o600)
            .unwrap();
        assert_eq!(fs::read(moved.join("auth.json")).unwrap(), b"replaced");
        assert_eq!(
            fs::read(&canary).unwrap(),
            b"outside",
            "write must never follow the attacker's symlink onto the canary"
        );
    }

    #[test]
    fn read_checkpoint_after_fstat_uses_only_the_already_validated_inode() {
        // Checkpoint deterministically between fstat-validation and the
        // byte read: swap the final directory entry for a symlink to an
        // external canary in that window, and prove the already-opened
        // (and already-validated-regular) descriptor is what gets read
        // — never the swapped-in symlink target.
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("auth.json"), b"original").unwrap();
        let canary = root.path().join("canary");
        fs::write(&canary, b"outside").unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();

        let target = root.path().join("auth.json");
        let data = guest
            .read_with_checkpoints(
                Path::new("auth.json"),
                || {},
                || {
                    fs::remove_file(&target).unwrap();
                    std::os::unix::fs::symlink(&canary, &target).unwrap();
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(data, b"original");
        assert_eq!(fs::read(&canary).unwrap(), b"outside");
    }

    #[test]
    fn write_checkpoint_after_parent_open_replaces_inside_original_directory() {
        // Same TOCTOU shape as the read checkpoint above, but for the
        // write path: swap the whole state directory for an
        // attacker-controlled one (containing a symlink at the same
        // relative name) in the window between the parent descriptor
        // being opened and the atomic replace beginning.
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        let guest = GuestStateDir::open(&state).unwrap();
        let moved = root.path().join("state-moved");
        let canary = root.path().join("canary");
        fs::write(&canary, b"outside").unwrap();

        guest
            .atomic_write_with_checkpoint(Path::new("auth.json"), b"replaced", 0o600, || {
                fs::rename(&state, &moved).unwrap();
                fs::create_dir(&state).unwrap();
                std::os::unix::fs::symlink(&canary, state.join("auth.json")).unwrap();
            })
            .unwrap();

        assert_eq!(fs::read(moved.join("auth.json")).unwrap(), b"replaced");
        assert_eq!(fs::read(&canary).unwrap(), b"outside");
    }

    #[test]
    fn open_if_present_reports_a_missing_root_and_refuses_a_symlinked_one() {
        // The read-only Pi scanner (#93) treats "no project state yet" as a
        // normal absent result, but must still fail closed on a root that is
        // not a real directory.
        let dir = tempfile::tempdir().unwrap();
        assert!(
            GuestStateDir::open_if_present(&dir.path().join("absent"))
                .unwrap()
                .is_none()
        );
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        assert!(GuestStateDir::open_if_present(&real).unwrap().is_some());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(
            GuestStateDir::open_if_present(&link).is_err(),
            "a symlinked state root must not be followed"
        );
    }

    #[test]
    fn entry_checks_refuse_a_symlinked_ancestor() {
        // A previous guest can leave a state-internal ancestor as a symlink to
        // a host directory. Every check must open that ancestor `O_NOFOLLOW`
        // rather than resolve through it.
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(outside.path().join(".pi/agent")).unwrap();
        fs::write(outside.path().join(".pi/agent/auth.json"), b"host").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("home")).unwrap();

        let guest = GuestStateDir::open(root.path()).unwrap();
        assert!(guest.entry_type(Path::new("home/.pi")).is_err());
        assert!(guest.dir_is_empty(Path::new("home/.pi")).is_err());
        assert!(
            guest
                .rename_entry(Path::new("home/.pi"), Path::new("pi"))
                .is_err()
        );
        assert!(!root.path().join("pi").exists());
        assert!(outside.path().join(".pi/agent/auth.json").is_file());
    }

    #[test]
    fn entry_type_reports_a_dangling_symlink_as_a_symlink() {
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/agent-vm-state/pi", root.path().join("legacy")).unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        assert_eq!(
            guest.entry_type(Path::new("legacy")).unwrap(),
            Some(EntryType::Symlink)
        );
        assert_eq!(guest.entry_type(Path::new("missing")).unwrap(), None);
        assert!(guest.dir_is_empty(Path::new("legacy")).is_err());
    }

    #[test]
    fn dir_is_empty_ignores_dot_entries() {
        let root = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        fs::create_dir(root.path().join("empty")).unwrap();
        assert!(guest.dir_is_empty(Path::new("empty")).unwrap());
        fs::write(root.path().join("empty/kept"), b"x").unwrap();
        assert!(!guest.dir_is_empty(Path::new("empty")).unwrap());
    }

    #[test]
    fn list_dir_is_bounded_and_sorts_names() {
        let root = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        fs::create_dir(root.path().join("extensions")).unwrap();
        fs::write(root.path().join("extensions/z.js"), b"").unwrap();
        fs::write(root.path().join("extensions/a.js"), b"").unwrap();

        assert_eq!(
            guest.list_dir(Path::new("extensions")).unwrap(),
            Some(vec![OsString::from("a.js"), OsString::from("z.js")])
        );
        assert_eq!(guest.list_dir(Path::new("missing")).unwrap(), None);
    }

    #[test]
    fn rename_checkpoint_after_parent_open_moves_inside_original_directory() {
        // Same TOCTOU shape as the write checkpoint above, but for the rename
        // path: swap the `home` ancestor for a symlink to an outside directory
        // in the window between the parent descriptors being pinned and
        // `renameat`. The rename must land in the original (renamed-aside)
        // directory, never through the attacker's symlink.
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir_all(state.join("home/.pi/agent")).unwrap();
        fs::write(state.join("home/.pi/agent/auth.json"), b"legacy").unwrap();
        let guest = GuestStateDir::open(&state).unwrap();
        let moved = root.path().join("home-moved");
        let outside = root.path().join("outside");
        fs::create_dir_all(&outside).unwrap();

        guest
            .rename_entry_with_checkpoint(Path::new("home/.pi"), Path::new("pi"), || {
                fs::rename(state.join("home"), &moved).unwrap();
                std::os::unix::fs::symlink(&outside, state.join("home")).unwrap();
            })
            .unwrap();

        assert_eq!(
            fs::read(state.join("pi/agent/auth.json")).unwrap(),
            b"legacy"
        );
        assert!(!moved.join(".pi").exists());
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn a_write_fault_leaves_no_temp_and_preserves_target() {
        let root = tempfile::tempdir().unwrap();
        let parent = rfs::open(
            root.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
        fs::write(root.path().join("target"), b"original").unwrap();
        let names = std::cell::RefCell::new(vec![OsString::from(".agent-vm-tmp-fault")]);
        let err = atomic_write_with_steps(
            Replacement {
                parent: &parent,
                final_name: OsStr::new("target"),
                data: b"new",
                mode: 0o600,
                display: Path::new("target"),
            },
            || Ok(names.borrow_mut().pop().unwrap()),
            WriteSteps::<ProductionWrite, ProductionChmod, ProductionRename> {
                write: |_: &mut std::fs::File, _: &[u8]| {
                    Err(std::io::Error::other("injected write fault"))
                },
                ..WriteSteps::production()
            },
            || Ok(()),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("injected write fault"));
        assert_eq!(fs::read(root.path().join("target")).unwrap(), b"original");
        assert!(fs::read_dir(root.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".agent-vm-tmp-")
        }));
    }

    #[test]
    fn a_chmod_fault_leaves_no_temp_and_preserves_target() {
        let root = tempfile::tempdir().unwrap();
        let parent = rfs::open(
            root.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
        fs::write(root.path().join("target"), b"original").unwrap();
        let names = std::cell::RefCell::new(vec![OsString::from(".agent-vm-tmp-fault")]);
        let err = atomic_write_with_steps(
            Replacement {
                parent: &parent,
                final_name: OsStr::new("target"),
                data: b"new",
                mode: 0o600,
                display: Path::new("target"),
            },
            || Ok(names.borrow_mut().pop().unwrap()),
            WriteSteps::<ProductionWrite, ProductionChmod, ProductionRename> {
                chmod: |_: &std::fs::File, _: u32| Err(anyhow!("injected chmod fault")),
                ..WriteSteps::production()
            },
            || Ok(()),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("injected chmod fault"));
        assert_eq!(fs::read(root.path().join("target")).unwrap(), b"original");
        assert!(fs::read_dir(root.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".agent-vm-tmp-")
        }));
    }

    #[test]
    fn a_pre_rename_fault_leaves_no_temp_and_preserves_target() {
        let root = tempfile::tempdir().unwrap();
        let parent = rfs::open(
            root.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
        fs::write(root.path().join("target"), b"original").unwrap();
        let names = std::cell::RefCell::new(vec![OsString::from(".agent-vm-tmp-fault")]);
        let err = atomic_write_with_steps(
            Replacement {
                parent: &parent,
                final_name: OsStr::new("target"),
                data: b"new",
                mode: 0o600,
                display: Path::new("target"),
            },
            || Ok(names.borrow_mut().pop().unwrap()),
            WriteSteps::production(),
            || Err(anyhow!("injected rename fault")),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("injected rename fault"));
        assert_eq!(
            fs::read(root.path().join("target")).unwrap(),
            b"original",
            "a rename fault must never leave the target replaced or truncated"
        );
        assert!(fs::read_dir(root.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".agent-vm-tmp-")
        }));
    }

    #[test]
    fn concurrent_atomic_writes_never_interleave_or_leave_temp_siblings() {
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let target = Arc::new(root.path().join("credential"));
        atomic_write(&target, b"seed", 0o600).unwrap();
        const THREADS: usize = 8;
        const ITERATIONS: usize = 25;
        let handles: Vec<_> = (0..THREADS)
            .map(|thread_index| {
                let target = Arc::clone(&target);
                std::thread::spawn(move || {
                    for iteration in 0..ITERATIONS {
                        let value = format!("thread-{thread_index}-iter-{iteration}");
                        atomic_write(&target, value.as_bytes(), 0o600).unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        use std::os::unix::fs::PermissionsExt as _;
        let final_bytes = fs::read(&*target).unwrap();
        let final_value = String::from_utf8(final_bytes).unwrap();
        assert!(
            final_value == "seed"
                || final_value
                    .strip_prefix("thread-")
                    .and_then(|rest| rest.split("-iter-").next())
                    .is_some(),
            "final content must be one complete write, got {final_value:?}"
        );
        assert_eq!(
            fs::metadata(&*target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(fs::read_dir(root.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".agent-vm-tmp-")
        }));
    }

    #[test]
    fn guest_state_dir_creates_and_replaces_regular_files_with_requested_mode() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        assert_eq!(
            guest
                .create(Path::new("nested/auth.json"), b"one", 0o600)
                .unwrap(),
            CreateOutcome::Created
        );
        let before = fs::metadata(root.path().join("nested/auth.json"))
            .unwrap()
            .ino();
        guest
            .atomic_write(Path::new("nested/auth.json"), b"two", 0o600)
            .unwrap();
        let metadata = fs::metadata(root.path().join("nested/auth.json")).unwrap();
        assert_eq!(
            fs::read(root.path().join("nested/auth.json")).unwrap(),
            b"two"
        );
        assert_ne!(metadata.ino(), before);
        assert_eq!(metadata.mode() & 0o777, 0o600);
    }

    /// A measured path reaches a real refusal and still prints as one line: the
    /// producer renders it through `one_line` at the point the message is built,
    /// so a newline cannot end the sentence the reader is on. Driven through the
    /// real reader, not the formatter, and pinned as the complete message: an
    /// escape fragment plus a phrase would also pass for a truncated path.
    #[test]
    fn a_hostile_path_renders_one_line_in_a_real_refusal() {
        let root = tempfile::tempdir().unwrap();
        // A directory opens read-only, so the refusal comes from the
        // descriptor's own "is this a regular file" check.
        let directory = root.path().join("new\nline");
        fs::create_dir(&directory).unwrap();
        assert_eq!(
            format!(
                "{}",
                read_bounded_regular_file(&directory, 100).unwrap_err()
            ),
            format!(
                "{}/new\\x0aline is not a regular file",
                root.path().display()
            )
        );

        // A byte that is not UTF-8 cannot be created on every filesystem (macOS
        // refuses the name outright), so this case needs no entry: the open
        // fails, and the refusal must still spell the byte out rather than
        // dropping it to a replacement character. The OS's own errno text after
        // the colon is platform-specific, so the context agent-vm builds is
        // pinned exactly and in full.
        let absent = root.path().join(OsStr::from_bytes(b"invalid\xffbyte"));
        let rendered = format!("{:#}", read_bounded_regular_file(&absent, 100).unwrap_err());
        assert_eq!(
            rendered.split_once(": ").map(|(context, _error)| context),
            Some(format!("opening {}/invalid\\xffbyte", root.path().display()).as_str())
        );
    }

    // ---- #736 phase 1: descriptor helpers the pin store is built on ----

    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn dir_fd(path: &Path) -> OwnedFd {
        rfs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn the_pin_temp_prefix_never_collides_with_the_config_temp_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir_fd(dir.path());
        let final_path = dir.path().join("pins.json");
        atomic_write_at_with_prefix(
            &parent,
            ".agent-vm-pin-tmp-",
            OsStr::new("pins.json"),
            b"{\"v\":1}",
            0o600,
            &final_path,
        )
        .unwrap();
        assert_eq!(fs::read(&final_path).unwrap(), b"{\"v\":1}");
        assert_eq!(
            fs::metadata(&final_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // No temporary survives, and nothing was written under the other
        // writer's prefix.
        let names: Vec<OsString> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("pins.json")]);

        // The existing default writer keeps its own prefix and mode.
        let config_path = dir.path().join("config.toml");
        atomic_write(&config_path, b"x", 0o600).unwrap();
        assert_eq!(fs::read(&config_path).unwrap(), b"x");
        assert!(fs::read_dir(dir.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".agent-vm-pin-tmp-")
        }));
    }

    #[test]
    fn verified_lock_at_checks_regular_owner_mode_and_single_link() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir_fd(dir.path());
        let display = dir.path().join("pins.lock");
        let euid = current_euid();

        assert!(
            open_verified_lock_if_present_at(&parent, OsStr::new("pins.lock"), euid, &display)
                .unwrap()
                .is_none(),
            "a read-only open never creates the lock"
        );
        assert!(!display.exists());

        let lock = open_verified_lock_at(&parent, OsStr::new("pins.lock"), euid, &display).unwrap();
        assert_eq!(
            fs::metadata(&display).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let present =
            open_verified_lock_if_present_at(&parent, OsStr::new("pins.lock"), euid, &display)
                .unwrap()
                .expect("the created lock is present");
        assert_eq!(present.identity, lock.identity);
        // The verified descriptor is what a writer locks, not a second open.
        assert_eq!(
            try_flock(&lock.file, FlockMode::Exclusive).unwrap(),
            FlockAttempt::Acquired
        );
        drop(present);
        drop(lock);

        fs::set_permissions(&display, fs::Permissions::from_mode(0o666)).unwrap();
        let error =
            open_verified_lock_if_present_at(&parent, OsStr::new("pins.lock"), euid, &display)
                .unwrap_err();
        assert!(
            format!("{error:#}").contains("group- or other-writable"),
            "{error:#}"
        );
        fs::set_permissions(&display, fs::Permissions::from_mode(0o600)).unwrap();

        let error = open_verified_lock_at(
            &parent,
            OsStr::new("pins.lock"),
            euid.wrapping_add(1),
            &display,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("owned by another user"),
            "{error:#}"
        );

        let linked = dir.path().join("linked");
        fs::hard_link(&display, &linked).unwrap();
        let error =
            open_verified_lock_if_present_at(&parent, OsStr::new("pins.lock"), euid, &display)
                .unwrap_err();
        assert!(format!("{error:#}").contains("2 hard links"), "{error:#}");
        fs::remove_file(&linked).unwrap();

        // A symlink is never followed, and a directory at the name is refused.
        let target = dir.path().join("target");
        fs::write(&target, b"").unwrap();
        fs::remove_file(&display).unwrap();
        symlink(&target, &display).unwrap();
        assert!(
            open_verified_lock_if_present_at(&parent, OsStr::new("pins.lock"), euid, &display)
                .is_err()
        );
        fs::remove_file(&display).unwrap();
        fs::create_dir(&display).unwrap();
        assert!(
            open_verified_lock_if_present_at(&parent, OsStr::new("pins.lock"), euid, &display)
                .is_err()
        );
    }

    #[test]
    fn two_threads_can_create_one_verified_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let path = path.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let parent = dir_fd(&path);
                barrier.wait();
                open_verified_lock_at(
                    &parent,
                    OsStr::new("pins.lock"),
                    current_euid(),
                    &path.join("pins.lock"),
                )
                .map(|lock| lock.identity)
            }));
        }
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
    }

    #[test]
    fn classified_no_follow_open_reports_every_outcome_and_orders_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir_fd(dir.path());
        let euid = current_euid();
        let _ = euid;
        let file = dir.path().join("regular");
        fs::write(&file, b"body").unwrap();

        let hooks = std::cell::RefCell::new(Vec::new());
        let outcome = open_regular_no_follow_at_classified_checkpointed(
            &parent,
            OsStr::new("regular"),
            &file,
            || hooks.borrow_mut().push("before"),
            || hooks.borrow_mut().push("after"),
        )
        .unwrap();
        assert_eq!(*hooks.borrow(), vec!["before", "after"]);
        let OpenNoFollowOutcome::File(opened) = outcome else {
            panic!("a regular file opens");
        };
        assert_eq!(opened.read_bounded(16).unwrap(), b"body");

        let missing = dir.path().join("missing");
        assert!(matches!(
            open_regular_no_follow_at_classified_checkpointed(
                &parent,
                OsStr::new("missing"),
                &missing,
                || {},
                || {},
            )
            .unwrap(),
            OpenNoFollowOutcome::NotFound
        ));

        symlink(&file, dir.path().join("link")).unwrap();
        assert!(matches!(
            open_regular_no_follow_at_classified_checkpointed(
                &parent,
                OsStr::new("link"),
                &dir.path().join("link"),
                || {},
                || {},
            )
            .unwrap(),
            OpenNoFollowOutcome::Symlink
        ));

        fs::create_dir(dir.path().join("subdir")).unwrap();
        assert!(matches!(
            open_regular_no_follow_at_classified_checkpointed(
                &parent,
                OsStr::new("subdir"),
                &dir.path().join("subdir"),
                || {},
                || {},
            )
            .unwrap(),
            OpenNoFollowOutcome::NotRegular(FileType::Directory)
        ));
    }

    #[test]
    fn read_bounded_classified_separates_a_too_large_read_from_io() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("body");
        fs::write(&path, b"0123456789").unwrap();
        let opened = open_regular_no_follow_checkpointed(&path, || {})
            .unwrap()
            .unwrap();
        assert!(matches!(
            opened.read_bounded_classified(4),
            Err(ReadBoundedError::TooLarge)
        ));

        // The file grows after `fstat`: the streaming read still classifies it
        // as too large rather than as an I/O failure.
        let growing = dir.path().join("growing");
        fs::write(&growing, b"").unwrap();
        let opened = open_regular_no_follow_checkpointed(&growing, || {})
            .unwrap()
            .unwrap();
        fs::write(&growing, b"0123456789").unwrap();
        assert!(matches!(
            opened.read_bounded_classified(4),
            Err(ReadBoundedError::TooLarge)
        ));
    }
    // ── #809: the wiping credential reader ────────────────────────

    /// The following reader's shapes, through both implementations: identical
    /// success bytes and identical formatted errors, including the FIFO (which
    /// `O_NONBLOCK` makes non-blocking to classify) and the oversized file.
    #[test]
    fn the_secret_reader_matches_the_plain_following_reader_on_every_shape() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("regular"), b"original").unwrap();
        fs::write(root.path().join("large"), vec![0; 101]).unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        std::os::unix::fs::symlink("regular", root.path().join("link")).unwrap();
        std::os::unix::fs::symlink("absent", root.path().join("dangling")).unwrap();
        let fifo = root.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        for shape in ["regular", "link", "dangling", "fifo", "dir", "large"] {
            let path = root.path().join(shape);
            let plain = read_bounded_regular_file(&path, 100);
            let secret = read_bounded_secret_file(&path, 100);
            match (plain, secret) {
                (Ok(plain), Ok(secret)) => {
                    assert_eq!(plain, secret.as_bytes(), "{shape}")
                }
                (Err(plain), Err(secret)) => assert_eq!(
                    format!("{plain:#}"),
                    format!("{secret:#}"),
                    "the two readers must report {shape} identically"
                ),
                (plain, secret) => panic!(
                    "readers disagree for {shape}: plain={:?} secret={:?}",
                    plain.map(|bytes| bytes.len()),
                    secret.map(|bytes| bytes.as_bytes().len())
                ),
            }
        }
    }

    /// The checkpoint window: the path is swapped for a symlink after `fstat`,
    /// and the opened inode — reachable here through a second hard link — grows
    /// before the read. The secret reader must read the validated inode, accept
    /// growth up to the cap, and reject the sentinel byte.
    #[test]
    fn the_secret_reader_holds_the_validated_inode_and_bounds_growth() {
        for (max, expect_size_error) in [(32u64, false), (14, false), (13, true)] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("creds");
            fs::write(&path, b"original").unwrap();
            let same_inode = root.path().join("also-creds");
            fs::hard_link(&path, &same_inode).unwrap();
            let canary = root.path().join("canary");
            fs::write(&canary, b"outside").unwrap();

            let fd = open_following_read(&path).unwrap();
            let result = read_secret_checkpointed(fd, max, &path, || {
                fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(&canary, &path).unwrap();
                fs::OpenOptions::new()
                    .append(true)
                    .open(&same_inode)
                    .unwrap()
                    .write_all(b"+grown")
                    .unwrap();
            });
            if expect_size_error {
                let error = match result {
                    Err(error) => error,
                    Ok(_) => panic!("the sentinel must reject this"),
                };
                assert_eq!(
                    format!("{error:#}"),
                    format!("{} exceeds its size limit", path_in_line(&path)),
                    "max={max}"
                );
            } else {
                assert_eq!(
                    result.unwrap().as_bytes(),
                    b"original+grown",
                    "max={max}: growth inside the window is accepted"
                );
            }
            assert_eq!(
                fs::read(&canary).unwrap(),
                b"outside",
                "the swapped-in symlink must never be read"
            );
        }
    }

    /// A scripted reader: one marker into the caller-owned slice, then a hard
    /// I/O error. The owner keeps the prefix and wipes it.
    struct MarkerThenFault {
        marker: &'static [u8],
        delivered: bool,
    }

    impl Read for MarkerThenFault {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.delivered {
                return Err(std::io::Error::other("injected read fault"));
            }
            self.delivered = true;
            buf[..self.marker.len()].copy_from_slice(self.marker);
            Ok(self.marker.len())
        }
    }

    #[test]
    fn a_partial_secret_read_reports_the_context_and_keeps_the_prefix_in_its_owner() {
        let display = path_in_line(Path::new("/tmp/secrets/creds"));
        let mut data = crate::secret_bytes::SecretBytes::try_with_limit(16).unwrap();
        let wiped = data.watch_wipe();
        let error = fill_secret_file(
            MarkerThenFault {
                marker: b"MARKER",
                delivered: false,
            },
            &mut data,
            &display,
        )
        .unwrap_err();
        assert_eq!(format!("{error}"), "reading /tmp/secrets/creds");
        let source = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .expect("the read error is the source");
        assert_eq!(source.kind(), std::io::ErrorKind::Other);
        assert_eq!(data.as_bytes(), b"MARKER");
        drop(data);
        assert_eq!(wiped.try_recv(), Ok(true), "the failed fill's owner wipes");
    }

    /// The sentinel: a fill of exactly `cap + 1` is the size error, and the full
    /// window is present in the same owner until it drops.
    #[test]
    fn a_sentinel_fill_is_a_size_error_and_the_window_wipes() {
        let display = path_in_line(Path::new("/tmp/secrets/creds"));
        let mut data = crate::secret_bytes::SecretBytes::try_with_limit(5).unwrap();
        let wiped = data.watch_wipe();
        let error = fill_secret_file(&b"SENTINEL"[..], &mut data, &display).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "/tmp/secrets/creds exceeds its size limit"
        );
        assert_eq!(
            data.initialized_bytes(),
            b"SENTI",
            "the whole window filled"
        );
        drop(data);
        assert_eq!(wiped.try_recv(), Ok(true));
    }
}
