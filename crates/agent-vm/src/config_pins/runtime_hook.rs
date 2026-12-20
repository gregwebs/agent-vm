//! The project config's fixed `.agent-vm.runtime.sh` hook as one bounded read
//! concluded (#804).
//!
//! The layer split matches ADR-0073/ADR-0087: the host-managed project config
//! alone opts in (`runtime_hook = true`), and the exact hook bytes are
//! content-pinned under the purpose-qualified `:runtime-hook` alias. The value
//! here holds only what a pin lookup and a launch need — path, key, scope,
//! covered text and digest — never the store observation, revision or config
//! path, which travel with the load that read it.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config_sources::SourceScope;

use super::{
    ApprovedHashMatch, ContentHash, PendingSource, PinKey, PinRecordKey, RedactedBytes, SourcePin,
};

/// The one fixed hook name under the captured project root.
pub(crate) const RUNTIME_HOOK_FILE: &str = ".agent-vm.runtime.sh";
/// Bound on the hook bytes: large enough for real bootstrap shell, small enough
/// that worst-case shell quoting stays well below the guest `execve` limit.
pub(crate) const MAX_RUNTIME_HOOK_BYTES: u64 = 16 * 1024;

/// The exact UTF-8 bytes an approval was given for (or a pending review shows),
/// shared rather than copied across the load, report and launch.
#[derive(Clone)]
pub(crate) struct RuntimeHookScript(Arc<str>);

/// Why hook bytes are not shell text this type can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HookTextError {
    NotUtf8,
    Nul,
}

impl RuntimeHookScript {
    /// Parse, don't validate: the only constructor over untrusted bytes
    /// guarantees UTF-8 and no NUL byte.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, HookTextError> {
        let text = std::str::from_utf8(bytes).map_err(|_| HookTextError::NotUtf8)?;
        if text.as_bytes().contains(&0) {
            return Err(HookTextError::Nul);
        }
        Ok(Self(Arc::from(text)))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn for_test(text: &str) -> Self {
        Self::parse(text.as_bytes()).expect("test hook text is valid shell text")
    }
}

impl fmt::Debug for RuntimeHookScript {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("RuntimeHookScript")
            .field(&RedactedBytes(self.0.len()))
            .finish()
    }
}

/// One read of the fixed project runtime hook: the identity the pin store and
/// guest bootstrap need, and nothing else.
#[derive(Clone)]
pub(crate) struct ProjectRuntimeHook {
    path: PathBuf,
    key: PinRecordKey,
    scope: SourceScope,
    script: RuntimeHookScript,
    hash: ContentHash,
}

impl ProjectRuntimeHook {
    /// The one constructor: derives the purpose-qualified key from the path and
    /// the digest from the exact script bytes.
    pub(crate) fn new(
        path: PathBuf,
        scope: SourceScope,
        script: RuntimeHookScript,
    ) -> Result<Self, super::KeyRefusal> {
        let key = PinRecordKey::runtime_hook(PinKey::normalized(&path)?);
        let hash = ContentHash::of(script.as_str().as_bytes());
        Ok(Self {
            path,
            key,
            scope,
            script,
            hash,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn key(&self) -> &PinRecordKey {
        &self.key
    }

    pub(crate) fn scope(&self) -> SourceScope {
        self.scope
    }

    pub(crate) fn script(&self) -> &RuntimeHookScript {
        &self.script
    }

    pub(crate) fn hash(&self) -> ContentHash {
        self.hash
    }
}

impl fmt::Debug for ProjectRuntimeHook {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProjectRuntimeHook")
            .field("path", &self.path)
            .field("key", &self.key)
            .field("scope", &self.scope)
            .field("hash", &self.hash)
            .field("script", &self.script)
            .finish()
    }
}

/// A hook whose exact bytes the load's single pin-store read approved.
#[derive(Clone)]
pub(crate) struct ApprovedRuntimeHook {
    hook: ProjectRuntimeHook,
    pin: SourcePin,
}

impl ApprovedRuntimeHook {
    /// Approval comes only from a real store lookup (`ApprovedHashMatch`), and
    /// the recorded pin is derived from the hook's own key/hash plus that
    /// witness's active flag, so no caller can pair a hook with another pin.
    pub(super) fn new(hook: ProjectRuntimeHook, matched: ApprovedHashMatch) -> Option<Self> {
        let pin = matched.pin_for(hook.key(), &hook.hash())?;
        Some(Self { hook, pin })
    }

    pub(crate) fn script(&self) -> &RuntimeHookScript {
        self.hook.script()
    }

    pub(crate) fn pin(&self) -> &SourcePin {
        &self.pin
    }

    #[allow(dead_code)]
    pub(crate) fn path(&self) -> &Path {
        self.hook.path()
    }

    pub(crate) fn hash(&self) -> ContentHash {
        self.pin.hash()
    }
}

impl fmt::Debug for ApprovedRuntimeHook {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovedRuntimeHook")
            .field("hook", &self.hook)
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

/// One runtime-hook pin decision from the load's single store read.
pub(crate) enum RuntimeHookLookup {
    Approved(ApprovedRuntimeHook),
    Pending(PendingSource),
}

/// Whether a no-follow `lstat` of the fixed project runtime hook sees an entry.
///
/// Never opens or reads the target: when the project config does not opt in, the
/// hook is inert and a warning only needs to know whether something is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IgnoredRuntimeHookProbe {
    Absent,
    Present,
    Unreadable(String),
}

/// Probe `<captured root>/.agent-vm.runtime.sh` with one no-follow `statat`
/// from the verified captured-root descriptor. Never reads hook bytes, charges
/// no budget and touches no store.
pub(crate) fn probe_runtime_hook(
    route: &crate::project_config::RouteAnchor,
) -> IgnoredRuntimeHookProbe {
    use rustix::fs::AtFlags;

    let crate::project_config::RouteAnchor::Captured { root, root_id, .. } = route else {
        return IgnoredRuntimeHookProbe::Absent;
    };
    let root_fd = match open_captured_root(root, *root_id) {
        Ok(fd) => fd,
        Err(reason) => return IgnoredRuntimeHookProbe::Unreadable(reason),
    };
    match rustix::fs::statat(
        &root_fd,
        OsStr::new(RUNTIME_HOOK_FILE),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => IgnoredRuntimeHookProbe::Present,
        Err(rustix::io::Errno::NOENT) | Err(rustix::io::Errno::NOTDIR) => {
            IgnoredRuntimeHookProbe::Absent
        }
        Err(error) => IgnoredRuntimeHookProbe::Unreadable(format!("{error}")),
    }
}

/// Open the captured project root as a directory descriptor and re-verify it
/// carries the captured identity, without following a final symlink.
fn open_captured_root(
    root: &Path,
    root_id: crate::host_paths::FileIdentity,
) -> std::result::Result<std::os::fd::OwnedFd, String> {
    use rustix::fs::{AtFlags, Mode, OFlags};

    if let (Some(parent), Some(name)) = (root.parent(), root.file_name()) {
        let parent_fd = rustix::fs::open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("opening the project directory failed ({error})"))?;
        let entry = match rustix::fs::statat(&parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(entry) => entry,
            Err(rustix::io::Errno::NOENT) => {
                return Err("the project directory was replaced".to_owned());
            }
            Err(error) => return Err(format!("measuring the project directory failed ({error})")),
        };
        #[allow(clippy::useless_conversion)]
        let identity = (u64::try_from(entry.st_dev).unwrap_or(0), entry.st_ino);
        if rustix::fs::FileType::from_raw_mode(entry.st_mode) != rustix::fs::FileType::Directory
            || identity != (root_id.dev, root_id.ino)
        {
            return Err("the project directory was replaced".to_owned());
        }
        let fd = rustix::fs::openat(
            &parent_fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("opening the project directory failed ({error})"))?;
        verify_captured_root_fd(&fd, root_id)?;
        return Ok(fd);
    }
    let fd = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| format!("opening the project directory failed ({error})"))?;
    verify_captured_root_fd(&fd, root_id)?;
    Ok(fd)
}

fn verify_captured_root_fd(
    fd: &std::os::fd::OwnedFd,
    root_id: crate::host_paths::FileIdentity,
) -> std::result::Result<(), String> {
    let facts = crate::host_paths::opened_dir_facts(fd, &"the project directory")
        .map_err(|error| format!("measuring the project directory failed ({error})"))?;
    if facts.identity() != (root_id.dev, root_id.ino) {
        return Err("the project directory was replaced".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_sources::SourceScope;

    #[test]
    fn runtime_hook_types_derive_key_hash_and_redact_script_bytes() {
        const SENTINEL: &str = "SENTINEL-804-HOOK-TEXT";
        let script = RuntimeHookScript::for_test(&format!("export X={SENTINEL}\n"));
        let hook = ProjectRuntimeHook::new(
            PathBuf::from("/w/.agent-vm.runtime.sh"),
            SourceScope::Checkout,
            script.clone(),
        )
        .expect("a fixture path is a pin key");
        assert_eq!(hook.key().purpose(), super::super::PinPurpose::RuntimeHook);
        assert_eq!(
            hook.hash(),
            ContentHash::of(format!("export X={SENTINEL}\n").as_bytes())
        );
        assert_eq!(hook.path(), Path::new("/w/.agent-vm.runtime.sh"));
        assert_eq!(hook.scope(), SourceScope::Checkout);
        assert_eq!(hook.script().as_str(), script.as_str());

        for rendered in [format!("{script:?}"), format!("{hook:?}")] {
            assert!(!rendered.contains(SENTINEL), "{rendered}");
        }
        assert_eq!(
            RuntimeHookScript::parse(b"\xff").err(),
            Some(HookTextError::NotUtf8)
        );
        assert_eq!(
            RuntimeHookScript::parse(b"a\0b").err(),
            Some(HookTextError::Nul)
        );
    }
}
