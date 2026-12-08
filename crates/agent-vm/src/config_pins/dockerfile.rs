//! The project config's `dockerfile` as one read of it concluded (ADR-0087).
//!
//! This value never consults `pins.json` (R7): the load reads and hashes the
//! Dockerfile, and whether its bytes are approved is decided only by whoever
//! acts on the selection. Keeping the two apart is what makes a pending or
//! damaged store unable to fail an ordinary launch that overrides the project
//! image.
//!
//! # One input, one key, one hash
//!
//! The constructor derives the record key and the digest from the validated
//! path and the exact bytes, so no caller can pair arbitrary bytes with a
//! Dockerfile record. The context descriptor is the one the load retained while
//! it read the file ([`crate::project_config::UntrustedSourceRead::parent`]):
//! it is duplicated for a build and never re-walked, so a repository cannot
//! redirect the build context between approval and use.

use std::fmt;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config_sources::SourceScope;
use crate::host_paths::FileIdentity;
use crate::project_config::ProjectTierPaths;

use super::store::ObservedStore;
use super::{
    ContentHash, InspectedSource, PendingReason, PendingSource, PinAlias, PinRecordKey, PinState,
    ProjectRevision, RedactedBytes, ReviewBatch, SourcePin,
};

/// The context directory descriptor the load retained, duplicated for a build.
///
/// Held, never re-walked: the child `fchdir`s to [`Self::fd`] and is given
/// context `.`, so a renamed lexical route cannot change which directory Docker
/// reads (R19, R25). `path` is display only.
#[derive(Clone)]
pub(crate) struct HeldContext {
    fd: Arc<OwnedFd>,
    path: PathBuf,
}

impl HeldContext {
    /// A held context over an already-open directory: the load's retained
    /// descriptor, and a fixture context in tests.
    pub(crate) fn new(fd: OwnedFd, path: PathBuf) -> Self {
        Self {
            fd: Arc::new(fd),
            path,
        }
    }

    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// A fresh descriptor for one Docker child.
    pub(crate) fn duplicate(&self) -> anyhow::Result<OwnedFd> {
        self.fd
            .try_clone()
            .map_err(|error| anyhow::anyhow!("duplicating the held Dockerfile context ({error})"))
    }

    /// The directory's spelling, for diagnostics only.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for HeldContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldContext")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// The project config's `dockerfile` as one load or inspection read it.
///
/// The bytes are the read buffer, shared rather than copied: the review, the
/// approval and the build all describe the same read. Equality compares the
/// semantic fields and the context's identity, never the descriptor number,
/// because two reads of the same directory must compare equal for the consent
/// fence to mean anything.
#[derive(Clone)]
pub(crate) struct ProjectDockerfile {
    /// The project config that declared it: what every refusal names.
    config: PathBuf,
    /// The store the pin lives in (`paths.project`, not a `VerifiedProject`).
    store: ProjectTierPaths,
    /// The normalized lexical absolute path: reads, display and the result name.
    path: PathBuf,
    key: PinRecordKey,
    scope: SourceScope,
    bytes: Arc<[u8]>,
    hash: ContentHash,
    /// The exact parent directory descriptor retained by the read.
    context: Arc<OwnedFd>,
    /// The same descriptor's identity, so equality never compares raw fds.
    context_identity: FileIdentity,
    /// The consent fence: the project config revision this read measured.
    revision: ProjectRevision,
    /// Every declared pinned file's alias and the digest this read hashed, for
    /// the exact `--expect` advice a pending Dockerfile prints. Filled by the
    /// load once the sources are read (S4): the lookup needs only the candidate.
    declared: DeclaredPinInventory,
    /// The complete declared key inventory, so a consent commit can never evict
    /// a live key (R8).
    retained_keys: std::collections::BTreeSet<PinRecordKey>,
}

/// The validated inputs one read produces. Kept apart from the value so the key
/// and the digest cannot be supplied by a caller.
pub(crate) struct ProjectDockerfileParts {
    pub(crate) config: PathBuf,
    pub(crate) store: ProjectTierPaths,
    /// The record key the declaration already measured (R4): a path no record
    /// could name is refused where it is declared, so this constructor cannot
    /// fail on one.
    pub(crate) key: PinRecordKey,
    pub(crate) path: PathBuf,
    pub(crate) scope: SourceScope,
    pub(crate) bytes: Vec<u8>,
    pub(crate) context: OwnedFd,
    pub(crate) context_identity: FileIdentity,
    pub(crate) revision: ProjectRevision,
    /// Filled in by the load after the sources are read; see
    /// [`ProjectDockerfile::set_declared`].
    pub(crate) declared: DeclaredPinInventory,
    pub(crate) retained_keys: std::collections::BTreeSet<PinRecordKey>,
}

impl ProjectDockerfile {
    /// The one constructor: it hashes the exact bytes and derives the
    /// purpose-qualified key from the same path.
    pub(crate) fn new(parts: ProjectDockerfileParts) -> Self {
        let hash = ContentHash::of(&parts.bytes);
        Self {
            config: parts.config,
            store: parts.store,
            path: parts.path,
            key: parts.key,
            scope: parts.scope,
            bytes: Arc::from(parts.bytes),
            hash,
            context: Arc::new(parts.context),
            context_identity: parts.context_identity,
            revision: parts.revision,
            declared: parts.declared,
            retained_keys: parts.retained_keys,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn config(&self) -> &Path {
        &self.config
    }

    /// Record the declared pin inventory this load computed, once the sources
    /// have been read. A second call is a bug, not a merge.
    pub(crate) fn set_declared(
        &mut self,
        declared: DeclaredPinInventory,
        retained_keys: std::collections::BTreeSet<PinRecordKey>,
    ) {
        debug_assert!(self.declared.is_empty(), "the inventory is filled once");
        self.declared = declared;
        self.retained_keys = retained_keys;
    }

    pub(super) fn store(&self) -> &ProjectTierPaths {
        &self.store
    }

    /// The declared pin inventory, including this Dockerfile's own digest last.
    pub(crate) fn declared(&self) -> &DeclaredPinInventory {
        &self.declared
    }

    /// The Dockerfile's pin for this read (ADR-0087 D7). One lock-free store
    /// read; nothing is written.
    pub(crate) fn check(&self) -> anyhow::Result<DockerfilePin> {
        let mut policy = super::PinsContentPolicy::new(Some(&self.store));
        Ok(match policy.check_dockerfile(self)? {
            super::DockerfileLookup::Approved(matched) => {
                DockerfilePin::Approved(matched.into_approved())
            }
            super::DockerfileLookup::Pending(unapproved) => DockerfilePin::Pending(unapproved),
        })
    }

    /// The same lookup as [`Self::check`], mapped to the read-only row.
    pub(crate) fn pin_state(&self) -> anyhow::Result<PinState> {
        match self.check()? {
            DockerfilePin::Approved(approved) => Ok(PinState::Approved {
                hash: approved.pin().hash(),
                active: approved.pin().active(),
            }),
            DockerfilePin::Pending(unapproved) => Ok(PinState::Pending {
                hash: unapproved.hash(),
                reason: unapproved.reason(),
            }),
        }
    }

    /// Duplicate the descriptor the load retained; never re-walk a mutable
    /// lexical route (R25).
    pub(crate) fn held_context(&self) -> anyhow::Result<HeldContext> {
        let fd = self.context.try_clone().map_err(|error| {
            anyhow::anyhow!("duplicating the held Dockerfile context ({error})")
        })?;
        Ok(HeldContext::new(fd, self.context_path()))
    }

    /// The context directory's spelling, for diagnostics: the Dockerfile's
    /// parent, as the load's route named it.
    fn context_path(&self) -> PathBuf {
        self.path
            .parent()
            .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
    }

    pub(crate) fn key(&self) -> &PinRecordKey {
        &self.key
    }

    pub(crate) fn scope(&self) -> SourceScope {
        self.scope
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn hash(&self) -> ContentHash {
        self.hash
    }
}

impl fmt::Debug for ProjectDockerfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProjectDockerfile")
            .field("config", &self.config)
            .field("path", &self.path)
            .field("key", &self.key)
            .field("scope", &self.scope)
            .field("hash", &self.hash)
            .field("bytes", &RedactedBytes(self.bytes.len()))
            .field("context_identity", &self.context_identity)
            .field("revision", &self.revision)
            .finish()
    }
}

impl PartialEq for ProjectDockerfile {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.path == other.path
            && self.key == other.key
            && self.scope == other.scope
            && self.hash == other.hash
            && self.context_identity == other.context_identity
            && self.revision == other.revision
    }
}

impl Eq for ProjectDockerfile {}

/// The project Dockerfile's pin decision (ADR-0087 D7).
///
/// Both arms are produced by one [`ProjectDockerfile::check`] store read and own
/// the Dockerfile it decided plus that read's full observation, so no caller can
/// pair approved bytes with a different store state.
#[allow(clippy::large_enum_variant)] // one decision per launch; the approved arm owns the
// bytes and the observation, and boxing it would split the witness from what it approves
pub(crate) enum DockerfilePin {
    Approved(ApprovedDockerfile),
    Pending(Box<UnapprovedDockerfile>),
}

/// The approved bytes and the observation that approved them.
///
/// Constructed only by consuming a [`super::DockerfileApprovalMatch`], which owns
/// both; there is no constructor that accepts a separately supplied observation.
pub(crate) struct ApprovedDockerfile {
    dockerfile: ProjectDockerfile,
    pin: SourcePin,
    observed: ObservedStore,
}

impl ApprovedDockerfile {
    pub(super) fn new(
        dockerfile: ProjectDockerfile,
        pin: SourcePin,
        observed: ObservedStore,
    ) -> Self {
        Self {
            dockerfile,
            pin,
            observed,
        }
    }

    pub(crate) fn dockerfile(&self) -> &ProjectDockerfile {
        &self.dockerfile
    }

    /// The exact bytes the digest was approved for: the only bytes Docker is
    /// given (ADR-0087 §5).
    pub(crate) fn bytes(&self) -> &[u8] {
        self.dockerfile.bytes()
    }

    pub(crate) fn pin(&self) -> &SourcePin {
        &self.pin
    }

    /// The observation of the read that approved these bytes. The inactive
    /// update is derived from it; it is exposed so a caller can prove it holds
    /// the same read. Test-only: production reads the update, never the field.
    #[cfg(test)]
    pub(crate) fn observed(&self) -> ObservedStore {
        self.observed
    }

    /// The only constructor of [`crate::pins_cmd::DockerfileActiveUpdate`]: `Some`
    /// iff this approved digest is not the key's recorded active one. Recording it
    /// is launch-only and happens after runtime-state materialization (R16).
    pub(crate) fn inactive_update(&self) -> Option<crate::pins_cmd::DockerfileActiveUpdate> {
        if self.pin.active() {
            return None;
        }
        Some(crate::pins_cmd::DockerfileActiveUpdate::new(
            self.observed,
            self.dockerfile.store().clone(),
            crate::config_pins::PinSubjectDisplay::new(
                PinAlias::Dockerfile,
                self.dockerfile.path().to_path_buf(),
                self.dockerfile.key().clone(),
            ),
            self.pin.hash(),
            self.dockerfile.retained_keys.clone(),
        ))
    }
}

impl fmt::Debug for ApprovedDockerfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovedDockerfile")
            .field("dockerfile", &self.dockerfile)
            .field("pin", &self.pin)
            .field("bytes", &RedactedBytes(self.dockerfile.bytes().len()))
            .finish_non_exhaustive()
    }
}

/// Every declared pinned file's alias and the digest one load or inspection
/// read for it, in declaration order (the Dockerfile last).
///
/// The lookup itself never needs this (S4): it exists so a pending Dockerfile's
/// refusal can print the exact `--expect` line a complete approval requires.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeclaredPinInventory {
    entries: Vec<(PinAlias, Option<ContentHash>)>,
}

impl DeclaredPinInventory {
    pub(crate) fn new(entries: Vec<(PinAlias, Option<ContentHash>)>) -> Self {
        Self { entries }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `--expect ALIAS=sha256:HEX` for every entry whose digest this read knew,
    /// space separated. An entry whose digest was not read is named by alias only
    /// so the advice never invents a digest.
    pub(crate) fn expect_flags(&self) -> String {
        self.entries
            .iter()
            .map(|(alias, hash)| match hash {
                Some(hash) => format!("--expect {alias}={hash}"),
                None => format!("--expect {alias}=<digest from `agent-vm config diff`>"),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// One pending Dockerfile's refusal text, from the read that found it pending.
///
/// `Debug` is derived-redacted through [`ProjectDockerfile`]'s and
/// [`PendingSource`]'s manual implementations.
fn dockerfile_pending_sentence(
    dockerfile: &ProjectDockerfile,
    entry: &InspectedSource,
    pending: &PendingSource,
    setup: bool,
) -> String {
    let status = match pending.reason() {
        PendingReason::NeverApproved => format!("never approved (current {})", entry.hash),
        PendingReason::Changed { last_active } => format!(
            "differs from every approved version (current {}; last approved {last_active})",
            entry.hash
        ),
    };
    let path = crate::one_line::quoted_path(dockerfile.path());
    format!(
        "config: {}: the project dockerfile {path} is not approved for this project: {status}\n{}",
        crate::one_line::quoted_path(dockerfile.config()),
        dockerfile_advice(dockerfile.declared(), setup),
    )
}

/// The recovery advice every Dockerfile refusal ends with (R13): the review
/// surface, then the complete exact-set command this load's inventory names.
///
/// One function, so the pending refusal and every no-consent outcome (declined,
/// EOF, oversized, an I/O failure) cannot print different or partial advice: a
/// mixed project needs one `--expect` flag per declared pin, which only the
/// inventory that was loaded can spell.
fn dockerfile_advice(inventory: &DeclaredPinInventory, setup: bool) -> String {
    let mut out = format!(
        "review it with `agent-vm config diff :dockerfile`; then approve every declared pin with \
         the exact `agent-vm config approve {}` line",
        inventory.expect_flags(),
    );
    if setup {
        out.push_str(". setup never prompts and writes no pin state");
    } else {
        out.push_str(
            ", run this launch in this project's interactive terminal, or boot another image \
             with --image",
        );
    }
    out
}

/// One store read's approval witness: the exact `(Dockerfile, path, hash)`
/// membership plus the full [`ObservedStore`] of that same read.
///
/// [`Self::into_approved`] is the only way to an [`ApprovedDockerfile`], and it
/// takes no argument, so an approval always carries the observation of the read
/// that made it.
pub(crate) struct DockerfileApprovalMatch {
    dockerfile: ProjectDockerfile,
    entry: InspectedSource,
    pin: SourcePin,
    observed: ObservedStore,
}

impl DockerfileApprovalMatch {
    pub(super) fn new(
        dockerfile: ProjectDockerfile,
        entry: InspectedSource,
        pin: SourcePin,
        observed: ObservedStore,
    ) -> Self {
        Self {
            dockerfile,
            entry,
            pin,
            observed,
        }
    }

    pub(crate) fn entry(&self) -> &InspectedSource {
        &self.entry
    }

    /// Consume the membership and the observation together.
    pub(crate) fn into_approved(self) -> ApprovedDockerfile {
        ApprovedDockerfile::new(self.dockerfile, self.pin, self.observed)
    }
}

impl fmt::Debug for DockerfileApprovalMatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DockerfileApprovalMatch")
            .field("entry", &self.entry)
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

/// One pending Dockerfile as the read found it (ADR-0087 D3).
///
/// Its `pending` candidate is the exact bytes the read hashed, so the review and
/// the eventual commit describe one read; a later change of the file cannot swap
/// them underneath it.
pub(crate) struct UnapprovedDockerfile {
    dockerfile: ProjectDockerfile,
    entry: InspectedSource,
    pending: PendingSource,
    observed: ObservedStore,
    retained_keys: std::collections::BTreeSet<PinRecordKey>,
}

impl UnapprovedDockerfile {
    pub(super) fn new(
        dockerfile: ProjectDockerfile,
        entry: InspectedSource,
        pending: PendingSource,
        observed: ObservedStore,
    ) -> Self {
        let retained_keys = dockerfile.retained_keys.clone();
        Self {
            dockerfile,
            entry,
            pending,
            observed,
            retained_keys,
        }
    }

    /// The inspection row this pending read reports.
    pub(crate) fn entry(&self) -> &InspectedSource {
        &self.entry
    }

    pub(crate) fn pending(&self) -> &PendingSource {
        &self.pending
    }

    pub(crate) fn hash(&self) -> ContentHash {
        self.entry.hash
    }

    pub(crate) fn reason(&self) -> PendingReason {
        self.pending.reason
    }

    pub(crate) fn project_config(&self) -> &Path {
        self.dockerfile.config()
    }

    pub(crate) fn store(&self) -> &ProjectTierPaths {
        &self.dockerfile.store
    }

    /// One pending candidate, revision-fenced, protecting every declared key.
    pub(crate) fn batch(&self) -> ReviewBatch<'_> {
        ReviewBatch {
            project_config: self.dockerfile.config(),
            observed: Some(self.observed),
            revision: Some(self.dockerfile.revision),
            entries: std::slice::from_ref(&self.entry),
            pending: std::slice::from_ref(&self.pending),
            all_declared_keys: &self.retained_keys,
        }
    }

    /// This launch's refusal: one line plus the complete approval advice.
    pub(crate) fn refusal(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "{}",
            dockerfile_pending_sentence(&self.dockerfile, &self.entry, &self.pending, false)
        )
    }

    /// The recovery advice every other no-consent outcome ends with (R13):
    /// declined, end of input, an oversized review and a read failure all print
    /// the same complete exact-set command a pending refusal prints.
    pub(crate) fn launch_advice(&self) -> String {
        dockerfile_advice(self.dockerfile.declared(), false)
    }

    /// `setup`'s refusal: the same sentence without the launch clause.
    pub(crate) fn for_setup(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "{}",
            dockerfile_pending_sentence(&self.dockerfile, &self.entry, &self.pending, true)
        )
    }
}

impl fmt::Debug for UnapprovedDockerfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnapprovedDockerfile")
            .field("entry", &self.entry)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for UnapprovedDockerfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&dockerfile_pending_sentence(
            &self.dockerfile,
            &self.entry,
            &self.pending,
            false,
        ))
    }
}

impl std::error::Error for UnapprovedDockerfile {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_pins::PinKey;

    fn parts(path: &str, bytes: &[u8]) -> ProjectDockerfileParts {
        ProjectDockerfileParts {
            config: PathBuf::from("/h/.config/agent-vm/projects/abc/config.toml"),
            store: ProjectTierPaths::uncaptured(PathBuf::from(
                "/h/.config/agent-vm/projects/abc/config.toml",
            )),
            key: PinRecordKey::dockerfile(
                PinKey::normalized(Path::new(path)).expect("a fixture path is a pin key"),
            ),
            path: PathBuf::from(path),
            scope: SourceScope::Checkout,
            bytes: bytes.to_vec(),
            context: std::fs::File::open("/")
                .expect("the filesystem root opens")
                .into(),
            context_identity: FileIdentity { dev: 1, ino: 2 },
            revision: ProjectRevision::of(FileIdentity { dev: 3, ino: 4 }, b"[project]\n"),
            declared: DeclaredPinInventory::default(),
            retained_keys: std::collections::BTreeSet::new(),
        }
    }

    #[test]
    fn the_constructor_derives_the_dockerfile_key_and_the_digest() {
        let one = ProjectDockerfile::new(parts("/w/Dockerfile", b"FROM scratch\n"));
        let same = ProjectDockerfile::new(parts("/w/Dockerfile", b"FROM scratch\n"));
        let other = ProjectDockerfile::new(parts("/w/Dockerfile", b"FROM busybox\n"));
        assert_eq!(one.key().purpose(), super::super::PinPurpose::Dockerfile);
        assert_eq!(one.hash(), ContentHash::of(b"FROM scratch\n"));
        assert_eq!(one, same);
        assert_ne!(one, other, "different bytes are a different Dockerfile");
        // The debug form never carries the reviewed text.
        assert!(!format!("{one:?}").contains("scratch"));
    }
}
