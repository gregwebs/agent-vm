//! Content pins for `trust = false` config sources (#736): the per-project
//! record of which SHA-256 digests of which source paths this user approved,
//! and the exact bytes each approval was given for.
//!
//! # Why the key is a normalized path and the value is a digest set
//!
//! A source is a *path* the project config names, and the file behind it may be
//! on several approved branches or revisions at once. Approval therefore
//! records, per normalized source path, a set of approved SHA-256 digests plus
//! the one most recently active, so switching between two already-approved
//! versions needs no prompt and a new version always does. The key is lexical
//! (`..` preserved) because the OS resolves `..` through symlinks the way the
//! user's spelling says; canonicalizing here would silently approve a different
//! file.
//!
//! # Why snapshots are not authority
//!
//! `pin-<store_id>-<sha256>.toml` holds the exact bytes an approval was given
//! for, so a review can show what changed. It is deliberately **not** an
//! authority record: every read re-hashes it, and a missing or tampered
//! snapshot only makes the diff unavailable. `pins.json` is the authority, and
//! only after directory-first ADR-0040 verification.
//!
//! # Why the generation is `store_id + reset_epoch`
//!
//! A monotonic epoch alone cannot distinguish a store that was reset from one
//! that was replaced wholesale, and a crash during a reset can leave the two
//! files disagreeing. Every unit of store authority is therefore a pair
//! `(store_id, reset_epoch)` recorded in `pins.json`, in the permanent
//! `pins.lock` header, and in each snapshot's name. A stale review, a stale
//! snapshot, or a store recreated under the same path can never match.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config_sources::{Declaration, SourceAlias, SourceEntry, SourceScope};
use crate::project_config::ProjectTierPaths;

use self::store::ObservedStore;

pub(crate) mod diff;
pub(crate) mod dockerfile;
pub(crate) mod prompt;
pub(crate) mod runtime_hook;
pub(crate) mod store;

#[cfg(test)]
mod tests;

/// The approved-hash manifest and its per-key last-active pointer (authority).
pub(crate) const PINS_FILE: &str = "pins.json";
/// The permanent coordination lock inode. Never unlinked, never renamed.
pub(crate) const LOCK_FILE: &str = "pins.lock";
/// Temporary-name prefix for pin-store atomic writes, distinct from the default
/// config writer's `.agent-vm-tmp-*` so neither store can sweep the other's
/// live temporaries.
pub(crate) const PIN_TMP_PREFIX: &str = ".agent-vm-pin-tmp-";
/// Distinct pinned `(source_path)` keys one project store may record.
///
/// Deliberately a *store* bound with its own name and value, separate from
/// `config_sources::MAX_DECLARED_SOURCES` (32), which bounds what a project
/// config may declare. Crossing this bound is a state-defence refusal, and it
/// must never be able to weaken the declaration bound.
pub(crate) const MAX_PINNED_KEYS: usize = 64;
/// Approved digests retained per key. The oldest inactive approvals are evicted
/// first; the active one and the current batch are always protected.
pub(crate) const MAX_APPROVED_PER_SOURCE: usize = 16;
/// Whole-manifest cap. Worst-case valid content is far below this.
pub(crate) const MAX_PIN_STORE_BYTES: u64 = 1_048_576;
/// A normalized pin key's length bound, matching the config path's own.
const MAX_PATH_BYTES: usize = 4096;
/// The fixed on-disk record written to `pins.lock` by one `pwrite`.
///
/// The longest schema text (`rotating` with two `u64::MAX` epochs) is 137
/// bytes; the record is space-padded and ends with one `\n` at byte 143 so a
/// reader can reject a torn or replaced header by shape alone.
pub(crate) const LOCK_HEADER_RECORD_BYTES: usize = 144;
/// Longer than this is not a lock header this build wrote.
pub(crate) const MAX_LOCK_HEADER_BYTES: usize = 256;
/// The snapshot cap: the same text a config source may be.
pub(crate) const MAX_SNAPSHOT_BYTES: u64 = 1_048_576;

/// SHA-256 of the exact bounded bytes a source read returned.
///
/// `Debug` is the documented `sha256:<hex>` spelling, not the 32 raw bytes: a
/// digest is the diagnostic this module prints, and the decimal byte array it
/// would otherwise render says nothing a person can use.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ContentHash([u8; 32]);

impl ContentHash {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(&digest);
        Self(hash)
    }

    pub(crate) fn hex(&self) -> String {
        hex_of(&self.0)
    }

    pub(crate) fn parse_hex(text: &str) -> Option<Self> {
        let bytes = hex_bytes::<32>(text)?;
        Some(Self(bytes))
    }

    /// `sha256:<64 lowercase hex>`, the spelling diagnostics use.
    pub(crate) fn parse_prefixed(text: &str) -> Option<Self> {
        Self::parse_hex(text.strip_prefix("sha256:")?)
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "sha256:{}", self.hex())
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "sha256:{}", self.hex())
    }
}

/// The exact project config a review read: its descriptor identity and the
/// digest of the bytes that were decoded.
///
/// A review is answered against one file, and the commit must not record an
/// approval under a different one (#739 finding 1).
/// `ProjectConfigStore::commit_fenced_pins` re-reads it through the admitted
/// store descriptor under both locks, so a replacement between the answer and
/// the commit refuses the whole batch instead of publishing approvals for bytes
/// nobody reviewed. A path alone cannot do that: the writer replaces the file by
/// rename, and a recreated path is a different revision even when it holds the
/// same bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProjectRevision {
    identity: crate::host_paths::FileIdentity,
    digest: ContentHash,
}

impl ProjectRevision {
    pub(crate) fn of(identity: crate::host_paths::FileIdentity, bytes: &[u8]) -> Self {
        Self {
            identity,
            digest: ContentHash::of(bytes),
        }
    }

    /// Compare a re-opened `config.toml` with the reviewed revision. `None` (absent, a
    /// symbolic link, not a regular file, unopenable) and replaced or rewritten bytes all
    /// refuse: the reviewed file is not the one a commit would approve under.
    pub(crate) fn verify_opened(
        &self,
        opened: Option<crate::host_paths::OpenedRegularFile>,
    ) -> Result<(), store::WriteError> {
        let Some(opened) = opened else {
            return Err(store::WriteError::ConfigReplaced);
        };
        if opened.identity() != self.identity {
            return Err(store::WriteError::ConfigReplaced);
        }
        let Ok(bytes) = opened.read_bounded(crate::config::MAX_CONFIG_FILE_BYTES) else {
            return Err(store::WriteError::ConfigReplaced);
        };
        if ContentHash::of(&bytes) != self.digest {
            return Err(store::WriteError::ConfigReplaced);
        }
        Ok(())
    }
}

/// 128 bits minted from the OS CSPRNG: the unforgeable half of a generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct StoreId([u8; 16]);

impl StoreId {
    pub(crate) fn generate() -> anyhow::Result<Self> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|error| anyhow::anyhow!("getting a store id: {error}"))?;
        Ok(Self(bytes))
    }

    pub(crate) fn hex(&self) -> String {
        hex_of(&self.0)
    }

    pub(crate) fn parse_hex(text: &str) -> Option<Self> {
        hex_bytes::<16>(text).map(Self)
    }
}

/// One store's authority identity: which store (128 bits) and which reset of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LiveGeneration {
    pub(crate) store_id: StoreId,
    /// `>= 1`. First creation writes `1`; every reset writes at least `2`.
    pub(crate) reset_epoch: u64,
}

impl LiveGeneration {
    /// The next epoch, or a refusal at `u64::MAX` rather than a wrap or a
    /// reused value. Every epoch comparison in this module goes through this.
    pub(crate) fn checked_next_epoch(self) -> Result<u64, EpochExhausted> {
        self.reset_epoch
            .checked_add(1)
            .ok_or(EpochExhausted)
            .map(|next| next.max(2))
    }
}

/// `reset_epoch` cannot be incremented; the caller must quiesce and start over.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EpochExhausted;

/// A normalized lexical absolute UTF-8 path: the pin key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PinKey(String);

impl PinKey {
    /// The key for a `[[sources]]` entry's already-resolved path.
    ///
    /// Normalizes once more (an entry built by hand must not be able to create a
    /// second spelling) and refuses a path no pin record could name.
    pub(crate) fn for_source(path: &Path) -> Result<Self, KeyRefusal> {
        Self::normalized(path)
    }

    /// The key for any pinned file the project config names (ADR-0087 D6): the
    /// same lexical rule as a source, because a pin key is a path and not a
    /// source field.
    pub(crate) fn normalized(path: &Path) -> Result<Self, KeyRefusal> {
        let Some(text) = path.to_str() else {
            return Err(KeyRefusal::NotUtf8);
        };
        let normalized = crate::config_sources::normalize_lexical_absolute(Path::new(text))
            .ok_or(KeyRefusal::NotNormalized)?;
        let Some(normalized) = normalized.to_str() else {
            return Err(KeyRefusal::NotUtf8);
        };
        Self::validate(normalized)
    }

    /// The key from bytes already stored in `pins.json`.
    ///
    /// Also requires the stored spelling to equal its own normal form, so a
    /// hand-edited `/a//b` cannot become a second key for `/a/b`.
    pub(crate) fn from_stored(text: &str) -> Result<Self, KeyRefusal> {
        Self::validate(text)
    }

    fn validate(text: &str) -> Result<Self, KeyRefusal> {
        if text.len() > MAX_PATH_BYTES {
            return Err(KeyRefusal::TooLong);
        }
        if text.chars().any(char::is_control) {
            return Err(KeyRefusal::Control);
        }
        let normalized = crate::config_sources::normalize_lexical_absolute(Path::new(text))
            .ok_or(KeyRefusal::NotNormalized)?;
        // Compared as raw bytes: `Path` equality treats `//` and a trailing
        // `/.` as equal to their normal form, which is exactly how two keys
        // could disagree about their own spelling.
        if normalized.as_os_str().as_encoded_bytes() != text.as_bytes() {
            return Err(KeyRefusal::NotNormalized);
        }
        Ok(Self(text.to_owned()))
    }

    pub(crate) fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PinKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a pinned file is for (ADR-0087 Decision 1).
///
/// One store holds both kinds, and the kind is part of the record's identity:
/// the same path may be a `[[sources]]` entry and the project's Dockerfile at
/// once, and neither approval may count as the other's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PinPurpose {
    Source,
    Dockerfile,
    RuntimeHook,
}

/// One record's identity in the pin store: what the pinned file is for, and its
/// normalized lexical path.
///
/// Deliberately not `Display` and deliberately without a path accessor for
/// diagnostics: a user-facing line names a pinned file through its typed alias
/// and its escaped lexical path ([`PinSubjectDisplay`]), so `:dockerfile` and a
/// source named `dockerfile` can never be confused in output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PinRecordKey {
    purpose: PinPurpose,
    path: PinKey,
}

impl PinRecordKey {
    pub(crate) fn source(path: PinKey) -> Self {
        Self {
            purpose: PinPurpose::Source,
            path,
        }
    }

    pub(crate) fn dockerfile(path: PinKey) -> Self {
        Self {
            purpose: PinPurpose::Dockerfile,
            path,
        }
    }

    pub(crate) fn runtime_hook(path: PinKey) -> Self {
        Self {
            purpose: PinPurpose::RuntimeHook,
            path,
        }
    }

    pub(crate) fn purpose(&self) -> PinPurpose {
        self.purpose
    }

    /// The lexical path, for store comparisons and for the display value a
    /// diagnostic is built from — never rendered by itself.
    pub(crate) fn path(&self) -> &PinKey {
        &self.path
    }
}

/// Why a path cannot be a pin key. Fixed clauses: a key is never echoed in a
/// diagnostic until the caller has escaped it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyRefusal {
    NotUtf8,
    NotNormalized,
    TooLong,
    Control,
}

impl KeyRefusal {
    /// The clause after `sources[N].path: ` in a load diagnostic.
    pub(crate) fn clause(self) -> &'static str {
        match self {
            Self::NotUtf8 => "the source path is not valid UTF-8, so agent-vm cannot pin it",
            Self::NotNormalized => {
                "the source path is not in normalized absolute form, so agent-vm cannot pin it"
            }
            Self::TooLong => "the source path is longer than 4096 bytes, so agent-vm cannot pin it",
            Self::Control => {
                "the source path contains a control character, so agent-vm cannot pin it"
            }
        }
    }

    /// The same clause for the project `dockerfile` (ADR-0087 R4), so its
    /// declaration is refused with a typed value-free error instead of a panic
    /// ([`Self::clause`] names a source because that is its caller).
    pub(crate) fn dockerfile_clause(self) -> &'static str {
        match self {
            Self::NotUtf8 => "the Dockerfile path is not valid UTF-8, so agent-vm cannot pin it",
            Self::NotNormalized => {
                "the Dockerfile path is not in normalized absolute form, so agent-vm cannot pin it"
            }
            Self::TooLong => {
                "the Dockerfile path is longer than 4096 bytes, so agent-vm cannot pin it"
            }
            Self::Control => {
                "the Dockerfile path contains a control character, so agent-vm cannot pin it"
            }
        }
    }

    pub(crate) fn runtime_hook_clause(self) -> &'static str {
        match self {
            Self::NotUtf8 => "the runtime hook path is not valid UTF-8, so agent-vm cannot pin it",
            Self::NotNormalized => {
                "the runtime hook path is not in normalized absolute form, so agent-vm cannot pin it"
            }
            Self::TooLong => {
                "the runtime hook path is longer than 4096 bytes, so agent-vm cannot pin it"
            }
            Self::Control => {
                "the runtime hook path contains a control character, so agent-vm cannot pin it"
            }
        }
    }
}

/// How one pinned file is named on a command line and in review output.
///
/// One alias type for every pinned file, so `config diff`, `config approve
/// --expect` and the review transcript take and print one spelling instead of a
/// per-kind grammar. A source keeps its own validated `[[sources]]` name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum PinAlias {
    Source(SourceAlias),
    /// The project config's Dockerfile (ADR-0087 D3): the one alias no
    /// `[[sources]]` entry can spell, so a source named `dockerfile` and
    /// `:dockerfile` stay distinct everywhere.
    Dockerfile,
    /// The fixed project runtime hook (#804): a purpose-qualified alias no
    /// source can spell, just like `:dockerfile`.
    RuntimeHook,
}

impl PinAlias {
    /// The Dockerfile's alias, exactly as a command line writes it.
    pub(crate) const DOCKERFILE: &'static str = ":dockerfile";
    /// The runtime hook's alias, exactly as a command line writes it.
    pub(crate) const RUNTIME_HOOK: &'static str = ":runtime-hook";

    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Source(alias) => alias.as_str(),
            Self::Dockerfile => Self::DOCKERFILE,
            Self::RuntimeHook => Self::RUNTIME_HOOK,
        }
    }

    /// The one alias grammar `config diff` and `config approve --expect` take:
    /// `:dockerfile`, `:runtime-hook`, or a `[[sources]]` name.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        if raw == Self::DOCKERFILE {
            return Some(Self::Dockerfile);
        }
        if raw == Self::RUNTIME_HOOK {
            return Some(Self::RuntimeHook);
        }
        SourceAlias::parse(raw).map(Self::Source)
    }
}

impl fmt::Display for PinAlias {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What one pinned file is: the metadata a review and a refusal describe it by.
///
/// The per-source `alias`/`declared`/`allow` triple, named as a value so one
/// review path describes a pinned file without a second transcript per kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PinSubject {
    Source {
        alias: SourceAlias,
        declared: Declaration,
        allow: bool,
    },
    /// The project config's `dockerfile` (ADR-0087): named by one fixed phrase,
    /// because no `[[sources]]` entry can produce it.
    Dockerfile,
    /// The fixed project runtime hook (#804): named by its own phrase, never
    /// called a source.
    RuntimeHook,
}

/// The kind half of a [`PinSubject`], for wording that must distinguish
/// source, Dockerfile and runtime hook without repeating a match at every call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PinSubjectKind {
    Source,
    Dockerfile,
    RuntimeHook,
}

/// The counts of each pinned-file kind in one review, for the shared noun and
/// question wording.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PinKinds {
    pub(crate) sources: usize,
    pub(crate) dockerfiles: usize,
    pub(crate) runtime_hooks: usize,
}

impl PinKinds {
    pub(crate) fn of(kinds: impl IntoIterator<Item = PinSubjectKind>) -> Self {
        let mut counts = Self::default();
        for kind in kinds {
            match kind {
                PinSubjectKind::Source => counts.sources += 1,
                PinSubjectKind::Dockerfile => counts.dockerfiles += 1,
                PinSubjectKind::RuntimeHook => counts.runtime_hooks += 1,
            }
        }
        counts
    }

    pub(crate) fn total(self) -> usize {
        self.sources + self.dockerfiles + self.runtime_hooks
    }

    pub(crate) fn all_sources(self) -> bool {
        self.sources > 0 && self.dockerfiles == 0 && self.runtime_hooks == 0
    }

    pub(crate) fn single_kind(self) -> Option<PinSubjectKind> {
        if self.total() != 1 {
            return None;
        }
        if self.sources == 1 {
            Some(PinSubjectKind::Source)
        } else if self.dockerfiles == 1 {
            Some(PinSubjectKind::Dockerfile)
        } else {
            Some(PinSubjectKind::RuntimeHook)
        }
    }

    /// `source`, `dockerfile`, `runtime hook` or `file`, from the kinds one
    /// review showed.
    #[allow(dead_code)]
    pub(crate) fn noun(self) -> &'static str {
        match (
            self.sources > 0,
            self.dockerfiles > 0,
            self.runtime_hooks > 0,
        ) {
            (true, false, false) => "source",
            (false, true, false) => "dockerfile",
            (false, false, true) => "runtime hook",
            _ => "file",
        }
    }
}

impl PinSubject {
    pub(crate) fn is_dockerfile(&self) -> bool {
        matches!(self, Self::Dockerfile)
    }

    pub(crate) fn kind(&self) -> PinSubjectKind {
        match self {
            Self::Source { .. } => PinSubjectKind::Source,
            Self::Dockerfile => PinSubjectKind::Dockerfile,
            Self::RuntimeHook => PinSubjectKind::RuntimeHook,
        }
    }

    pub(crate) fn alias(&self) -> PinAlias {
        match self {
            Self::Source { alias, .. } => PinAlias::Source(alias.clone()),
            Self::Dockerfile => PinAlias::Dockerfile,
            Self::RuntimeHook => PinAlias::RuntimeHook,
        }
    }

    /// `{declaration} {alias}`: the subject half of a refusal's line.
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Source {
                alias, declared, ..
            } => format!("{declared} {alias}"),
            Self::Dockerfile => format!("project dockerfile {}", PinAlias::DOCKERFILE),
            Self::RuntimeHook => format!("project runtime hook {}", PinAlias::RUNTIME_HOOK),
        }
    }

    #[cfg(test)]
    pub(crate) fn source_for_test(alias: &str, declared: Declaration, allow: bool) -> Self {
        Self::Source {
            alias: SourceAlias::for_test(alias),
            declared,
            allow,
        }
    }
}

/// A pinned file named for a diagnostic: its typed alias and its lexical path.
///
/// Every user-facing line about a pinned file is built from one of these, so no
/// diagnostic has to turn a store key back into a path (which would print the
/// store's spelling of `:dockerfile` and could not escape it), and the record
/// key travels beside the human spelling for the store call that follows.
pub(crate) struct PinSubjectDisplay {
    alias: PinAlias,
    path: PathBuf,
    key: PinRecordKey,
}

impl PinSubjectDisplay {
    pub(crate) fn new(alias: PinAlias, path: PathBuf, key: PinRecordKey) -> Self {
        Self { alias, path, key }
    }

    pub(crate) fn alias(&self) -> &PinAlias {
        &self.alias
    }

    /// The escaped lexical path, as a diagnostic renders it.
    pub(crate) fn escaped_path(&self) -> String {
        diff::escape_review_line(self.path.as_os_str().as_encoded_bytes())
    }

    /// The same path in `one_line::quoted_path` form, for the sentences that
    /// wrap it in a quoted `config: "path":` frame.
    pub(crate) fn quoted_path(&self) -> String {
        crate::one_line::quoted_path(&self.path).to_string()
    }

    /// The record key: for the store, never for output.
    pub(crate) fn key(&self) -> &PinRecordKey {
        &self.key
    }
}

impl Clone for PinSubjectDisplay {
    fn clone(&self) -> Self {
        Self {
            alias: self.alias.clone(),
            path: self.path.clone(),
            key: self.key.clone(),
        }
    }
}

impl fmt::Debug for PinSubjectDisplay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PinSubjectDisplay")
            .field("alias", &self.alias)
            .field("path", &self.path)
            .field("key", &self.key)
            .finish()
    }
}

impl PartialEq for PinSubjectDisplay {
    fn eq(&self, other: &Self) -> bool {
        self.alias == other.alias && self.path == other.path && self.key == other.key
    }
}

impl Eq for PinSubjectDisplay {}

impl PartialOrd for PinSubjectDisplay {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PinSubjectDisplay {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.alias
            .cmp(&other.alias)
            .then_with(|| self.path.cmp(&other.path))
    }
}

/// The snapshot's file name for one generation and digest.
///
/// The store id in the name is what makes a snapshot from a reset or recreated
/// store unreachable: `ENOENT`, never a wrong baseline.
pub(crate) fn snapshot_name(store_id: StoreId, hash: &ContentHash) -> String {
    format!("pin-{}-{}.toml", store_id.hex(), hash.hex())
}

/// Case-insensitive `pin-<32 hex>-<64 hex>.toml`, so an APFS case variant of a
/// live snapshot still joins the ADR-0038 one-link guard.
pub(crate) fn is_snapshot_name(name: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Some(text) = std::str::from_utf8(name.as_bytes()).ok() else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("pin-")
        .and_then(|rest| rest.strip_suffix(".toml"))
    else {
        return false;
    };
    let mut parts = rest.split('-');
    let (Some(id), Some(hash), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    id.len() == 32
        && hash.len() == 64
        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// One decoded and schema-validated `pins.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Current {
    generation: LiveGeneration,
    records: std::collections::BTreeMap<PinRecordKey, KeyState>,
}

/// An approved digest and the two clock facts the review UI reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Approval {
    pub(crate) hash: ContentHash,
    pub(crate) approved_ms: i64,
    pub(crate) active_ms: i64,
}

/// One source path's approved digests plus the last-active pointer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyState {
    pub(crate) active: ContentHash,
    pub(crate) approved: Vec<Approval>,
}

impl KeyState {
    fn is_approved(&self, hash: &ContentHash) -> bool {
        self.approved.iter().any(|approval| approval.hash == *hash)
    }

    fn approval_mut(&mut self, hash: &ContentHash) -> Option<&mut Approval> {
        self.approved
            .iter_mut()
            .find(|approval| approval.hash == *hash)
    }
}

impl Current {
    pub(crate) fn empty(generation: LiveGeneration) -> Self {
        Self {
            generation,
            records: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn generation(&self) -> LiveGeneration {
        self.generation
    }

    pub(crate) fn records(&self) -> &std::collections::BTreeMap<PinRecordKey, KeyState> {
        &self.records
    }

    pub(crate) fn key_state(&self, key: &PinRecordKey) -> Option<&KeyState> {
        self.records.get(key)
    }

    pub(crate) fn is_approved(&self, key: &PinRecordKey, hash: &ContentHash) -> bool {
        self.records
            .get(key)
            .is_some_and(|state| state.is_approved(hash))
    }

    /// What one read's digest means for this (purpose, path) identity (R6).
    pub(crate) fn lookup(&self, key: &PinRecordKey, hash: &ContentHash) -> Lookup {
        match self.records.get(key) {
            Some(state) if state.is_approved(hash) => Lookup::Approved {
                active: state.active == *hash,
            },
            Some(state) => Lookup::Unapproved(PendingReason::Changed {
                last_active: state.active,
            }),
            None => Lookup::Unapproved(PendingReason::NeverApproved),
        }
    }

    /// Record a launch's active digest. A missing or evicted key/approval is
    /// **not** recreated: activation is not an approval.
    pub(crate) fn mark_active(
        &mut self,
        key: &PinRecordKey,
        hash: &ContentHash,
        now_ms: i64,
    ) -> bool {
        let Some(state) = self.records.get_mut(key) else {
            return false;
        };
        if !state.is_approved(hash) {
            return false;
        }
        if state.active == *hash {
            return true;
        }
        state.active = *hash;
        if let Some(approval) = state.approval_mut(hash) {
            approval.active_ms = now_ms;
        }
        true
    }

    /// Decode strict JSON, dispatching on `v` alone (ADR-0087 R11, #804).
    ///
    /// V1, v2 and v3 have separate decoders and never retry as one another: a
    /// newer-version file this build cannot read is damage, not a legacy store.
    /// Only a version above this build's own is `Newer`, so a v1/v2 store stays
    /// readable (v2 cannot name a runtime-hook purpose) and the first mutating
    /// transaction republishes it as v3.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, DecodeFailure> {
        #[derive(Deserialize)]
        struct VersionProbe {
            v: u32,
        }
        let probe: VersionProbe =
            serde_json::from_slice(bytes).map_err(|_| DecodeFailure::Undecodable)?;
        match probe.v {
            LEGACY_SCHEMA_VERSION => {
                let file: RawPinFileV1 =
                    serde_json::from_slice(bytes).map_err(|_| DecodeFailure::Undecodable)?;
                Self::from_v1(file).map_err(DecodeFailure::Invalid)
            }
            V2_SCHEMA_VERSION => {
                let file: RawPinFileV2 =
                    serde_json::from_slice(bytes).map_err(|_| DecodeFailure::Undecodable)?;
                Self::from_v2(file).map_err(DecodeFailure::Invalid)
            }
            SCHEMA_VERSION => {
                let file: RawPinFileV3 =
                    serde_json::from_slice(bytes).map_err(|_| DecodeFailure::Undecodable)?;
                Self::from_v3(file).map_err(DecodeFailure::Invalid)
            }
            v if v > SCHEMA_VERSION => Err(DecodeFailure::Newer { v }),
            v => Err(DecodeFailure::OlderVersion(v)),
        }
    }

    /// A v1 store names paths only, so every record it holds is a source. A
    /// literal `/:dockerfile/…` path in v1 is a source path and never
    /// authorizes a Dockerfile record.
    fn from_v1(file: RawPinFileV1) -> Result<Self, &'static str> {
        let generation = decode_generation(&file.store_id, file.reset_epoch)?;
        if file.sources.len() > MAX_PINNED_KEYS {
            return Err("more than 64 pinned keys");
        }
        let mut records = Vec::with_capacity(file.sources.len());
        for record in file.sources {
            let (path, line) = record.into_line();
            let key = PinRecordKey::source(
                PinKey::from_stored(&path)
                    .map_err(|_| "a pinned path is not normalized absolute UTF-8")?,
            );
            records.push((key, line));
        }
        Self::from_lines(generation, records)
    }

    fn from_v2(file: RawPinFileV2) -> Result<Self, &'static str> {
        let generation = decode_generation(&file.store_id, file.reset_epoch)?;
        if file.records.len() > MAX_PINNED_KEYS {
            return Err("more than 64 pinned keys");
        }
        let mut records = Vec::with_capacity(file.records.len());
        for record in file.records {
            let path = PinKey::from_stored(&record.path)
                .map_err(|_| "a pinned path is not normalized absolute UTF-8")?;
            let key = PinRecordKey {
                purpose: record.purpose.into_purpose(),
                path,
            };
            records.push((
                key,
                RawLine {
                    active: record.active,
                    approved: record.approved,
                },
            ));
        }
        Self::from_lines(generation, records)
    }

    fn from_v3(file: RawPinFileV3) -> Result<Self, &'static str> {
        let generation = decode_generation(&file.store_id, file.reset_epoch)?;
        if file.records.len() > MAX_PINNED_KEYS {
            return Err("more than 64 pinned keys");
        }
        let mut records = Vec::with_capacity(file.records.len());
        for record in file.records {
            let path = PinKey::from_stored(&record.path)
                .map_err(|_| "a pinned path is not normalized absolute UTF-8")?;
            let key = PinRecordKey {
                purpose: record.purpose,
                path,
            };
            records.push((
                key,
                RawLine {
                    active: record.active,
                    approved: record.approved,
                },
            ));
        }
        Self::from_lines(generation, records)
    }

    /// The one validation of record contents, shared by both wire versions.
    fn from_lines(
        generation: LiveGeneration,
        lines: Vec<(PinRecordKey, RawLine)>,
    ) -> Result<Self, &'static str> {
        let mut records = std::collections::BTreeMap::new();
        for (key, line) in lines {
            if records.contains_key(&key) {
                return Err("a duplicate (purpose, path) record");
            }
            if line.approved.is_empty() {
                return Err("a pin has no approved digests");
            }
            if line.approved.len() > MAX_APPROVED_PER_SOURCE {
                return Err("a pin has more than 16 approved digests");
            }
            let active = ContentHash::parse_hex(&line.active)
                .ok_or("a last-active hash is not 64 lowercase hex")?;
            let mut approved: Vec<Approval> = Vec::with_capacity(line.approved.len());
            for raw in line.approved {
                let hash = ContentHash::parse_hex(&raw.sha256)
                    .ok_or("an approved hash is not 64 lowercase hex")?;
                if approved.iter().any(|approval| approval.hash == hash) {
                    return Err("a pin repeats an approved digest");
                }
                if raw.approved_ms < 0 || raw.active_ms < 0 {
                    return Err("an approval clock is negative");
                }
                approved.push(Approval {
                    hash,
                    approved_ms: raw.approved_ms,
                    active_ms: raw.active_ms,
                });
            }
            if !approved.iter().any(|approval| approval.hash == active) {
                return Err("a pin's active hash is not one of its approved digests");
            }
            records.insert(key, KeyState { active, approved });
        }
        Ok(Self {
            generation,
            records,
        })
    }

    /// Canonical compact JSON v3: records sorted by `(purpose, path)`,
    /// approvals by digest. Every column, including the purpose, is written for
    /// every record; an older binary reads the v3 boundary as `Newer` and
    /// refuses the store rather than misreading it.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, EncodeFailure> {
        if self.records.len() > MAX_PINNED_KEYS {
            return Err(EncodeFailure::TooManyKeys);
        }
        let mut raw = RawPinFileV3 {
            v: SCHEMA_VERSION,
            store_id: self.generation.store_id.hex(),
            reset_epoch: self.generation.reset_epoch,
            records: Vec::with_capacity(self.records.len()),
        };
        for (key, state) in &self.records {
            if state.approved.is_empty() {
                return Err(EncodeFailure::EmptyApprovals);
            }
            if state.approved.len() > MAX_APPROVED_PER_SOURCE {
                return Err(EncodeFailure::TooManyApprovals);
            }
            if !state.is_approved(&state.active) {
                return Err(EncodeFailure::ActiveNotApproved);
            }
            let mut approved: Vec<RawApproval> = state
                .approved
                .iter()
                .map(|approval| RawApproval {
                    sha256: approval.hash.hex(),
                    approved_ms: approval.approved_ms,
                    active_ms: approval.active_ms,
                })
                .collect();
            approved.sort_by(|left, right| left.sha256.cmp(&right.sha256));
            raw.records.push(RawRecordV3 {
                purpose: key.purpose,
                path: key.path.as_str().to_owned(),
                active: state.active.hex(),
                approved,
            });
        }
        let bytes = serde_json::to_vec(&raw).map_err(|_| EncodeFailure::Serialize)?;
        if bytes.len() as u64 > MAX_PIN_STORE_BYTES {
            return Err(EncodeFailure::TooLarge);
        }
        Ok(bytes)
    }
}

/// The version this build writes, and the newest it reads. The bounded readers
/// classify an oversized manifest by this boundary too, so "too large" and
/// "written by a newer agent-vm" cannot disagree between the decoder and them.
pub(crate) const SCHEMA_VERSION: u32 = 3;
/// The v2 schema: purpose-qualified records, but no `runtime_hook` purpose.
pub(crate) const V2_SCHEMA_VERSION: u32 = 2;
/// The oldest legacy version still readable; its records are all sources.
pub(crate) const LEGACY_SCHEMA_VERSION: u32 = 1;

fn decode_generation(store_id: &str, reset_epoch: u64) -> Result<LiveGeneration, &'static str> {
    if reset_epoch < 1 {
        return Err("reset_epoch is zero");
    }
    let store_id = StoreId::parse_hex(store_id).ok_or("store_id is not 32 lowercase hex")?;
    Ok(LiveGeneration {
        store_id,
        reset_epoch,
    })
}

/// Why a `pins.json` byte sequence is not a store this build reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DecodeFailure {
    Newer { v: u32 },
    OlderVersion(u32),
    Undecodable,
    Invalid(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EncodeFailure {
    TooManyKeys,
    TooManyApprovals,
    EmptyApprovals,
    ActiveNotApproved,
    TooLarge,
    Serialize,
}

/// Why one read's digest needs review (R6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingReason {
    NeverApproved,
    Changed { last_active: ContentHash },
}

/// One selected project Dockerfile's pin, as a read-only view reports it (R22).
///
/// `Selected(PinState)` is the only `TierPinObservation` variant that reads the
/// Dockerfile store; `config show` and an overriding launch never get here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PinState {
    /// The digest is approved; `active` is whether it is the key's recorded
    /// last-active one.
    Approved { hash: ContentHash, active: bool },
    Pending {
        hash: ContentHash,
        reason: PendingReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Approved { active: bool },
    Unapproved(PendingReason),
}

/// One v1 `pins.json`, strictly: a map from path to approvals, so every record
/// it can express is a source.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawPinFileV1 {
    v: u32,
    store_id: String,
    reset_epoch: u64,
    sources: Vec<RawRecordV1>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawRecordV1 {
    path: String,
    active: String,
    approved: Vec<RawApproval>,
}

impl RawRecordV1 {
    fn into_line(self) -> (String, RawLine) {
        (
            self.path,
            RawLine {
                active: self.active,
                approved: self.approved,
            },
        )
    }
}

/// One v2 `pins.json`, strictly. Its purpose vocabulary predates the runtime
/// hook, so a v2 manifest naming `runtime_hook` is refused rather than read as a
/// different kind.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawPinFileV2 {
    v: u32,
    store_id: String,
    reset_epoch: u64,
    records: Vec<RawRecordV2>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum RawPurposeV2 {
    Source,
    Dockerfile,
}

impl RawPurposeV2 {
    fn into_purpose(self) -> PinPurpose {
        match self {
            Self::Source => PinPurpose::Source,
            Self::Dockerfile => PinPurpose::Dockerfile,
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawRecordV2 {
    purpose: RawPurposeV2,
    path: String,
    active: String,
    approved: Vec<RawApproval>,
}

/// One v3 `pins.json`, strictly: full purpose-qualified records including the
/// runtime hook.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawPinFileV3 {
    v: u32,
    store_id: String,
    reset_epoch: u64,
    records: Vec<RawRecordV3>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawRecordV3 {
    purpose: PinPurpose,
    path: String,
    active: String,
    approved: Vec<RawApproval>,
}

/// The approved/active half of one record, identical in both wire versions.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawLine {
    active: String,
    approved: Vec<RawApproval>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RawApproval {
    sha256: String,
    approved_ms: i64,
    active_ms: i64,
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("writing into a String cannot fail");
    }
    text
}

/// Exactly `N` lowercase hex bytes; uppercase, short and long spellings are all
/// different values, and only the canonical one is accepted.
fn hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        let pair = &text[index * 2..index * 2 + 2];
        if !pair
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// A digest a store read could not produce, mapped to a review-only reason:
/// never authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unavailable {
    Missing,
    NotTrusted(crate::config_authority::AuthorityRefusal),
    NotAFile,
    TooLarge,
    NotUtf8,
    HashMismatch,
    Unreadable(String),
}

impl Unavailable {
    pub(crate) fn reason(&self) -> String {
        match self {
            Self::Missing => "missing".to_owned(),
            Self::NotTrusted(refusal) => format!(
                "not trusted: {}",
                crate::authority_manifest::refusal_clause(refusal)
            ),
            Self::NotAFile => "not a regular file".to_owned(),
            Self::TooLarge => format!("larger than {MAX_SNAPSHOT_BYTES} byte(s)"),
            Self::NotUtf8 => "not valid UTF-8".to_owned(),
            Self::HashMismatch => "contents do not match its SHA-256".to_owned(),
            Self::Unreadable(error) => format!("could not be read ({error})"),
        }
    }
}

// ---------------------------------------------------------------------------
// The load seam: read the store once, decide every `trust = false` source, and
// describe what still needs review (#736 phase 4).
// ---------------------------------------------------------------------------

/// One approved digest and the key it was approved for.
///
/// Constructed only by [`ApprovedHashMatch`], so a report cannot name a pin the
/// policy never looked up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourcePin {
    key: PinRecordKey,
    hash: ContentHash,
    active: bool,
}

impl SourcePin {
    pub(crate) fn key(&self) -> &PinRecordKey {
        &self.key
    }

    pub(crate) fn hash(&self) -> ContentHash {
        self.hash
    }

    /// Whether this digest is the key's recorded last-active one.
    pub(crate) fn active(&self) -> bool {
        self.active
    }
}

/// One verified membership of a digest in a key's approved set.
///
/// This is the non-forgeable witness [`crate::config_authority::ApprovedSourceContent`]
/// demands: the type is public to the crate so that signature can name it, but
/// its constructor lives in this private module and only ever runs after a
/// [`Current`] lookup. No crate code can pair arbitrary bytes with a
/// `SourcePin`; it must present a match this module observed.
mod match_witness {
    use super::{ContentHash, Current, Lookup, PinRecordKey, SourcePin};

    pub(crate) struct ApprovedHashMatch {
        key: PinRecordKey,
        hash: ContentHash,
        active: bool,
    }

    impl ApprovedHashMatch {
        /// The one constructor: the lookup itself decides membership.
        pub(super) fn find(
            current: &Current,
            key: &PinRecordKey,
            hash: &ContentHash,
        ) -> Option<Self> {
            match current.lookup(key, hash) {
                Lookup::Approved { active } => Some(Self {
                    key: key.clone(),
                    hash: *hash,
                    active,
                }),
                Lookup::Unapproved(_) => None,
            }
        }

        pub(crate) fn pin(&self) -> SourcePin {
            SourcePin {
                key: self.key.clone(),
                hash: self.hash,
                active: self.active,
            }
        }

        /// The same membership projected onto the key/hash the caller already
        /// holds, refusing a witness observed for a different pair.
        pub(super) fn pin_for(&self, key: &PinRecordKey, hash: &ContentHash) -> Option<SourcePin> {
            if &self.key == key && self.hash == *hash {
                Some(SourcePin {
                    key: key.clone(),
                    hash: *hash,
                    active: self.active,
                })
            } else {
                None
            }
        }
    }
}

pub(crate) use dockerfile::{
    ApprovedDockerfile, DeclaredPinInventory, HeldContext, ProjectDockerfile, UnapprovedDockerfile,
};
pub(crate) use match_witness::ApprovedHashMatch;
pub(crate) use runtime_hook::{
    ApprovedRuntimeHook, IgnoredRuntimeHookProbe, MAX_RUNTIME_HOOK_BYTES, ProjectRuntimeHook,
    RUNTIME_HOOK_FILE, RuntimeHookLookup, RuntimeHookScript, probe_runtime_hook,
};

/// One pinned source awaiting approval: the exact bytes that were read, and
/// everything a review needs to describe them without reopening the path.
///
/// The review re-hashes `candidate`, so a `PendingSource` that outlived its
/// read cannot present different bytes to the diff and to the commit.
///
/// # No bytes in `Debug`
///
/// B6 says pending and snapshot bytes never reach a debug, error or log path,
/// and `Debug` is what a panic, a backtrace and a failed assertion print. The
/// manual [`fmt::Debug`] below names the identity and the digest and redacts
/// the content itself; the review transcript and the stored snapshot are the two
/// deliberate places the exact text appears.
#[allow(dead_code)] // `pins_cmd`'s review reads the metadata methods
#[derive(Clone)]
pub(crate) struct PendingSource {
    pub(crate) subject: PinSubject,
    pub(crate) scope: SourceScope,
    /// The lexical path the read named, escaped for every diagnostic. Kept
    /// beside the record key so no message turns a store key back into a path.
    pub(crate) display_path: PathBuf,
    pub(crate) key: PinRecordKey,
    pub(crate) hash: ContentHash,
    pub(crate) reason: PendingReason,
    pub(crate) candidate: Vec<u8>,
}

impl fmt::Debug for PendingSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingSource")
            .field("subject", &self.subject)
            .field("scope", &self.scope)
            .field("display_path", &self.display_path)
            .field("key", &self.key)
            .field("hash", &self.hash)
            .field("reason", &self.reason)
            .field("candidate", &RedactedBytes(self.candidate.len()))
            .finish()
    }
}

/// `n` bytes of source or snapshot text, deliberately not rendered.
///
/// Shared with [`store::DiffState`] and [`store::ApprovalCandidate`], which
/// carry the same class of bytes.
pub(crate) struct RedactedBytes(pub(crate) usize);

impl fmt::Debug for RedactedBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "<redacted {} byte(s)>", self.0)
    }
}

#[cfg(test)]
impl PendingSource {
    /// The fixture the phase-3 review tests need: one key and one candidate,
    /// with the metadata no diff assertion reads.
    pub(crate) fn for_tests(key: PinKey, candidate: Vec<u8>) -> Self {
        Self {
            subject: PinSubject::Source {
                alias: SourceAlias::for_test("repo"),
                declared: Declaration::Entry(0),
                allow: false,
            },
            scope: SourceScope::Checkout,
            display_path: PathBuf::from(key.as_str()),
            hash: ContentHash::of(&candidate),
            key: PinRecordKey::source(key),
            reason: PendingReason::NeverApproved,
            candidate,
        }
    }
}

#[allow(dead_code)] // the review and commit read these
impl PendingSource {
    /// The record key the review and the commit name.
    pub(crate) fn key(&self) -> &PinRecordKey {
        &self.key
    }

    /// This pending read as the display value a diagnostic renders.
    pub(crate) fn display(&self) -> PinSubjectDisplay {
        PinSubjectDisplay::new(
            self.subject.alias(),
            self.display_path.clone(),
            self.key.clone(),
        )
    }

    /// The exact bytes that were read, hashed and offered for review.
    pub(crate) fn candidate(&self) -> &[u8] {
        &self.candidate
    }

    pub(crate) fn reason(&self) -> PendingReason {
        self.reason
    }
}

/// One `trust = false` source's inspection outcome, approved or pending.
#[derive(Clone, Debug)]
#[allow(dead_code)] // `pins_cmd` and `doctor` read the inspection detail
pub(crate) struct InspectedSource {
    pub(crate) subject: PinSubject,
    pub(crate) scope: SourceScope,
    /// The lexical path this read opened, for every diagnostic (see
    /// [`PendingSource::display_path`]).
    pub(crate) display_path: PathBuf,
    pub(crate) key: PinRecordKey,
    pub(crate) hash: ContentHash,
    pub(crate) status: InspectedStatus,
}

impl InspectedSource {
    pub(crate) fn approved(
        subject: PinSubject,
        scope: SourceScope,
        display_path: PathBuf,
        key: PinRecordKey,
        hash: ContentHash,
        active: bool,
    ) -> Self {
        Self {
            subject,
            scope,
            display_path,
            key,
            hash,
            status: InspectedStatus::Approved { active },
        }
    }

    pub(crate) fn pending(source: &PendingSource) -> Self {
        Self {
            subject: source.subject.clone(),
            scope: source.scope,
            display_path: source.display_path.clone(),
            key: source.key.clone(),
            hash: source.hash,
            status: InspectedStatus::Pending(source.reason),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InspectedStatus {
    Approved { active: bool },
    Pending(PendingReason),
}

/// Every declared pinned source, plus the pending candidates and the full
/// declared key set (so a commit never evicts a live key).
#[derive(Debug)]
#[allow(dead_code)] // #739's `config diff|approve` reads this
pub(crate) struct PinInspection {
    project_config: PathBuf,
    store_dir: PathBuf,
    /// `None` when the inspection read no store: a project that declares no
    /// pinned source has no state to inspect, and a damaged manifest must not
    /// block it (#739 finding 6).
    observed: Option<ObservedStore>,
    entries: Vec<InspectedSource>,
    pending: Vec<PendingSource>,
    all_declared_keys: BTreeSet<PinRecordKey>,
    /// Every declared `trust = false` alias and key, in file order, whether or
    /// not this inspection selected it. `--expect` needs the whole set to
    /// verify equality rather than a conjunction over the flags it was given
    /// (#739 finding 5).
    declared: Vec<(PinAlias, PinRecordKey)>,
    /// The project config this inspection read, so a commit can fence on it.
    revision: Option<ProjectRevision>,
}

#[allow(dead_code)] // #739's `config diff|approve` reads this
impl PinInspection {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        project_config: PathBuf,
        store_dir: PathBuf,
        observed: Option<ObservedStore>,
        entries: Vec<InspectedSource>,
        pending: Vec<PendingSource>,
        all_declared_keys: BTreeSet<PinRecordKey>,
        declared: Vec<(PinAlias, PinRecordKey)>,
        revision: Option<ProjectRevision>,
    ) -> Self {
        Self {
            project_config,
            store_dir,
            observed,
            entries,
            pending,
            all_declared_keys,
            declared,
            revision,
        }
    }

    /// No project tier: nothing is declared, so nothing is pending.
    pub(crate) fn empty() -> Self {
        Self {
            project_config: PathBuf::new(),
            store_dir: PathBuf::new(),
            observed: None,
            entries: Vec::new(),
            pending: Vec::new(),
            all_declared_keys: BTreeSet::new(),
            declared: Vec::new(),
            revision: None,
        }
    }

    /// The view the one review/commit path takes, with the revision this read
    /// measured.
    pub(crate) fn batch(&self) -> ReviewBatch<'_> {
        ReviewBatch {
            project_config: &self.project_config,
            observed: self.observed,
            revision: self.revision,
            entries: &self.entries,
            pending: &self.pending,
            all_declared_keys: &self.all_declared_keys,
        }
    }

    /// Every declared pinned file's alias, in declaration order (the Dockerfile
    /// last). `--expect` verifies set equality against exactly this list.
    pub(crate) fn declared(&self) -> &[(PinAlias, PinRecordKey)] {
        &self.declared
    }

    pub(crate) fn project_config(&self) -> &Path {
        &self.project_config
    }

    pub(crate) fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub(crate) fn observed(&self) -> Option<ObservedStore> {
        self.observed
    }

    /// Every inspected pinned file's alias and the digest this read hashed, in
    /// declaration order — approved or pending, and **without** approving
    /// anything. The read-only inventory `config approve --expect` names
    /// unchanged aliases from (#739 finding 5).
    #[cfg_attr(not(test), allow(dead_code))] // consumed by #739 part B
    pub(crate) fn digest_inventory(&self) -> Vec<(PinAlias, &ContentHash)> {
        self.entries
            .iter()
            .map(|entry| (entry.subject.alias(), &entry.hash))
            .collect()
    }

    /// The digest this inspection read for `alias`, if it inspected it.
    pub(crate) fn digest_of(&self, alias: &PinAlias) -> Option<&ContentHash> {
        self.entries
            .iter()
            .find(|entry| &entry.subject.alias() == alias)
            .map(|entry| &entry.hash)
    }

    pub(crate) fn entries(&self) -> &[InspectedSource] {
        &self.entries
    }

    pub(crate) fn pending(&self) -> &[PendingSource] {
        &self.pending
    }

    pub(crate) fn all_declared_keys(&self) -> &BTreeSet<PinRecordKey> {
        &self.all_declared_keys
    }
}

/// The typed root error of `config::load` when a pinned source is unapproved.
///
/// The load never prompts and never writes: it collects every pinned source in
/// `[[sources]]` order and returns this refusal, so `pins_cmd`'s gate can render
/// the review and commit what the user approves.
///
/// `Debug` is derived **because** [`PendingSource`]'s is redacted: this type
/// reaches an `anyhow` chain, and a panic prints that chain's `Debug`.
#[derive(Debug)]
#[allow(dead_code)] // `pins_cmd` reads the pending list
pub(crate) struct UnapprovedSources {
    project_config: PathBuf,
    store_dir: PathBuf,
    observed: Option<ObservedStore>,
    entries: Vec<InspectedSource>,
    pending: Vec<PendingSource>,
    all_declared_keys: BTreeSet<PinRecordKey>,
    /// The aliases of the sources `pending` holds, so the launch preflight can
    /// tell a verb the approval can make dispatchable from one it cannot.
    pending_aliases: BTreeSet<crate::config_sources::SourceAlias>,
    /// The project config the load read, so a commit can fence on it.
    revision: Option<ProjectRevision>,
}

#[allow(dead_code)] // `pins_cmd` reads these
impl UnapprovedSources {
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        project_config: PathBuf,
        store_dir: PathBuf,
        observed: Option<ObservedStore>,
        entries: Vec<InspectedSource>,
        pending: Vec<PendingSource>,
        all_declared_keys: BTreeSet<PinRecordKey>,
        revision: Option<ProjectRevision>,
        declared_source_aliases: BTreeSet<crate::config_sources::SourceAlias>,
    ) -> Self {
        let pending_aliases = {
            let pending_sources: BTreeSet<_> = pending
                .iter()
                .filter_map(|source| match &source.subject {
                    PinSubject::Source { alias, .. } => Some(alias.clone()),
                    PinSubject::Dockerfile | PinSubject::RuntimeHook => None,
                })
                .collect();
            if pending_sources.is_empty()
                && pending
                    .iter()
                    .any(|source| source.subject.kind() != PinSubjectKind::Source)
            {
                // Only load-time pins (Dockerfile/runtime hook) are pending:
                // approving them reloads the catalog that already declares its
                // sources, so every declared qualified verb is eligible.
                declared_source_aliases
            } else {
                pending_sources
            }
        };
        Self {
            project_config,
            store_dir,
            observed,
            entries,
            pending_aliases,
            pending,
            all_declared_keys,
            revision,
        }
    }

    pub(crate) fn project_config(&self) -> &Path {
        &self.project_config
    }

    pub(crate) fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub(crate) fn observed(&self) -> Option<ObservedStore> {
        self.observed
    }

    pub(crate) fn entries(&self) -> &[InspectedSource] {
        &self.entries
    }

    pub(crate) fn pending(&self) -> &[PendingSource] {
        &self.pending
    }

    pub(crate) fn all_declared_keys(&self) -> &BTreeSet<PinRecordKey> {
        &self.all_declared_keys
    }

    /// Which verbs a review here could make dispatchable.
    ///
    /// Any declaration is launchable (#749), so a pending source may supply any
    /// **bare** name; a qualified `<alias>:<name>` can only be one of these
    /// pending aliases, because an approved source's verbs are already in the
    /// catalog the reload offers. With no pending source, only load-time pins
    /// (project Dockerfile/runtime hook) are blocking, so the set holds every
    /// declared source alias to make the reloaded catalog's qualified verbs
    /// eligible too.
    pub(crate) fn verb_candidates(&self) -> crate::cli::VerbCandidates<'_> {
        crate::cli::VerbCandidates::Pending(&self.pending_aliases)
    }

    /// The same view `config approve` and `config edit` take, so there is one
    /// review and one commit rather than a second path for each command.
    pub(crate) fn batch(&self) -> ReviewBatch<'_> {
        ReviewBatch {
            project_config: &self.project_config,
            observed: self.observed,
            revision: self.revision,
            entries: &self.entries,
            pending: &self.pending,
            all_declared_keys: &self.all_declared_keys,
        }
    }
}

/// What one review shows and one commit records, borrowed from a load's refusal
/// or an inspection. Every command that approves goes through this view and
/// [`crate::pins_cmd::review_and_commit`], so no verb can grow a second commit
/// path or forget to protect a declared key.
pub(crate) struct ReviewBatch<'a> {
    pub(crate) project_config: &'a Path,
    pub(crate) observed: Option<ObservedStore>,
    pub(crate) revision: Option<ProjectRevision>,
    pub(crate) entries: &'a [InspectedSource],
    pub(crate) pending: &'a [PendingSource],
    pub(crate) all_declared_keys: &'a BTreeSet<PinRecordKey>,
}

impl fmt::Display for UnapprovedSources {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.pending.len();
        let kinds = PinKinds::of(self.pending.iter().map(|source| source.subject.kind()));
        let singular_kind = match kinds.single_kind() {
            Some(PinSubjectKind::Source) | None => None,
            Some(PinSubjectKind::Dockerfile) => Some("the project dockerfile"),
            Some(PinSubjectKind::RuntimeHook) => Some("the project runtime hook"),
        };
        if kinds.all_sources() {
            if count == 1 {
                writeln!(
                    formatter,
                    "config: {}: 1 pinned source is not approved for this project:",
                    crate::one_line::quoted_path(&self.project_config)
                )?;
            } else {
                writeln!(
                    formatter,
                    "config: {}: {count} pinned sources are not approved for this project:",
                    crate::one_line::quoted_path(&self.project_config)
                )?;
            }
        } else if let Some(kind) = singular_kind {
            writeln!(
                formatter,
                "config: {}: {kind} is not approved for this project:",
                crate::one_line::quoted_path(&self.project_config)
            )?;
        } else {
            writeln!(
                formatter,
                "config: {}: {count} pinned files are not approved for this project:",
                crate::one_line::quoted_path(&self.project_config)
            )?;
        }
        for source in &self.pending {
            let status = match source.reason {
                PendingReason::NeverApproved => {
                    format!("never approved (current {})", source.hash)
                }
                PendingReason::Changed { last_active } => format!(
                    "differs from every approved version (current {}; last approved {last_active})",
                    source.hash
                ),
            };
            writeln!(
                formatter,
                "  {} {}: {status}",
                source.subject.label(),
                crate::one_line::quoted_path(&source.display_path),
            )?;
        }
        // The alternate path is an eligible *launch* or a dispatched `config`
        // verb: `doctor`, help and the built-ins print this refusal too, and none
        // of them can prompt. `config edit` prints `config approve` as its own
        // advice when it has no terminal, which is the same workflow.
        if count == 1 {
            formatter.write_str(
                "review the change with `agent-vm config diff` and approve it with \
                 `agent-vm config approve`, or run an eligible launch — a tool verb, `run` or `--` — \
                 in this project's interactive terminal",
            )
        } else {
            formatter.write_str(
                "review the changes with `agent-vm config diff` and approve them with \
                 `agent-vm config approve`, or run an eligible launch — a tool verb, `run` or `--` — \
                 in this project's interactive terminal",
            )
        }
    }
}

impl std::error::Error for UnapprovedSources {}

/// One project's read-only pin state for one load or inspection.
///
/// The manifest is read once, without taking `pins.lock`, creating the store or
/// writing anything. A load with no `trust = false` source never reads it at all
/// (V18).
pub(crate) struct LoadPins {
    observed: ObservedStore,
    current: Current,
}

impl LoadPins {
    fn read(project: &ProjectTierPaths) -> anyhow::Result<Self> {
        let store = store::PinStore::new(project.clone());
        let (observed, current) = store
            .read_state()
            .map_err(|problem| pins_error(project, &problem))?;
        Ok(Self { observed, current })
    }

    pub(crate) fn observed(&self) -> ObservedStore {
        self.observed
    }

    pub(crate) fn current(&self) -> &Current {
        &self.current
    }
}

fn pins_error(project: &ProjectTierPaths, problem: &store::Problem) -> anyhow::Error {
    let pins = project
        .config
        .parent()
        .map_or_else(|| PathBuf::from(PINS_FILE), |dir| dir.join(PINS_FILE));
    anyhow::anyhow!(
        "config: {}: {}",
        crate::one_line::quoted_path(&pins),
        problem.line()
    )
}

/// The pin-aware `#748` seam: every `trust = false` source is decided here,
/// before UTF-8 validation and before any TOML decoding.
///
/// The store is read lazily on the first check, so a project whose sources are
/// all `trust = true` never opens `pins.json`.
#[cfg(test)]
pub(crate) type LookupHook = Box<dyn FnMut(&PinKey, &ContentHash)>;

pub(crate) struct PinsContentPolicy {
    project: Option<ProjectTierPaths>,
    pins: Option<LoadPins>,
    #[cfg(test)]
    pub(crate) looked_up: Option<LookupHook>,
}

impl PinsContentPolicy {
    pub(crate) fn new(project: Option<&ProjectTierPaths>) -> Self {
        Self {
            project: project.cloned(),
            pins: None,
            #[cfg(test)]
            looked_up: None,
        }
    }

    fn pins_for<'a>(
        project: &Option<ProjectTierPaths>,
        pins: &'a mut Option<LoadPins>,
    ) -> anyhow::Result<&'a LoadPins> {
        if pins.is_none() {
            let project = project.as_ref().ok_or_else(|| {
                anyhow::anyhow!("internal: a trust = false source without a project config store")
            })?;
            *pins = Some(LoadPins::read(project)?);
        }
        Ok(pins.as_ref().expect("the pin state was just loaded"))
    }

    fn pins(&mut self) -> anyhow::Result<&LoadPins> {
        Self::pins_for(&self.project, &mut self.pins)
    }

    /// Read the store once even when nothing is pending, so an inspection always
    /// reports the state it inspected. Still read-only.
    pub(crate) fn load_state(&mut self) -> anyhow::Result<()> {
        self.pins()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn with_lookup_hook(
        project: Option<&ProjectTierPaths>,
        looked_up: LookupHook,
    ) -> Self {
        Self {
            project: project.cloned(),
            pins: None,
            looked_up: Some(looked_up),
        }
    }
}

impl crate::config_authority::ContentApprovalPolicy for PinsContentPolicy {
    fn check_untrusted_source<'a>(
        &mut self,
        project: &'a crate::config_authority::VerifiedProject,
        entry: &'a SourceEntry,
        scope: SourceScope,
        bytes: &'a [u8],
    ) -> anyhow::Result<crate::config_authority::ContentApproval<'a>> {
        use crate::config_authority::{ApprovedSourceContent, ContentApproval};

        let path = PinKey::for_source(entry.path()).map_err(|refusal| {
            anyhow::anyhow!(
                "config: {}: {}: {}",
                crate::one_line::quoted_path(project.path()),
                entry.declared(),
                refusal.clause()
            )
        })?;
        let key = PinRecordKey::source(path);
        let hash = ContentHash::of(bytes);
        if self.pins.is_none() {
            let project = self.project.as_ref().ok_or_else(|| {
                anyhow::anyhow!("internal: a trust = false source without a project config store")
            })?;
            self.pins = Some(LoadPins::read(project)?);
        }
        let pins = self.pins.as_ref().expect("the pin state was just loaded");
        #[cfg(test)]
        if let Some(looked_up) = self.looked_up.as_mut() {
            looked_up(key.path(), &hash);
        }
        match pins.current.lookup(&key, &hash) {
            Lookup::Approved { .. } => {
                let matched =
                    ApprovedHashMatch::find(pins.current(), &key, &hash).ok_or_else(|| {
                        anyhow::anyhow!("internal: an approved lookup produced no witness")
                    })?;
                Ok(ContentApproval::Approved(ApprovedSourceContent::approved(
                    matched, project, entry, bytes,
                )))
            }
            Lookup::Unapproved(reason) => {
                // Only a pending candidate is ever offered for review, so a
                // binary file is refused here with the config UTF-8 refusal
                // rather than becoming an unreadable diff (V22).
                std::str::from_utf8(bytes).map_err(|_| crate::config::utf8_error(entry.path()))?;
                Ok(ContentApproval::Pending(PendingSource {
                    subject: PinSubject::Source {
                        alias: entry.alias().clone(),
                        declared: entry.declared(),
                        allow: entry.is_allowed(),
                    },
                    scope,
                    display_path: entry.path().to_path_buf(),
                    key,
                    hash,
                    reason,
                    candidate: bytes.to_vec(),
                }))
            }
        }
    }

    fn observed(&self) -> Option<ObservedStore> {
        self.pins.as_ref().map(LoadPins::observed)
    }
}

/// One Dockerfile read's pin decision (ADR-0087 D7), from the one store read
/// that made it.
///
/// Both arms are built only inside [`PinsContentPolicy::check_dockerfile`], so
/// the reported digest, the candidate bytes and the observation are the ones the
/// store was asked about.
#[allow(clippy::large_enum_variant)] // one lookup per act; both arms own the read they came from
pub(crate) enum DockerfileLookup {
    /// The digest is approved: the membership, the full observation and the
    /// Dockerfile from that one read.
    Approved(dockerfile::DockerfileApprovalMatch),
    /// The digest needs review: the candidate bytes, the row the inspection
    /// reports and that same read's observation.
    Pending(Box<UnapprovedDockerfile>),
}

impl DockerfileLookup {
    /// The inspection row this lookup reports, whichever arm it is.
    pub(crate) fn entry(&self) -> &InspectedSource {
        match self {
            Self::Approved(matched) => matched.entry(),
            Self::Pending(unapproved) => unapproved.entry(),
        }
    }

    /// The pending candidate, when this lookup found one.
    pub(crate) fn pending(&self) -> Option<&PendingSource> {
        match self {
            Self::Approved(_) => None,
            Self::Pending(unapproved) => Some(unapproved.pending()),
        }
    }
}

impl PinsContentPolicy {
    pub(crate) fn check_runtime_hook(
        &mut self,
        hook: &crate::config_pins::ProjectRuntimeHook,
    ) -> anyhow::Result<crate::config_pins::RuntimeHookLookup> {
        use crate::config_pins::{ApprovedHashMatch, ApprovedRuntimeHook, RuntimeHookLookup};

        let hash = hook.hash();
        let key = hook.key().clone();
        let Self {
            project,
            pins,
            #[cfg(test)]
            looked_up,
        } = self;
        let pins = Self::pins_for(project, pins)?;
        #[cfg(test)]
        if let Some(looked_up) = looked_up.as_mut() {
            looked_up(key.path(), &hash);
        }
        match pins.current.lookup(&key, &hash) {
            Lookup::Approved { .. } => {
                let matched =
                    ApprovedHashMatch::find(pins.current(), &key, &hash).ok_or_else(|| {
                        anyhow::anyhow!("internal: an approved lookup produced no witness")
                    })?;
                let approved =
                    ApprovedRuntimeHook::new(hook.clone(), matched).ok_or_else(|| {
                        anyhow::anyhow!(
                            "internal: the runtime-hook witness did not match the hook it approved"
                        )
                    })?;
                Ok(RuntimeHookLookup::Approved(approved))
            }
            Lookup::Unapproved(reason) => Ok(RuntimeHookLookup::Pending(PendingSource {
                subject: PinSubject::RuntimeHook,
                scope: hook.scope(),
                display_path: hook.path().to_path_buf(),
                key,
                hash,
                reason,
                candidate: hook.script().as_str().as_bytes().to_vec(),
            })),
        }
    }

    /// The project Dockerfile's pin for one read (ADR-0087 D7): the same single
    /// lock-free store read the sources use, qualified by purpose.
    ///
    /// Non-UTF-8 cannot reach here: the load refuses a Dockerfile it cannot
    /// review as text before this value exists.
    pub(crate) fn check_dockerfile(
        &mut self,
        dockerfile: &ProjectDockerfile,
    ) -> anyhow::Result<DockerfileLookup> {
        let hash = dockerfile.hash();
        let key = dockerfile.key().clone();
        if self.pins.is_none() {
            let project = self.project.as_ref().ok_or_else(|| {
                anyhow::anyhow!("internal: a project Dockerfile without a project config store")
            })?;
            self.pins = Some(LoadPins::read(project)?);
        }
        let pins = self.pins.as_ref().expect("the pin state was just loaded");
        #[cfg(test)]
        if let Some(looked_up) = self.looked_up.as_mut() {
            looked_up(key.path(), &hash);
        }
        let observed = pins.observed();
        let row = |status| InspectedSource {
            subject: PinSubject::Dockerfile,
            scope: dockerfile.scope(),
            display_path: dockerfile.path().to_path_buf(),
            key: key.clone(),
            hash,
            status,
        };
        match pins.current.lookup(&key, &hash) {
            Lookup::Approved { active } => Ok(DockerfileLookup::Approved(
                dockerfile::DockerfileApprovalMatch::new(
                    dockerfile.clone(),
                    row(InspectedStatus::Approved { active }),
                    SourcePin { key, hash, active },
                    observed,
                ),
            )),
            Lookup::Unapproved(reason) => Ok(DockerfileLookup::Pending(Box::new(
                UnapprovedDockerfile::new(
                    dockerfile.clone(),
                    row(InspectedStatus::Pending(reason)),
                    PendingSource {
                        subject: PinSubject::Dockerfile,
                        scope: dockerfile.scope(),
                        display_path: dockerfile.path().to_path_buf(),
                        key,
                        hash,
                        reason,
                        candidate: dockerfile.bytes().to_vec(),
                    },
                    observed,
                ),
            ))),
        }
    }
}
