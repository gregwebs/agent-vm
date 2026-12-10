//! The descriptor-anchored `pins.json` store: read, commit, reset, and the
//! permanent coordination lock (#736).
//!
//! # Why every operation starts from an opened directory
//!
//! The store lives inside `~/.config/agent-vm/projects/<id>/`, and every path
//! to it is a name someone could replace between a check and a use. Each
//! operation therefore opens `projects/`, verifies its own facts, opens the
//! project store through that descriptor, verifies it, and then performs every
//! lock, read, write, rename and unlink through the opened `store_fd`. A name
//! is only ever resolved by the kernel relative to a descriptor this module has
//! already measured. The stable outer ancestry is ADR-0040's assumption, as
//! ADR-0073 already states: this defends against aliasing and accidental damage
//! by the same user, not against a hostile owner of `$HOME`.
//!
//! # The commit point and the lock header
//!
//! `pins.json`'s atomic rename is the **sole** commit point. `pins.lock` has a
//! fixed 144-byte header written in place — never unlinked or renamed — that
//! records whether a generation is `init`, `live`, or being rotated. The header
//! lets every reader classify a crash:
//!
//! | `pins.lock` / `pins.json` | lock-free read | writer under `LOCK_EX` |
//! |---|---|---|
//! | `init(G)` + absent | `Absent { lock: init(G) }` | first-use commit uses `G` |
//! | `init(G)` + `Current(G)` | `Existing(G)` (committed) | finalizes `live(G)` |
//! | `live(G)` + absent | `Absent { lock: live(G) }` | recreate after move-aside |
//! | `rotating{next:N}` + `Current(prev)` | `Damaged(InterruptedRotation)` | refuses `InterruptedRotation` |
//! | `rotating{next:N}` + `Current(N)` | `Existing(N)` (committed) | finalizes `live(N)` |
//! | `rotating` + absent | `Damaged(InterruptedRotation)` | refuses; `reset` recovers |
//! | generation mismatch | `Damaged(GenerationMismatch)` | refuses; `reset(Force)` |
//! | corrupt header | `Damaged(CorruptLockHeader)` | refuses; `reset(Force)` |
//!
//! A failure while finalizing the header **after** the manifest rename is
//! committed-with-warning: the approvals are on disk, and the next writer rolls
//! the header forward. It must never be reported as "nothing was approved", and
//! it must not invite a blind repeat.
//!
//! A `rotating` record whose manifest still names the *previous* generation is
//! **not** a readable store with a stale header: it is a state change that was
//! announced and not finished, and every reader treats it as unavailable. That is
//! what makes `config rm`'s marker a revocation rather than a note: from the
//! moment the marker exists, no approval in that manifest can be read or
//! extended, whether or not the process that wrote it survived (#739 C1).
//!
//! # What this module is not
//!
//! Snapshots are not authority. Every snapshot read re-hashes the bytes, and a
//! missing or tampered snapshot is `Unavailable`, which a diff renders as an
//! empty baseline with an explicit reason. The manifest is the only record of
//! what was approved.

use std::{
    ffi::{OsStr, OsString},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::authority_manifest::{
    self, Attempt, AuthorityRefusal, Growth, ManifestDamage, ManifestPolicy, ManifestProblem,
    Measured, Probe, dir_facts, error_chain, file_facts, not_a_file_clause,
};
use crate::config_authority::{Reached, authority_dir_refusal, authority_refusal};
use crate::config_pins::{
    Approval, ContentHash, Current, DecodeFailure, EncodeFailure, KeyState, LOCK_FILE,
    LOCK_HEADER_RECORD_BYTES, LiveGeneration, MAX_APPROVED_PER_SOURCE, MAX_LOCK_HEADER_BYTES,
    MAX_PIN_STORE_BYTES, MAX_PINNED_KEYS, MAX_SNAPSHOT_BYTES, PIN_TMP_PREFIX, PINS_FILE,
    PinRecordKey, ProjectRevision, StoreId, Unavailable, is_snapshot_name, snapshot_name,
};
use crate::host_paths::{
    FileIdentity, FlockWait, OpenedLock, ReadBoundedError, atomic_write_at_with_prefix,
    current_euid, flock_within, open_regular_no_follow_at_classified_checkpointed,
    open_verified_lock_at, open_verified_lock_if_present_at, opened_dir_facts,
};
use crate::project_config::{CONFIG_LOCK_FILE, ProjectTierPaths, check_store_route};

/// How long the commit path (`approve`, `reset`) waits for `pins.lock` (R15).
const COMMIT_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long the launch path's active-baseline recording waits for `pins.lock`
/// (R15/D10). Recording is best effort: it gives up and warns rather than
/// delaying a launch that has already decided to boot.
const RECORD_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// This store's manifest policy: the shared read, with the bound, the loose
/// version window and the growth verdict the pin store has always used.
///
/// The window is deliberately not the strict leading-key probe (#863 C9, B14).
/// The schema boundary is the decoder's (`Current::decode`), not the lock
/// header's: a known-schema manifest that is merely too large is damage the
/// removal can recover, and only a version above this build's own is `Newer`
/// (ADR-0087 R11, M6).
const POLICY: ManifestPolicy = ManifestPolicy {
    max_bytes: MAX_PIN_STORE_BYTES,
    probe: Probe::PinsWindow,
    versions: crate::config_pins::LEGACY_SCHEMA_VERSION..=crate::config_pins::SCHEMA_VERSION,
    growth: Growth::Damaged,
    unreadable: error_chain,
};
/// Sweep bounds: entries inspected, and unlink attempts (not successes).
const MAX_SWEEP_SCAN_ENTRIES: usize = 256;
const MAX_SWEEP_UNLINKS: usize = 64;
/// A reset or a removal removes every snapshot, so it gets a wider bounded pass.
/// A pass stopped by this bound is resumed by the next `config rm`, so the bound
/// delays the cleanup instead of failing a removal that is already complete.
const MAX_RESET_SWEEP_ENTRIES: usize = 2048;

/// A store that exists but cannot be used. Never a prompt and never a write.
#[derive(Debug)]
pub(crate) enum Problem {
    Untrusted(AuthorityRefusal),
    Damaged(Damage),
    Newer {
        v: u32,
    },
    Unreadable(String),
    Unsettled,
    /// The store or its lock was replaced after it was observed.
    Displaced,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Damage {
    NotAFile(FileType),
    TooLarge,
    Undecodable,
    OlderVersion(u32),
    Invalid(&'static str),
    CorruptLockHeader,
    InterruptedRotation,
    GenerationMismatch,
}

impl Damage {
    pub(crate) fn clause(&self) -> String {
        match self {
            Self::NotAFile(kind) => not_a_file_clause(kind.is_dir()),
            Self::TooLarge => ManifestDamage::TooLarge.clause(MAX_PIN_STORE_BYTES),
            Self::Undecodable => ManifestDamage::Undecodable.clause(MAX_PIN_STORE_BYTES),
            Self::OlderVersion(v) => ManifestDamage::OlderVersion(*v).clause(MAX_PIN_STORE_BYTES),
            Self::Invalid(reason) => (*reason).to_owned(),
            Self::CorruptLockHeader => "a corrupt source pin store lock header".to_owned(),
            Self::InterruptedRotation => "an interrupted source pin store reset".to_owned(),
            Self::GenerationMismatch => {
                "a manifest generation that disagrees with its lock".to_owned()
            }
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

impl Problem {
    /// One escaped line for a terminal. The caller owns the `config: "<path>":`
    /// framing.
    pub(crate) fn line(&self) -> String {
        let text = match self {
            Self::Untrusted(refusal) => format!(
                "the source pin store is not trusted: {}; review it before trusting it",
                crate::authority_manifest::refusal_clause(refusal)
            ),
            Self::Damaged(Damage::CorruptLockHeader) => format!(
                "the source pin store could not be used ({}); nothing can be approved across it and this release cannot repair it in place — quiesce every agent-vm process for this project, then restore `pins.json` and its snapshots from a backup; keep `pins.lock`",
                Damage::CorruptLockHeader.clause()
            ),
            Self::Damaged(Damage::InterruptedRotation) => format!(
                "the source pin store could not be used ({}); an interrupted `agent-vm config rm` staged its removal and did not finish it, so no approval can be recorded or read across it — run `agent-vm config rm` in this project to finish the removal; that command also deletes this project's config file, so copy it elsewhere first if you want to keep it",
                Damage::InterruptedRotation.clause()
            ),
            Self::Damaged(damage) => format!(
                "the source pin store could not be used ({}); agent-vm does not repair it — quiesce every agent-vm process for this project, then move `pins.json` aside to start this project's approvals over; keep `pins.lock`",
                damage.clause()
            ),
            Self::Newer { v } => format!(
                "the source pin store was written by a newer agent-vm (version {v}); this version neither reads nor replaces it"
            ),
            Self::Unreadable(error) => format!("the source pin store could not be read ({error})"),
            Self::Unsettled => {
                "the source pin store kept changing while it was read; try again".to_owned()
            }
            Self::Displaced => {
                "the source pin store was replaced while it was open; try again".to_owned()
            }
        };
        crate::one_line::text(&text).to_string()
    }
}

fn display(path: &Path) -> String {
    crate::one_line::path(path).to_string()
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

/// What one lock-free observation concluded, and which exact store and
/// generation it concluded it about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObservedStore {
    /// `None` when no store directory existed at all (no project config either).
    pub(crate) store_dir_id: Option<FileIdentity>,
    pub(crate) state: ObservedStoreState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObservedStoreState {
    /// No `pins.json`. `lock` is present only for a valid `init`/`live` header
    /// (a reserved first use, or a post-move-aside store); `rotating` + absent
    /// is `Damaged(InterruptedRotation)` instead.
    Absent { lock: Option<LockObservation> },
    Existing {
        generation: LiveGeneration,
        lock_id: Option<FileIdentity>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LockObservation {
    pub(crate) id: FileIdentity,
    pub(crate) header: LockHeader,
}

/// The permanent lock's generation record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockHeader {
    /// First use reserved before any `pins.json` exists.
    Init(LiveGeneration),
    /// Steady-state committed generation; normal approvals do not touch it.
    Live(LiveGeneration),
    /// A reset or recreation staged its intent before the manifest rename.
    Rotating {
        prev: Option<LiveGeneration>,
        next: LiveGeneration,
    },
}

impl LockHeader {
    fn generation(&self) -> Option<LiveGeneration> {
        match self {
            Self::Init(generation) | Self::Live(generation) => Some(*generation),
            Self::Rotating { .. } => None,
        }
    }
}

/// The 144-byte record one `pwrite` writes.
pub(crate) fn encode_lock_header(header: &LockHeader) -> [u8; LOCK_HEADER_RECORD_BYTES] {
    let text = match header {
        LockHeader::Init(generation) => format!(
            "v=1 state=init id={} epoch={}",
            generation.store_id.hex(),
            generation.reset_epoch
        ),
        LockHeader::Live(generation) => format!(
            "v=1 state=live id={} epoch={}",
            generation.store_id.hex(),
            generation.reset_epoch
        ),
        LockHeader::Rotating { prev, next } => {
            let prev = prev.map_or_else(
                || "none".to_owned(),
                |generation| format!("{}:{}", generation.store_id.hex(), generation.reset_epoch),
            );
            format!(
                "v=1 state=rotating prev={prev} next={}:{}",
                next.store_id.hex(),
                next.reset_epoch
            )
        }
    };
    debug_assert!(text.len() < LOCK_HEADER_RECORD_BYTES);
    let mut record = [b' '; LOCK_HEADER_RECORD_BYTES];
    record[..text.len()].copy_from_slice(text.as_bytes());
    record[LOCK_HEADER_RECORD_BYTES - 1] = b'\n';
    record
}

/// Parse a header record. `None` means the file was empty (a crash after the
/// lock inode was created, before any generation was reserved).
pub(crate) fn parse_lock_header(bytes: &[u8]) -> Result<Option<LockHeader>, Damage> {
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > MAX_LOCK_HEADER_BYTES {
        return Err(Damage::CorruptLockHeader);
    }
    let Some(rest) = bytes.strip_suffix(b"\n") else {
        return Err(Damage::CorruptLockHeader);
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return Err(Damage::CorruptLockHeader);
    };
    if text.contains('\n') {
        return Err(Damage::CorruptLockHeader);
    }
    let tokens: Vec<&str> = text.trim_end_matches(' ').split(' ').collect();
    if tokens.first() != Some(&"v=1") {
        return Err(Damage::CorruptLockHeader);
    }
    match tokens.get(1) {
        Some(state) if *state == "state=init" || *state == "state=live" => {
            if tokens.len() != 4 {
                return Err(Damage::CorruptLockHeader);
            }
            let generation = parse_generation(
                tokens[2]
                    .strip_prefix("id=")
                    .ok_or(Damage::CorruptLockHeader)?,
                tokens[3]
                    .strip_prefix("epoch=")
                    .ok_or(Damage::CorruptLockHeader)?,
            )?;
            if generation.reset_epoch < 1 {
                return Err(Damage::CorruptLockHeader);
            }
            Ok(Some(if *state == "state=init" {
                LockHeader::Init(generation)
            } else {
                LockHeader::Live(generation)
            }))
        }
        Some(state) if *state == "state=rotating" => {
            if tokens.len() != 4 {
                return Err(Damage::CorruptLockHeader);
            }
            let prev_token = tokens[2]
                .strip_prefix("prev=")
                .ok_or(Damage::CorruptLockHeader)?;
            let next_token = tokens[3]
                .strip_prefix("next=")
                .ok_or(Damage::CorruptLockHeader)?;
            let (store_id, epoch) = next_token
                .split_once(':')
                .ok_or(Damage::CorruptLockHeader)?;
            let next = parse_generation(store_id, epoch)?;
            let prev = if prev_token == "none" {
                None
            } else {
                let (store_id, epoch) = prev_token
                    .split_once(':')
                    .ok_or(Damage::CorruptLockHeader)?;
                Some(parse_generation(store_id, epoch)?)
            };
            Ok(Some(LockHeader::Rotating { prev, next }))
        }
        _ => Err(Damage::CorruptLockHeader),
    }
}

fn parse_generation(store_id: &str, epoch: &str) -> Result<LiveGeneration, Damage> {
    let store_id = StoreId::parse_hex(store_id).ok_or(Damage::CorruptLockHeader)?;
    let reset_epoch = epoch
        .parse::<u64>()
        .map_err(|_| Damage::CorruptLockHeader)?;
    if reset_epoch < 1 {
        return Err(Damage::CorruptLockHeader);
    }
    Ok(LiveGeneration {
        store_id,
        reset_epoch,
    })
}

/// A writer that refused, or that committed with a warning.
#[derive(Debug)]
pub(crate) enum WriteError {
    NoStore,
    Untrusted(AuthorityRefusal),
    Damaged(Damage),
    Newer {
        v: u32,
    },
    Unreadable(String),
    Unsettled,
    Displaced,
    LockBusy(String),
    /// Another writer held `config.lock` past the wait. Kept apart from
    /// [`Self::LockBusy`] because the lock, the remedy and the reporting store
    /// differ: this one is the project config writer's, and the operator who
    /// sees it is reviewing approvals, not pin state.
    ConfigLockBusy(String),
    /// `config.lock` could not be opened or created (a directory at the name,
    /// `EACCES`, `ENOTDIR`). Kept apart from [`Self::Unreadable`] because the
    /// failure is on the write path, and waiting will not help.
    ConfigLockUnopenable(String),
    /// The reviewed incarnation is no longer the live one.
    IncarnationChanged,
    /// The store was reset or recreated after the review.
    ResetConflict,
    /// A reset was staged but did not finish; nothing may commit across it.
    InterruptedRotation,
    EpochExhausted,
    /// A peer evicted an approval this batch assumed.
    BatchStale,
    /// The project config this review read was replaced after it was shown.
    ConfigReplaced,
    /// The next state exceeds a store cap.
    Full,
    /// A snapshot's name is occupied by something that is not a snapshot file.
    SnapshotUnwritable(String),
    /// A snapshot's bytes do not hash to the name it would be written under.
    SnapshotMismatch,
    /// The debug-only `AGENT_VM_TEST_CONFIG_GATE` seam failed. Kept apart from
    /// [`Self::Unreadable`] because the store is not what failed, and a message
    /// that said so would be a false diagnostic about it. `stage` is the checkpoint
    /// it failed at, so the message says which state the protocol had reached:
    /// `marked` has the marker written and nothing unlinked, `manifest-unlinked` has
    /// `pins.json` gone and the marker unfinalized.
    TestGate {
        stage: &'static str,
        error: String,
    },
}

impl WriteError {
    pub(crate) fn line(&self) -> String {
        let text = match self {
            Self::NoStore => "this project has no source pin store".to_owned(),
            Self::Untrusted(refusal) => format!(
                "the source pin store is not trusted: {}; review it before trusting it",
                crate::authority_manifest::refusal_clause(refusal)
            ),
            Self::Damaged(damage) => format!(
                "the source pin store could not be used ({}); agent-vm does not repair it — quiesce every agent-vm process for this project, then move `pins.json` aside to start this project's approvals over; keep `pins.lock`",
                damage.clause()
            ),
            Self::Newer { v } => format!(
                "the source pin store was written by a newer agent-vm (version {v}); this version neither reads nor replaces it"
            ),
            Self::Unreadable(error) => format!("the source pin store could not be read ({error})"),
            Self::Unsettled => {
                "the source pin store kept changing while it was read; nothing was written".to_owned()
            }
            Self::Displaced => {
                "the source pin store was replaced while it was open; nothing was written — rerun to review again".to_owned()
            }
            Self::LockBusy(error) => {
                format!("the source pin store is busy ({error}); nothing was written")
            }
            Self::ConfigLockBusy(error) => format!(
                "this project's config is being written by another agent-vm process ({error}); nothing was recorded — wait for it, then rerun"
            ),
            Self::ConfigLockUnopenable(error) => format!(
                "this project's config lock {} could not be opened or created ({error}); nothing was recorded — waiting will not help, so check that the project store directory is writable and that {} is a regular file this user owns",
                CONFIG_LOCK_FILE, CONFIG_LOCK_FILE
            ),
            Self::IncarnationChanged => {
                "the source pin store incarnation changed while you were reviewing; nothing was approved — rerun to review again".to_owned()
            }
            Self::ResetConflict => {
                "this project's source approvals were reset while you were reviewing; nothing was approved — rerun to review again".to_owned()
            }
            Self::InterruptedRotation => {
                "a source pin removal or reset was staged and did not finish; nothing was approved — run `agent-vm config rm` in this project to finish it; that command also deletes this project's config file, so copy it elsewhere first if you want to keep it".to_owned()
            }
            Self::EpochExhausted => {
                "the source pin store reset_epoch reached u64::MAX and cannot be incremented; nothing was approved — quiesce every agent-vm process for this project, then restore the store's pins.json and its snapshots from a backup; keep `pins.lock`".to_owned()
            }
            Self::BatchStale => {
                "an approval this review assumed was removed by another process; nothing was approved — rerun to review again".to_owned()
            }
            Self::ConfigReplaced => {
                "this project's config was replaced while you were reviewing; nothing was approved — run `agent-vm config diff` again to review the config that is live now".to_owned()
            }
            Self::Full => format!(
                "the source pin store is full (limit {MAX_PINNED_KEYS} keys or {MAX_APPROVED_PER_SOURCE} approvals per key); nothing was approved"
            ),
            Self::SnapshotUnwritable(error) => format!(
                "a source pin snapshot could not be written ({error}); nothing was approved"
            ),
            Self::SnapshotMismatch => {
                "a source pin snapshot's bytes do not match its digest; nothing was approved".to_owned()
            }
            Self::TestGate { stage, error } => format!(
                "the debug-only AGENT_VM_TEST_CONFIG_GATE test seam failed at its {stage} checkpoint ({error}); this is a test-seam failure, not a fault in the source pin store"
            ),
        };
        crate::one_line::text(&text).to_string()
    }
}

impl From<EncodeFailure> for WriteError {
    fn from(failure: EncodeFailure) -> Self {
        match failure {
            EncodeFailure::Serialize => {
                Self::Unreadable("the next pin manifest could not be encoded".to_owned())
            }
            EncodeFailure::TooManyKeys
            | EncodeFailure::TooManyApprovals
            | EncodeFailure::EmptyApprovals
            | EncodeFailure::ActiveNotApproved
            | EncodeFailure::TooLarge => Self::Full,
        }
    }
}

impl From<Problem> for WriteError {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Untrusted(refusal) => Self::Untrusted(refusal),
            Problem::Damaged(damage) => Self::Damaged(damage),
            Problem::Newer { v } => Self::Newer { v },
            Problem::Unreadable(error) => Self::Unreadable(error),
            Problem::Unsettled => Self::Unsettled,
            Problem::Displaced => Self::Displaced,
        }
    }
}

/// One approval in a commit batch.
///
/// The `Debug` below is manual for the same reason [`PendingSource`]'s is
/// ([`super::PendingSource`]): a batch holds the exact reviewed bytes, and B6
/// keeps those out of every debug and error path. The identity and the digest
/// stay, so a failed assertion still says which approval was in flight.
pub(crate) struct ApprovalCandidate {
    pub(crate) key: PinRecordKey,
    pub(crate) hash: ContentHash,
    /// The exact reviewed bytes; re-hashed before any snapshot write.
    pub(crate) bytes: Vec<u8>,
    /// Whether the key's last-active pointer moves to this digest.
    pub(crate) activate: bool,
}

impl std::fmt::Debug for ApprovalCandidate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApprovalCandidate")
            .field("key", &self.key)
            .field("hash", &self.hash)
            .field("bytes", &super::RedactedBytes(self.bytes.len()))
            .field("activate", &self.activate)
            .finish()
    }
}

/// Everything one locked transaction applies. `retained_keys` are all declared
/// `trust = false` keys, so a full store can never evict a key the project
/// still uses.
#[derive(Debug, Default)]
pub(crate) struct CommitBatch {
    pub(crate) approve: Vec<ApprovalCandidate>,
    /// Digests this batch makes active. Activation is consent-free by design, so
    /// only a launch's own consent commit or its post-materialization recording
    /// names one (ADR-0087 R16).
    pub(crate) activate: Vec<(PinRecordKey, ContentHash)>,
    /// Digests this batch only **relies on**: each must still be approved under
    /// the lock, or the batch publishes nothing, but none becomes active. A
    /// review's witnesses are the source case (#739); `config approve` never moves
    /// a baseline (ADR-0087 R16).
    pub(crate) witness: Vec<(PinRecordKey, ContentHash)>,
    pub(crate) retained_keys: Vec<PinRecordKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptKind {
    Approved,
    AlreadyApproved,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub(crate) key: PinRecordKey,
    pub(crate) hash: ContentHash,
    pub(crate) kind: ReceiptKind,
}

/// What a commit did. `warnings` never undoes a committed manifest.
#[derive(Debug)]
pub(crate) struct CommitOutcome {
    pub(crate) receipts: Vec<Receipt>,
    pub(crate) warnings: Vec<String>,
    pub(crate) generation: LiveGeneration,
}

/// The outcome of reading snapshots for a diff. A missing or tampered snapshot
/// is absent from `snapshots`, and its reason is recorded.
///
/// `Debug` names the digests whose snapshots were produced, never their text:
/// snapshot content is source text, and B6 keeps it out of every debug and error
/// path. The review transcript is where it is deliberately shown.
pub(crate) struct DiffState {
    pub(crate) generation: LiveGeneration,
    pub(crate) current: Current,
    pub(crate) snapshots: std::collections::BTreeMap<ContentHash, String>,
    pub(crate) unavailable: std::collections::BTreeMap<ContentHash, Unavailable>,
}

impl std::fmt::Debug for DiffState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Digests<'a>(&'a std::collections::BTreeMap<ContentHash, String>);

        impl std::fmt::Debug for Digests<'_> {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let mut map = formatter.debug_map();
                for (hash, text) in self.0 {
                    map.entry(hash, &super::RedactedBytes(text.len()));
                }
                map.finish()
            }
        }

        formatter
            .debug_struct("DiffState")
            .field("generation", &self.generation)
            .field("current", &self.current)
            .field("snapshots", &Digests(&self.snapshots))
            .field("unavailable", &self.unavailable)
            .finish()
    }
}

/// One pending source as the locked diff read needs it: the key whose baseline
/// the review must describe, and the exact candidate bytes the load read.
///
/// The baseline digest is deliberately not a field. It is whatever the key's
/// `active` digest is in the manifest the read obtains under its shared lock
/// (B7); the digest a pre-lock inspection named can be stale, and a review that
/// fetched that one would mislabel a baseline the store still holds.
pub(crate) struct DiffRequest<'a> {
    pub(crate) key: &'a PinRecordKey,
    pub(crate) candidate: &'a [u8],
}

/// One project's pin store handle. Holds the route, never an open descriptor:
/// each operation re-opens and re-verifies, so a store replaced between two
/// operations is `Displaced` rather than silently used.
pub(crate) struct PinStore {
    route: ProjectTierPaths,
    #[cfg(test)]
    pub(crate) faults: Faults,
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Faults {
    /// Simulates a failed post-rename `pins.lock` finalization.
    pub(crate) fail_finalize: bool,
    /// Simulates a snapshot whose content-addressed name is occupied, the arm
    /// that reports `SnapshotUnwritable`. The target generation's store id is
    /// generated inside the commit, so a test cannot occupy the real name.
    pub(crate) fail_snapshot: bool,
    /// Simulates the manifest rename failing the way a full disk does.
    pub(crate) fail_publish: bool,
}

impl PinStore {
    pub(crate) fn new(route: ProjectTierPaths) -> Self {
        Self {
            route,
            #[cfg(test)]
            faults: Faults::default(),
        }
    }

    /// A store at a scratch home for this crate's tests.
    #[cfg(test)]
    pub(crate) fn at_for_tests(home: &Path, project: &crate::project::ProjectDir) -> Self {
        Self::new(ProjectTierPaths {
            config: crate::project_config::path(home, project),
            route: crate::project_config::RouteAnchor::Captured {
                home: home.to_path_buf(),
                root: project.path().to_path_buf(),
                root_id: project.identity(),
            },
        })
    }

    /// The tier this store reads and writes, for this crate's Dockerfile-pin
    /// tests, which must build a `ProjectDockerfile` over the same store.
    #[cfg(test)]
    pub(crate) fn tier_for_tests(&self) -> ProjectTierPaths {
        self.route.clone()
    }

    /// The store directory this pin state lives in, for a caller's messages.
    pub(crate) fn store_dir(&self) -> &Path {
        self.route.config.parent().unwrap_or_else(|| Path::new(""))
    }

    /// The post-publish finalization fault seam. Production always finalizes.
    fn injected_finalize_failure(&self) -> bool {
        #[cfg(test)]
        {
            self.faults.fail_finalize
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// The pre-publish snapshot fault seam. Production always writes snapshots.
    fn injected_snapshot_failure(&self) -> bool {
        #[cfg(test)]
        {
            self.faults.fail_snapshot
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// The pre-publish manifest fault seam. Production always renames.
    fn injected_publish_failure(&self) -> bool {
        #[cfg(test)]
        {
            self.faults.fail_publish
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// Read the store without taking the lock and without writing anything.
    pub(crate) fn observe(&self) -> Result<ObservedStore, Problem> {
        self.read_state().map(|(observed, _)| observed)
    }

    /// [`Self::observe`], also returning the manifest it read.
    ///
    /// One descriptor traversal, one lock-header read and one manifest read,
    /// with no `pins.lock` and therefore no lock wait: this is the lock-free
    /// launch `load` (R15) and the lock-free `doctor` read. The atomic rename
    /// guarantees one complete old or new document; the returned state names
    /// exactly the store and generation the manifest came from.
    pub(crate) fn read_state(&self) -> Result<(ObservedStore, Current), Problem> {
        let placeholder = Current::empty(LiveGeneration {
            // No generation was ever published, so no snapshot name can collide
            // with this placeholder.
            store_id: StoreId([0_u8; 16]),
            reset_epoch: 1,
        });
        let Some(dir) = VerifiedStoreDir::open(&self.route)? else {
            return Ok((
                ObservedStore {
                    store_dir_id: None,
                    state: ObservedStoreState::Absent { lock: None },
                },
                placeholder,
            ));
        };
        let lock_id = dir.lock_identity()?;
        let header = dir.read_lock_header()?;
        // The manifest reader retries renames internally; the header and
        // manifest are compared *together* before either state is reported, so
        // a `Rotating` header with no manifest can never be called `Absent`.
        match dir.read_manifest()? {
            None => match header {
                Some(LockHeader::Rotating { .. }) => {
                    Err(Problem::Damaged(Damage::InterruptedRotation))
                }
                Some(header) => {
                    let generation = header.generation().unwrap_or(LiveGeneration {
                        store_id: StoreId([0_u8; 16]),
                        reset_epoch: 1,
                    });
                    Ok((
                        ObservedStore {
                            store_dir_id: Some(dir.store_dir_id),
                            state: ObservedStoreState::Absent {
                                lock: lock_id.map(|id| LockObservation { id, header }),
                            },
                        },
                        Current::empty(generation),
                    ))
                }
                None => Ok((
                    ObservedStore {
                        store_dir_id: Some(dir.store_dir_id),
                        state: ObservedStoreState::Absent { lock: None },
                    },
                    placeholder,
                )),
            },
            Some(current) => {
                let generation = compatible_generation(header, current.generation())?;
                Ok((
                    ObservedStore {
                        store_dir_id: Some(dir.store_dir_id),
                        state: ObservedStoreState::Existing {
                            generation,
                            lock_id,
                        },
                    },
                    current,
                ))
            }
        }
    }

    /// Read the store for a diff: take `LOCK_SH` when the lock exists, enforce
    /// the observed generation, and verify the baseline snapshot of each
    /// request's key.
    ///
    /// `requests` names the pending sources, not the digests to fetch: each
    /// baseline is the key's `active` digest in the manifest **this** read
    /// obtains under the lock (B7). A caller-supplied digest list would be the
    /// observation the load made before the lock, and another launch can move
    /// `active` in between.
    pub(crate) fn read_for_diff(
        &self,
        observed: &ObservedStore,
        requests: &[DiffRequest<'_>],
    ) -> Result<DiffState, Problem> {
        let Some(dir) = VerifiedStoreDir::open(&self.route)? else {
            return Err(Problem::Displaced);
        };
        if observed.store_dir_id != Some(dir.store_dir_id) {
            return Err(Problem::Displaced);
        }
        let lock = open_verified_lock_if_present_at(
            &dir.store_fd,
            OsStr::new(LOCK_FILE),
            dir.euid,
            &dir.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| Problem::Unreadable(error_chain(&error)))?;
        let _held = match &lock {
            Some(lock) => {
                match flock_within(
                    &lock.file,
                    crate::host_paths::FlockMode::Shared,
                    std::time::Duration::from_secs(2),
                    |_| {},
                )
                .map_err(|error| Problem::Unreadable(error_chain(&error)))?
                {
                    FlockWait::Acquired => {}
                    FlockWait::TimedOut => {
                        return Err(Problem::Unreadable(
                            "timed out after 2s waiting for pins.lock".to_owned(),
                        ));
                    }
                }
                Some(lock)
            }
            None => None,
        };
        if !observed_lock_matches(observed.state, lock.as_ref().map(|lock| lock.identity)) {
            return Err(Problem::Displaced);
        }
        dir.verify_anchored(lock.as_ref())?;
        let header = dir.read_lock_header()?;
        let Some(current) = dir.read_manifest()? else {
            // No manifest yet: a first-use or post-move-aside store has no
            // baseline to diff against, so every pending source reviews against
            // empty. `Rotating` still fails closed.
            let generation = match header {
                Some(LockHeader::Rotating { .. }) => {
                    return Err(Problem::Damaged(Damage::InterruptedRotation));
                }
                Some(header) => header.generation(),
                None => None,
            };
            let generation = generation.unwrap_or(LiveGeneration {
                // No generation was ever published, so no snapshot name can
                // collide with this placeholder.
                store_id: StoreId([0_u8; 16]),
                reset_epoch: 1,
            });
            return Ok(DiffState {
                generation,
                current: Current::empty(generation),
                snapshots: std::collections::BTreeMap::new(),
                unavailable: std::collections::BTreeMap::new(),
            });
        };
        let generation = compatible_generation(header, current.generation())?;
        if matches!(
            header,
            Some(LockHeader::Rotating {
                prev: Some(prev),
                ..
            }) if prev == current.generation()
        ) {
            return Err(Problem::Damaged(Damage::InterruptedRotation));
        }
        match observed.state {
            ObservedStoreState::Existing {
                generation: expected,
                ..
            } if expected == generation => {}
            ObservedStoreState::Absent { .. } if generation.reset_epoch == 1 => {}
            _ => return Err(Problem::Damaged(Damage::GenerationMismatch)),
        }
        let mut snapshots = std::collections::BTreeMap::new();
        let mut unavailable = std::collections::BTreeMap::new();
        for request in requests {
            let Some(key_state) = current.key_state(request.key) else {
                // No manifest entry for this key: a first use reviews against
                // empty, and there is no baseline snapshot to fetch.
                continue;
            };
            if current.is_approved(request.key, &ContentHash::of(request.candidate)) {
                // Approved while we were inspecting: the question is already
                // answered, so this review needs no baseline for it.
                continue;
            }
            let hash = key_state.active;
            if snapshots.contains_key(&hash) || unavailable.contains_key(&hash) {
                continue;
            }
            match dir.read_snapshot(generation.store_id, &hash) {
                Ok(text) => {
                    snapshots.insert(hash, text);
                }
                Err(reason) => {
                    unavailable.insert(hash, reason);
                }
            }
        }
        Ok(DiffState {
            generation,
            current,
            snapshots,
            unavailable,
        })
    }

    /// The exact approved text for one digest in one generation, re-hashed.
    pub(crate) fn read_snapshot(
        &self,
        store_id: StoreId,
        hash: &ContentHash,
    ) -> Result<String, Unavailable> {
        let dir = VerifiedStoreDir::open(&self.route).map_err(unavailable_problem)?;
        let dir = dir.ok_or(Unavailable::Missing)?;
        dir.read_snapshot(store_id, hash)
    }

    /// Commit one batch under `LOCK_EX`, re-verifying store and generation after
    /// the lock. Nothing is written until the whole next manifest encodes.
    pub(crate) fn update(
        &self,
        expected: &ObservedStore,
        batch: &CommitBatch,
        now_ms: i64,
    ) -> Result<CommitOutcome, WriteError> {
        self.update_within(
            expected,
            batch,
            None,
            now_ms,
            COMMIT_LOCK_WAIT,
            |_| {},
            |_| {},
        )
    }

    /// [`Self::update`] with the project config revision the review read.
    ///
    /// The revision is re-read under `config.lock` and `pins.lock` — once before
    /// any byte is staged, once as the final check before the manifest rename — so
    /// a config replaced while the review was open, or between that check and the
    /// rename, refuses the batch instead of recording approvals for a file nobody
    /// reviewed (#739 finding 1). The pin store's own generation fence cannot see
    /// `config.toml`; this is the missing half.
    pub(crate) fn update_fenced(
        &self,
        expected: &ObservedStore,
        batch: &CommitBatch,
        revision: Option<&ProjectRevision>,
        now_ms: i64,
    ) -> Result<CommitOutcome, WriteError> {
        self.update_within(
            expected,
            batch,
            revision,
            now_ms,
            COMMIT_LOCK_WAIT,
            |_| {},
            |_| {},
        )
    }

    /// [`Self::update`] for the launch path's best-effort active-baseline
    /// recording (R15/D10): the same one commit path, with a brief lock budget
    /// instead of the commit path's. Recording may never delay a launch that has
    /// already decided to boot, so a busy store answers `LockBusy` and the caller
    /// warns and continues; nothing is retried here.
    pub(crate) fn update_recording(
        &self,
        expected: &ObservedStore,
        batch: &CommitBatch,
        now_ms: i64,
    ) -> Result<CommitOutcome, WriteError> {
        self.update_within(
            expected,
            batch,
            None,
            now_ms,
            RECORD_LOCK_WAIT,
            |_| {},
            |_| {},
        )
    }

    /// [`Self::update`] with the pre-publish checkpoint a test interleaves
    /// through: `before_publish` runs after the snapshots and before the
    /// manifest rename, while the exclusive lock is held. Production passes
    /// no-ops, so there is still one commit path.
    #[cfg(test)]
    pub(crate) fn update_checkpointed(
        &self,
        expected: &ObservedStore,
        batch: &CommitBatch,
        now_ms: i64,
        before_publish: impl FnOnce(&Path),
    ) -> Result<CommitOutcome, WriteError> {
        self.update_within(
            expected,
            batch,
            None,
            now_ms,
            COMMIT_LOCK_WAIT,
            before_publish,
            |_| {},
        )
    }

    /// [`Self::update`] with a caller-chosen lock budget, the observation seams
    /// the tests use, or both. Production passes no-ops, so there is still one
    /// commit path.
    #[allow(clippy::too_many_arguments)]
    fn update_within(
        &self,
        expected: &ObservedStore,
        batch: &CommitBatch,
        revision: Option<&ProjectRevision>,
        now_ms: i64,
        lock_wait: std::time::Duration,
        before_publish: impl FnOnce(&Path),
        after_publish: impl FnOnce(&Path),
    ) -> Result<CommitOutcome, WriteError> {
        // A review can be answered before a `config rm` starts; this is where that
        // review stops being a rendering and becomes a commit, so a test can hold a
        // process exactly between the two and put the crash there (#739 C1).
        crate::config_gate::checkpoint(crate::config_gate::Stage::ApprovalPending)
            .map_err(|error| WriteError::Unreadable(error.to_string()))?;
        let dir = VerifiedStoreDir::open(&self.route)?.ok_or(WriteError::NoStore)?;
        if expected.store_dir_id != Some(dir.store_dir_id) {
            return Err(WriteError::IncarnationChanged);
        }
        // A commit that records a review is also a *reader* of one revision of
        // `config.toml`, so it must exclude the config writer for as long as the
        // revision check has to stay true (#739 finding 1). `config.lock` is
        // taken first and held through the manifest rename, the order `config rm`
        // establishes (ADR-0078 decision 7): one order, so no pair of commits can
        // wait on each other. A commit with no revision (the launch path's
        // best-effort baseline recording) is not a review and takes only
        // `pins.lock`.
        let config_lock = match revision {
            Some(_) => Some(open_config_lock(&dir, lock_wait)?),
            None => None,
        };
        let lock = open_verified_lock_at(
            &dir.store_fd,
            OsStr::new(LOCK_FILE),
            dir.euid,
            &dir.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| WriteError::Unreadable(error_chain(&error)))?;
        match crate::host_paths::flock_exclusive_within(&lock.file, lock_wait, |_| {})
            .map_err(|error| WriteError::LockBusy(error_chain(&error)))?
        {
            FlockWait::Acquired => {}
            FlockWait::TimedOut => {
                return Err(WriteError::LockBusy(format!(
                    "timed out after {}s waiting for pins.lock",
                    lock_wait.as_secs()
                )));
            }
        }
        dir.verify_anchored(Some(&lock))?;
        // `verify_anchored` proves the descriptor is still the *live name*; it
        // says nothing about which inode the review observed, so a replaced
        // lock would be accepted. The observation's identity is the fence.
        if !observed_lock_matches(expected.state, Some(lock.identity)) {
            return Err(WriteError::IncarnationChanged);
        }
        let header = dir.read_lock_header()?;
        // A rotation staged but not committed must never accept a stale review.
        if let Some(LockHeader::Rotating {
            prev: Some(prev), ..
        }) = header
            && let Some(current) = dir.read_manifest()?
            && current.generation() == prev
        {
            return Err(WriteError::InterruptedRotation);
        }
        let current = dir.read_manifest()?;
        // The revocation fence for an observed-absent store (#739 finding 3).
        // `rm` deletes the manifest and keeps `pins.lock`'s inode, so the lock
        // identity cannot see that a review predates the removal: the generation
        // can. With no manifest, the header's generation is the only state a
        // review observed, and any generation it did not observe refuses the
        // batch. A legitimate move-aside recreation (same live generation) still
        // passes; a first-use reservation at epoch 1 still passes.
        if current.is_none()
            && observed_generation_is_stale(expected, header.and_then(|header| header.generation()))
        {
            return Err(WriteError::ResetConflict);
        }
        let mut target = match (&current, header) {
            (None, Some(LockHeader::Init(generation))) => {
                if expected.state == (ObservedStoreState::Absent { lock: None })
                    && expected.store_dir_id.is_some()
                    && generation.reset_epoch != 1
                {
                    return Err(WriteError::ResetConflict);
                }
                generation
            }
            (None, Some(LockHeader::Live(generation))) => LiveGeneration {
                store_id: StoreId::generate()
                    .map_err(|error| WriteError::Unreadable(error_chain(&error)))?,
                reset_epoch: generation
                    .checked_next_epoch()
                    .map_err(|_| WriteError::EpochExhausted)?,
            },
            (None, None) => LiveGeneration {
                store_id: StoreId::generate()
                    .map_err(|error| WriteError::Unreadable(error_chain(&error)))?,
                reset_epoch: 1,
            },
            (None, Some(LockHeader::Rotating { .. })) => {
                return Err(WriteError::InterruptedRotation);
            }
            (Some(current), _) => {
                let live = compatible_generation(header, current.generation())?;
                check_expected_generation(expected, live)?;
                live
            }
        };
        // The review read one `config.toml`; this commit may only record
        // approvals under that same revision (#739 finding 1). Verified while
        // `pins.lock` is held and **after** the removal marker and generation
        // fences classified the store, so an interrupted `rm` keeps its own,
        // more specific refusal. Nothing has been written yet.
        verify_revision(revision, &self.route.config)?;
        // The review is complete and the store is classified: a test can hold this
        // process exactly between the fence above and the publication below, which
        // is where a peer would have to publish a replacement config.
        crate::config_gate::checkpoint(crate::config_gate::Stage::RevisionVerified)
            .map_err(|error| WriteError::Unreadable(error.to_string()))?;
        // First-use and post-move-aside writers must stage the target before
        // writing snapshots, so a crash cannot publish mismatched names. A
        // `Rotating` record left by a returned error is unwound here; only a
        // crash (where no rollback can run) leaves it for `InterruptedRotation`.
        let mut rollback = StagedRotation {
            lock: &lock.file,
            restore: None,
        };
        let staged = match (header, &current) {
            (Some(LockHeader::Init(generation)), None) if generation == target => {
                Some((target, false))
            }
            (Some(LockHeader::Rotating { next, .. }), Some(current))
                if next == current.generation() =>
            {
                target = next;
                Some((target, true))
            }
            (Some(LockHeader::Init(generation)), Some(current))
                if generation == current.generation() =>
            {
                Some((target, true))
            }
            (Some(LockHeader::Rotating { .. }), None) => {
                return Err(WriteError::InterruptedRotation);
            }
            (Some(LockHeader::Live(_)), None) => {
                // Move-aside recreation: stage the rotated generation first.
                Some((target, true))
            }
            (None, None) => Some((target, true)),
            _ => None,
        };
        if let Some((generation, write_init)) = staged {
            let record = if write_init && generation.reset_epoch >= 2 {
                LockHeader::Rotating {
                    prev: None,
                    next: generation,
                }
            } else {
                LockHeader::Init(generation)
            };
            // What an ordinary error before the manifest rename must put back, so
            // a returned error leaves the readable store it found. A move-aside
            // recreation had a `Live` record; a roll-forward of an already
            // committed `Rotating` record has the manifest published at `next`,
            // so `Live(next)` is its completion. An `Init` reservation needs no
            // rollback: it re-reads as the same absent store.
            let restore = if matches!(record, LockHeader::Rotating { .. }) {
                Some(match header {
                    Some(LockHeader::Live(live)) => LockHeader::Live(live),
                    _ => LockHeader::Live(generation),
                })
            } else {
                None
            };
            if let Err(error) = write_lock_header(&lock.file, &record) {
                return Err(WriteError::Unreadable(error.to_string()));
            }
            rollback = StagedRotation {
                lock: &lock.file,
                restore,
            };
        }

        let manifest_exists = current.is_some();
        let mut next = current.clone().unwrap_or_else(|| Current::empty(target));
        if next.generation() != target {
            next = Current {
                generation: target,
                records: next.records().clone(),
            };
        }
        let receipts = next.apply_batch(batch, now_ms)?;
        if !manifest_exists && receipts.is_empty() && batch.activate.is_empty() {
            return Ok(CommitOutcome {
                receipts,
                warnings: Vec::new(),
                generation: target,
            });
        }
        let unchanged = manifest_exists
            && current.as_ref().is_some_and(|current| *current == next)
            && !matches!(header, Some(LockHeader::Rotating { .. }));
        if unchanged {
            return Ok(CommitOutcome {
                receipts,
                warnings: Vec::new(),
                generation: target,
            });
        }
        let encoded = next.encode()?;
        let mut warnings = Vec::new();
        for candidate in &batch.approve {
            if ContentHash::of(&candidate.bytes) != candidate.hash {
                return Err(WriteError::SnapshotMismatch);
            }
            let name = snapshot_name(target.store_id, &candidate.hash);
            let name_os = OsString::from(name.clone());
            if self.injected_snapshot_failure() {
                return Err(WriteError::SnapshotUnwritable(format!(
                    "{name} is a directory (injected)"
                )));
            }
            match dir.entry_kind(&name_os) {
                Ok(None) => {
                    dir.write_snapshot(&name_os, &candidate.bytes)?;
                }
                Ok(Some(FileType::RegularFile)) => {
                    if dir.read_snapshot(target.store_id, &candidate.hash).is_err() {
                        dir.write_snapshot(&name_os, &candidate.bytes)?;
                    }
                }
                Ok(Some(kind)) => {
                    return Err(WriteError::SnapshotUnwritable(format!(
                        "{name} is {}",
                        kind_name(kind)
                    )));
                }
                Err(problem) => return Err(problem.into()),
            }
        }
        before_publish(&dir.store_dir);
        // The final revision check, immediately before the rename and inside both
        // locks held since it: every byte of this commit is now staged, and the
        // config a save could publish from here on is excluded by `config.lock`.
        // A replacement that took neither lock (a same-user write, ADR-0078's
        // accepted residual) is still caught here.
        verify_revision(revision, &self.route.config)?;
        // Immediately before the rename, re-check that this writer still holds
        // the live lock names. A lock replaced while the old inode is held lets a
        // second writer lock the replacement concurrently; without this check
        // both read the same manifest and each publishes a next one, and the
        // last rename silently loses the other's approval.
        dir.verify_anchored(Some(&lock))?;
        if let Some(config_lock) = &config_lock {
            dir.verify_config_lock_anchored(config_lock)?;
        }
        if self.injected_publish_failure() {
            return Err(WriteError::Unreadable(
                "renaming pins.json: No space left on device (os error 28) (injected)".to_owned(),
            ));
        }
        if let Err(error) = atomic_write_at_with_prefix(
            &dir.store_fd,
            PIN_TMP_PREFIX,
            OsStr::new(PINS_FILE),
            &encoded,
            0o600,
            &dir.store_dir.join(PINS_FILE),
        ) {
            return Err(WriteError::Unreadable(error_chain(&error)));
        }
        // COMMIT POINT: nothing before this point may leave a staged record.
        rollback.disarm();
        // Released here, after the rename and before the finalization and sweep:
        // the config writer waits no longer than the review's commit point.
        drop(config_lock);
        after_publish(&dir.store_dir);

        // COMMIT POINT has passed. A finalization failure is reported as a
        // warning: the approvals are on disk and the next writer rolls forward.
        let _ = header;
        let finalize = match dir.read_lock_header() {
            Ok(live_header) => should_finalize(live_header),
            Err(problem) => {
                warnings.push(format!(
                    "the approvals were recorded, but the source pin store lock could not be read back ({}); rerun any agent-vm command to finish recovery",
                    problem.line()
                ));
                false
            }
        };
        if finalize {
            let written = if self.injected_finalize_failure() {
                Err(std::io::Error::other("injected finalization failure"))
            } else {
                write_lock_header(&lock.file, &LockHeader::Live(target))
            };
            if let Err(error) = written {
                warnings.push(format!(
                    "the approvals were recorded, but the source pin store lock could not be finalized ({error}); rerun any agent-vm command to finish recovery"
                ));
            }
        }
        let sweep = dir.sweep(&next, &mut warnings);
        if !sweep.complete() {
            warnings.push(format!(
                "pin store cleanup for {} did not finish within the bounded pass; quiesce every agent-vm process for this project and remove the unused pin-*.toml files from that directory, keeping pins.json and pins.lock",
                display(&dir.store_dir)
            ));
        }
        Ok(CommitOutcome {
            receipts,
            warnings,
            generation: target,
        })
    }

    /// Reset the store: rotate `store_id` and advance `reset_epoch` (at least 2),
    /// publish an empty manifest, then sweep every snapshot. `pins.lock` keeps
    /// its inode. `Force` additionally resets a damaged or mismatched store.
    pub(crate) fn reset(&self, mode: ResetMode) -> Result<ResetOutcome, WriteError> {
        let dir = VerifiedStoreDir::open_force(&self.route)?;
        let lock = open_verified_lock_at(
            &dir.store_fd,
            OsStr::new(LOCK_FILE),
            dir.euid,
            &dir.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| WriteError::Unreadable(error_chain(&error)))?;
        match crate::host_paths::flock_exclusive_within(&lock.file, COMMIT_LOCK_WAIT, |_| {})
            .map_err(|error| WriteError::LockBusy(error_chain(&error)))?
        {
            FlockWait::Acquired => {}
            FlockWait::TimedOut => {
                return Err(WriteError::LockBusy(format!(
                    "timed out after {}s waiting for pins.lock",
                    COMMIT_LOCK_WAIT.as_secs()
                )));
            }
        }
        dir.verify_anchored(Some(&lock))?;

        let header = match dir.read_lock_header() {
            Ok(header) => header,
            Err(problem) if mode == ResetMode::Force => {
                if let Problem::Damaged(Damage::CorruptLockHeader) = problem {
                    None
                } else {
                    return Err(problem.into());
                }
            }
            Err(problem) => return Err(problem.into()),
        };
        let manifest = dir.read_manifest_force(mode == ResetMode::Force)?;
        let mut epochs = Vec::new();
        if let Some(epoch) = manifest.as_ref().and_then(ManifestState::epoch) {
            epochs.push(epoch);
        }
        if let Some(header) = header {
            if let Some(generation) = header.generation() {
                epochs.push(generation.reset_epoch);
            }
            if let LockHeader::Rotating { next, .. } = header {
                epochs.push(next.reset_epoch);
            }
        }
        let base_epoch = epochs.into_iter().max().unwrap_or(1);
        let next_epoch = base_epoch
            .checked_add(1)
            .ok_or(WriteError::EpochExhausted)?
            .max(2);
        let next = LiveGeneration {
            store_id: StoreId::generate()
                .map_err(|error| WriteError::Unreadable(error_chain(&error)))?,
            reset_epoch: next_epoch,
        };
        let prev = header.and_then(|header| header.generation());
        write_lock_header(&lock.file, &LockHeader::Rotating { prev, next })
            .map_err(|error| WriteError::Unreadable(error.to_string()))?;
        let empty = Current::empty(next).encode()?;
        atomic_write_at_with_prefix(
            &dir.store_fd,
            PIN_TMP_PREFIX,
            OsStr::new(PINS_FILE),
            &empty,
            0o600,
            &dir.store_dir.join(PINS_FILE),
        )
        .map_err(|error| WriteError::Unreadable(error_chain(&error)))?;
        let mut warnings = Vec::new();
        if let Err(error) = write_lock_header(&lock.file, &LockHeader::Live(next)) {
            warnings.push(format!(
                "the reset was recorded, but the source pin store lock could not be finalized ({error}); rerun any agent-vm command to finish recovery"
            ));
        }
        let complete = dir.sweep_all(&mut warnings).complete();
        Ok(ResetOutcome {
            generation: next,
            warnings,
            cleanup_complete: complete,
        })
    }
}

impl PinStore {
    /// Step 1 of `config rm`: write the marker that makes this store's approvals
    /// unusable, **before** the caller unlinks the config they were recorded for
    /// (ADR-0078 decision 7).
    ///
    /// The marker is a `rotating` record whose manifest still names the previous
    /// generation, and that state is [`Damage::InterruptedRotation`] to every
    /// reader: after this returns, no approval in the manifest can be read,
    /// compared or extended, by a review that already observed it or by one that
    /// starts later. Two state changes are therefore ordered *announce, then
    /// destroy*: a crash between them leaves approvals that are already
    /// unreachable, and [`Self::finish_removal`] (or
    /// [`Self::complete_interrupted_removal`], when the config is already gone)
    /// finishes what the crash started.
    ///
    /// An absent manifest is marked too, and the generation the marker advances
    /// past is what fences a first-use review that observed the empty store. No
    /// directory or lock is created when the store directory itself is absent.
    pub(crate) fn mark_removal(
        &self,
        observation: PinObservation<'_>,
    ) -> Result<PinStart, WriteError> {
        let Some(dir) = VerifiedStoreDir::open(&self.route)? else {
            return Ok(PinStart::NoStore);
        };
        if let PinObservation::Observed(expected) = observation
            && expected.store_dir_id != Some(dir.store_dir_id)
        {
            return Err(WriteError::IncarnationChanged);
        }
        // The store directory exists (it held the removed config), so creating
        // the permanent lock is a fence for an absent store, not a new project.
        let lock = open_verified_lock_at(
            &dir.store_fd,
            OsStr::new(LOCK_FILE),
            dir.euid,
            &dir.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| WriteError::Unreadable(error_chain(&error)))?;
        match crate::host_paths::flock_exclusive_within(&lock.file, COMMIT_LOCK_WAIT, |_| {})
            .map_err(|error| WriteError::LockBusy(error_chain(&error)))?
        {
            FlockWait::Acquired => {}
            FlockWait::TimedOut => {
                return Err(WriteError::LockBusy(format!(
                    "timed out after {}s waiting for pins.lock",
                    COMMIT_LOCK_WAIT.as_secs()
                )));
            }
        }
        dir.verify_anchored(Some(&lock))?;
        // A corrupt header is marked rather than refused: no commit can land
        // across a header this build cannot read, so there is no newer approval to
        // protect, and refusing would leave `config rm` unable to remove a config
        // whose pin store is the reason it is being removed.
        let header = match dir.read_lock_header() {
            Ok(header) => header,
            Err(Problem::Damaged(Damage::CorruptLockHeader))
                if matches!(observation, PinObservation::Fenceless) =>
            {
                None
            }
            Err(problem) => return Err(problem.into()),
        };
        let manifest = dir.read_manifest_force(true)?;
        let live_manifest = match &manifest {
            Some(ManifestState::Current(current)) => Some(current.generation()),
            Some(ManifestState::Damaged) => header.and_then(|header| header.generation()),
            None => None,
        };
        // The same fence a commit uses: an observed store whose generation moved
        // (a peer reset or removed it) is not this observation's to remove again.
        // A normal approval keeps the generation, so approvals recorded after the
        // observation are still this removal's to delete.
        if let PinObservation::Observed(expected) = observation
            && observed_generation_is_stale(
                expected,
                live_manifest.or_else(|| header.and_then(|header| header.generation())),
            )
        {
            return Err(WriteError::ResetConflict);
        }
        // A previous `rm` that died after this marker was written leaves it here;
        // adopting it is how a retried `config rm` resumes instead of reporting a
        // store this release would have to refuse.
        if let Some(LockHeader::Rotating { prev, next }) = header
            && (live_manifest.is_none() || prev == live_manifest)
        {
            return Ok(PinStart::Marked(PinMark {
                next,
                had_manifest: live_manifest.is_some(),
                staged: false,
            }));
        }
        let mut epochs = Vec::new();
        if let Some(generation) = live_manifest {
            epochs.push(generation.reset_epoch);
        }
        if let Some(header) = header {
            if let Some(generation) = header.generation() {
                epochs.push(generation.reset_epoch);
            }
            if let LockHeader::Rotating { next, .. } = header {
                epochs.push(next.reset_epoch);
            }
        }
        let base_epoch = epochs.into_iter().max().unwrap_or(1);
        let next = LiveGeneration {
            store_id: StoreId::generate()
                .map_err(|error| WriteError::Unreadable(error_chain(&error)))?,
            reset_epoch: base_epoch
                .checked_add(1)
                .ok_or(WriteError::EpochExhausted)?
                .max(2),
        };
        // Stage before the unlink: rotating + a manifest at `prev` reads as
        // `InterruptedRotation`, never as a healthy store, so no approval outlives
        // this write and no commit can land into the state it announces.
        write_lock_header(
            &lock.file,
            &LockHeader::Rotating {
                prev: live_manifest,
                next,
            },
        )
        .map_err(|error| WriteError::Unreadable(error.to_string()))?;
        crate::config_gate::checkpoint(crate::config_gate::Stage::Marked).map_err(|error| {
            WriteError::TestGate {
                stage: crate::config_gate::Stage::Marked.wire(),
                error: error.to_string(),
            }
        })?;
        Ok(PinStart::Marked(PinMark {
            next,
            had_manifest: live_manifest.is_some(),
            staged: true,
        }))
    }

    /// Step 2 of `config rm`: unlink the manifest through the verified descriptor,
    /// finalize the marker to `live(next)`, then attempt one bounded cleanup pass
    /// over the snapshots of every generation — a snapshot from an earlier write
    /// that no manifest names is still the bytes of an approval nobody
    /// re-reviewed.
    ///
    /// The revocation is complete when the manifest is gone; the cleanup that
    /// follows is hygiene over bytes nothing names, so it runs whether or not the
    /// header write that finalizes the marker succeeded, and its bound may stop it
    /// short ([`Self::sweep_leftovers`]). Keep `pins.lock`'s inode and the
    /// directory. A refused or failed step before the finalize leaves the marker
    /// rotating, so the store stays fail-closed and the next `config rm` finishes
    /// it.
    pub(crate) fn finish_removal(&self, mark: &PinMark) -> Result<PinRemove, WriteError> {
        let Some(dir) = VerifiedStoreDir::open(&self.route)? else {
            return Ok(PinRemove::Absent);
        };
        let lock = lock_for_removal(&dir)?;
        finish_removal_locked(
            &dir,
            &lock,
            Some(mark.next),
            self.injected_finalize_failure(),
        )
    }

    /// Finish a removal that died after its marker was written: the fail-closed
    /// state is retryable rather than permanent.
    ///
    /// The marker's own target is used, so a retried `config rm` completes the
    /// removal it started rather than starting a second one; a state with no
    /// marker is not this protocol's to repair and is refused unchanged.
    pub(crate) fn complete_interrupted_removal(&self) -> Result<PinRemove, WriteError> {
        let Some(dir) = VerifiedStoreDir::open(&self.route)? else {
            return Ok(PinRemove::Absent);
        };
        let lock = lock_for_removal(&dir)?;
        finish_removal_locked(&dir, &lock, None, self.injected_finalize_failure())
    }

    /// Retry a removal's snapshot sweep: the marker is finalized and `pins.json`
    /// is gone, so every `pin-*.toml` left behind is bytes no approval names.
    ///
    /// Two states need this and neither has a marker to adopt: a kill between the
    /// finalize and the sweep, and a pass the bound in [`MAX_RESET_SWEEP_ENTRIES`]
    /// stopped. It runs one more bounded pass over the directory from its first
    /// entry, which is not a cursor: a padded directory can make every pass stop
    /// at the same place, so this may remove nothing. It creates nothing —
    /// `pins.lock` must already exist, because a store that never committed or
    /// removed anything has nothing of this protocol's to sweep.
    ///
    /// A `pins.json` makes it a live approval authority rather than leftovers, and
    /// a header this build cannot read is not a state the removal protocol leaves:
    /// both are left untouched rather than repaired by a sweep.
    ///
    /// The manifest probe admits a sweep only on `ENOENT` — a manifest that is there
    /// is not swept, and a probe that failed is not evidence of absence on a
    /// destructive path, so it is propagated. Both `init` and `live` are accepted:
    /// snapshots are written before the `pins.json` rename, so a write that died
    /// before its rename leaves staged bytes under whichever header was current,
    /// `pins.lock` is held here so nothing is mid-flight, and neither header names
    /// an approval while no manifest exists. What this cannot observe is *why* the
    /// bytes are there, so nothing it reports claims a history.
    pub(crate) fn sweep_leftovers(&self) -> Result<LeftoverSweep, WriteError> {
        let Some(dir) = VerifiedStoreDir::open(&self.route)? else {
            return Ok(LeftoverSweep::NoStore);
        };
        let Some(lock) = open_verified_lock_if_present_at(
            &dir.store_fd,
            OsStr::new(LOCK_FILE),
            dir.euid,
            &dir.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| WriteError::Unreadable(error_chain(&error)))?
        else {
            return Ok(LeftoverSweep::Untouched);
        };
        match crate::host_paths::flock_exclusive_within(&lock.file, COMMIT_LOCK_WAIT, |_| {})
            .map_err(|error| WriteError::LockBusy(error_chain(&error)))?
        {
            FlockWait::Acquired => {}
            FlockWait::TimedOut => {
                return Err(WriteError::LockBusy(format!(
                    "timed out after {}s waiting for pins.lock",
                    COMMIT_LOCK_WAIT.as_secs()
                )));
            }
        }
        dir.verify_anchored(Some(&lock))?;
        match manifest_presence(&dir.store_fd) {
            Ok(ManifestPresence::Present) => return Ok(LeftoverSweep::InUse),
            Ok(ManifestPresence::Absent) => {}
            Err(error) => {
                return Err(WriteError::Unreadable(format!(
                    "looking for {PINS_FILE} failed ({error})"
                )));
            }
        }
        match dir.read_lock_header() {
            Ok(Some(LockHeader::Init(_) | LockHeader::Live(_))) => {}
            // A marker is a removal's own state, and finishing it is
            // `complete_interrupted_removal`'s job, not a sweep's.
            Ok(Some(LockHeader::Rotating { .. })) => return Err(WriteError::InterruptedRotation),
            Ok(None) | Err(_) => return Ok(LeftoverSweep::Untouched),
        }
        let mut warnings = Vec::new();
        let swept = dir.sweep_all(&mut warnings);
        Ok(LeftoverSweep::Swept { swept, warnings })
    }
}

/// Whether `pins.json` exists, as a value, so the destructive path's rule is one
/// match instead of an `is_ok()` that would take any error for absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManifestPresence {
    Present,
    Absent,
}

fn manifest_presence(store_fd: &OwnedFd) -> Result<ManifestPresence, Errno> {
    manifest_presence_of(
        rustix::fs::statat(store_fd, OsStr::new(PINS_FILE), AtFlags::SYMLINK_NOFOLLOW).map(|_| ()),
    )
}

/// The rule itself, separated so a test can state every arm: only `ENOENT` means
/// the manifest is absent, and an error is not evidence of absence on the
/// destructive path.
pub(crate) fn manifest_presence_of(stat: Result<(), Errno>) -> Result<ManifestPresence, Errno> {
    match stat {
        Ok(()) => Ok(ManifestPresence::Present),
        Err(Errno::NOENT) => Ok(ManifestPresence::Absent),
        Err(error) => Err(error),
    }
}

/// Open (or create) and exclusively lock the permanent `pins.lock` for a removal.
fn lock_for_removal(dir: &VerifiedStoreDir) -> Result<OpenedLock, WriteError> {
    let lock = open_verified_lock_at(
        &dir.store_fd,
        OsStr::new(LOCK_FILE),
        dir.euid,
        &dir.store_dir.join(LOCK_FILE),
    )
    .map_err(|error| WriteError::Unreadable(error_chain(&error)))?;
    match crate::host_paths::flock_exclusive_within(&lock.file, COMMIT_LOCK_WAIT, |_| {})
        .map_err(|error| WriteError::LockBusy(error_chain(&error)))?
    {
        FlockWait::Acquired => {}
        FlockWait::TimedOut => {
            return Err(WriteError::LockBusy(format!(
                "timed out after {}s waiting for pins.lock",
                COMMIT_LOCK_WAIT.as_secs()
            )));
        }
    }
    dir.verify_anchored(Some(&lock))?;
    Ok(lock)
}

/// The destructive half both retry paths share: unlink the manifest if it is still
/// there, finalize the marker, sweep.
///
/// `expected_next` is the target this invocation's own marker named. `None` adopts
/// whatever marker is live, which is what a retried `config rm` does when the
/// config is already gone and the only evidence left is the marker.
fn finish_removal_locked(
    dir: &VerifiedStoreDir,
    lock: &OpenedLock,
    expected_next: Option<LiveGeneration>,
    fail_finalize: bool,
) -> Result<PinRemove, WriteError> {
    let Some(LockHeader::Rotating { next, .. }) = dir.read_lock_header()? else {
        return Err(WriteError::InterruptedRotation);
    };
    if expected_next.is_some_and(|expected| expected != next) {
        // A peer reset (or another removal) rotated the marker on after this
        // invocation staged it: the target is not this removal's to finalize.
        return Err(WriteError::InterruptedRotation);
    }
    let had_manifest = match rustix::fs::statat(
        &dir.store_fd,
        OsStr::new(PINS_FILE),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => true,
        Err(Errno::NOENT) => false,
        Err(error) => {
            return Err(WriteError::Unreadable(format!(
                "removing {PINS_FILE} failed ({error})"
            )));
        }
    };
    // `had_manifest` says a manifest was there when this step began; only a
    // successful unlink says *this* invocation deleted it. A peer can remove it
    // between the probe and the unlink, and the two facts are reported apart so
    // no caller claims a deletion it did not do.
    let mut deleted_manifest = false;
    if had_manifest {
        match rustix::fs::unlinkat(&dir.store_fd, OsStr::new(PINS_FILE), AtFlags::empty()) {
            Ok(()) => deleted_manifest = true,
            Err(Errno::NOENT) => {}
            Err(error) => {
                return Err(WriteError::Unreadable(format!(
                    "removing {PINS_FILE} failed ({error})"
                )));
            }
        }
    }
    crate::config_gate::checkpoint(crate::config_gate::Stage::ManifestUnlinked).map_err(
        |error| WriteError::TestGate {
            stage: crate::config_gate::Stage::ManifestUnlinked.wire(),
            error: error.to_string(),
        },
    )?;
    let mut warnings = Vec::new();
    let written = if fail_finalize {
        Err(std::io::Error::other("injected finalization failure"))
    } else {
        write_lock_header(&lock.file, &LockHeader::Live(next))
    };
    let finalized = match written {
        Ok(()) => true,
        Err(error) => {
            // Not finalized, and not established either: a failed write or truncate
            // leaves a header nobody has read since. The known facts are the ones
            // printed, and no caller may turn this into a finalized marker.
            warnings.push(format!(
                "the source pin store's manifest is gone, but writing its lock header failed ({error}); this command did not establish the header's state, so rerun `agent-vm config rm` in this project"
            ));
            false
        }
    };
    // The revocation is complete here whether or not the header was finalized: no
    // `pins.json` names an approval and nothing can commit across this state. What
    // the sweep does is hygiene over bytes nothing names, so its bound may stop a
    // pass short, and a seam that fails here (`#789` F5) leaves the cleanup undone
    // rather than reporting a reset that already happened as a failure.
    let swept = match crate::config_gate::checkpoint(crate::config_gate::Stage::SweepStarted) {
        Ok(()) => dir.sweep_all(&mut warnings),
        Err(error) => {
            let seam = format!(
                "the debug-only AGENT_VM_TEST_CONFIG_GATE test seam failed at its sweep-started \
                 checkpoint ({error})"
            );
            warnings.push(if finalized {
                format!(
                    "the removal finished, but {seam} and the bounded cleanup pass did not run; \
                     rerun `agent-vm config rm` in this project to try another bounded pass"
                )
            } else {
                format!(
                    "{seam} and the bounded cleanup pass did not run; this command did not finalize \
                     the removal's marker either — rerun `agent-vm config rm` in this project to try \
                     another bounded pass"
                )
            });
            SweepPass::not_run()
        }
    };
    Ok(PinRemove::Removed {
        had_manifest,
        deleted_manifest,
        swept,
        finalized,
        warnings,
    })
}

/// What [`PinStore::sweep_leftovers`] found and did.
#[derive(Debug)]
pub(crate) enum LeftoverSweep {
    /// No store directory: nothing was looked at and nothing was created.
    NoStore,
    /// No `pins.lock`, or a header this build does not read as a removal's
    /// state: the bytes are not this command's to sweep.
    Untouched,
    /// A `pins.json` is present, so the snapshots may be the bytes of live
    /// approvals: not leftovers.
    InUse,
    /// One bounded pass over the leftovers.
    Swept {
        swept: SweepPass,
        warnings: Vec<String>,
    },
}

/// What `config rm` observed of the source pin store when it started.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PinObservation<'a> {
    /// A healthy store, observed before the config was unlinked: the marker must
    /// still describe this observation.
    Observed(&'a ObservedStore),
    /// The store's lock header cannot be read: mark and repair without a
    /// generation fence, because no commit can land across such a header.
    Fenceless,
}

/// What [`PinStore::mark_removal`] staged.
#[derive(Debug)]
pub(crate) enum PinStart {
    /// No store directory: nothing was marked, fenced or created.
    NoStore,
    /// The marker this removal owns.
    Marked(PinMark),
}

/// A staged removal marker, as [`PinStore::finish_removal`] reads it back.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PinMark {
    /// The generation the removal finalizes, and the one a review that observed
    /// the store cannot cross.
    pub(crate) next: LiveGeneration,
    /// Whether approvals (or an undecodable manifest) were there to delete.
    pub(crate) had_manifest: bool,
    /// False when this invocation adopted a crashed removal's marker.
    pub(crate) staged: bool,
}

/// Whether a source-pin removal is staged in the store behind `store_fd` and
/// unfinished.
///
/// Read-only, lock-free, descriptor-relative and creates nothing: it answers one
/// question for the config writer, which may not publish a replacement config over
/// a removal that is half done. A `rotating` record is exactly that state — no
/// other writer survives leaving one behind, because a returned error unwinds its
/// own stage. A missing or unreadable lock, or one this build cannot parse, is not
/// a marker: only the state `config rm` writes refuses a publication.
pub(crate) fn removal_pending(store_fd: &OwnedFd) -> bool {
    // The verified, non-blocking open a lock read uses (#789 review): a
    // `pins.lock` that is a FIFO or a device must answer "not a marker" instead of
    // blocking the caller, and `O_NONBLOCK` plus the regular-file check is what
    // makes that true. This runs in `image set-default`'s preflight before any
    // acquisition and in `save` under `config.lock`, so a hang here would hang a
    // command that writes nothing.
    let Ok(Some(lock)) = open_verified_lock_if_present_at(
        store_fd,
        OsStr::new(LOCK_FILE),
        crate::host_paths::current_euid(),
        Path::new(LOCK_FILE),
    ) else {
        return false;
    };
    matches!(
        read_header_bytes(&lock.file),
        Ok(Some(LockHeader::Rotating { .. }))
    )
}

/// What [`PinStore::remove`] did.
#[derive(Debug)]
pub(crate) enum PinRemove {
    /// No store directory: nothing was removed or fenced.
    Absent,
    /// The generation was advanced; `had_manifest` says whether approvals or
    /// snapshots were deleted.
    Removed {
        had_manifest: bool,
        /// Whether this invocation unlinked the manifest itself. A manifest that
        /// was there when the step began but gone at the unlink was removed by a
        /// peer, so a caller may report its absence but not its deletion.
        deleted_manifest: bool,
        /// What the bounded cleanup pass did, as counts of what it removed and
        /// of what it could not.
        swept: SweepPass,
        /// Whether this invocation finalized the marker. `false` means it did not
        /// establish the header's state, so no caller may claim the removal
        /// completed.
        finalized: bool,
        warnings: Vec<String>,
    },
}

enum ManifestState {
    Current(Current),
    Damaged,
}

impl ManifestState {
    fn epoch(&self) -> Option<u64> {
        match self {
            Self::Current(current) => Some(current.generation().reset_epoch),
            Self::Damaged => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResetMode {
    Normal,
    Force,
}

#[derive(Debug)]
pub(crate) struct ResetOutcome {
    pub(crate) generation: LiveGeneration,
    pub(crate) warnings: Vec<String>,
    pub(crate) cleanup_complete: bool,
}

/// The `Rotating` record a commit stages before its snapshots, and the header
/// that unwinds it.
///
/// Staging before the snapshots is what makes a crash safe:
/// `rotating + absent manifest` is `InterruptedRotation`, never a store called
/// `Absent`. A returned error is *not* a crash, though, and leaving the record
/// behind turns an ordinary write failure into a store only a force reset can
/// recover. While the exclusive lock is still held, dropping this guard puts the
/// readable header back; [`Self::disarm`] at the commit point keeps the staged
/// record for the finalization step.
struct StagedRotation<'a> {
    lock: &'a std::fs::File,
    /// `None` when no `Rotating` record was staged: nothing to unwind.
    restore: Option<LockHeader>,
}

impl StagedRotation<'_> {
    fn disarm(&mut self) {
        self.restore = None;
    }
}

impl Drop for StagedRotation<'_> {
    fn drop(&mut self) {
        if let Some(restore) = self.restore {
            // Best effort: a header write that fails here is the same fault that
            // broke the publish, and the next writer's recovery is unchanged.
            let _ = write_lock_header(self.lock, &restore);
        }
    }
}

/// Whether the lock a writer holds is the one its observation recorded.
///
/// `pins.lock` is a permanent inode *and* the serialization point, so its
/// identity is part of what a review observed. A store with no lock yet is the
/// one transition a writer may perform itself: creating the permanent lock
/// (first use, or a recreation after the manifest was moved aside). Every other
/// presence or identity difference means the store being written is not the one
/// that was reviewed.
/// Whether the generation an observation saw no longer describes a manifest-less
/// store.
///
/// A removal keeps `pins.lock`'s inode, so the lock identity cannot see that a
/// review predates it: the header generation can. With no manifest, that
/// generation is the only state the review observed, and any generation it did
/// not observe refuses the batch (or the removal). A legitimate move-aside
/// recreation (same live generation) and a first-use reservation at epoch 1 still
/// pass.
fn observed_generation_is_stale(expected: &ObservedStore, live: Option<LiveGeneration>) -> bool {
    match expected.state {
        ObservedStoreState::Existing { generation, .. } => Some(generation) != live,
        ObservedStoreState::Absent {
            lock: Some(observation),
        } => observation.header.generation() != live,
        ObservedStoreState::Absent { lock: None } => live.is_some_and(|live| live.reset_epoch != 1),
    }
}

fn observed_lock_matches(state: ObservedStoreState, acquired: Option<FileIdentity>) -> bool {
    let observed = match state {
        ObservedStoreState::Existing { lock_id, .. } => lock_id,
        ObservedStoreState::Absent { lock } => lock.map(|observation| observation.id),
    };
    match (observed, acquired) {
        (Some(observed), Some(acquired)) => observed == acquired,
        (None, _) => true,
        (Some(_), None) => false,
    }
}

fn check_expected_generation(
    expected: &ObservedStore,
    live: LiveGeneration,
) -> Result<(), WriteError> {
    match expected.state {
        ObservedStoreState::Existing { generation, .. } => {
            if generation == live {
                Ok(())
            } else if live.reset_epoch > generation.reset_epoch {
                Err(WriteError::ResetConflict)
            } else if generation.store_id != live.store_id {
                Err(WriteError::IncarnationChanged)
            } else {
                Err(WriteError::ResetConflict)
            }
        }
        ObservedStoreState::Absent { .. } if live.reset_epoch == 1 => Ok(()),
        ObservedStoreState::Absent { .. } => Err(WriteError::ResetConflict),
    }
}

fn compatible_generation(
    header: Option<LockHeader>,
    current: LiveGeneration,
) -> Result<LiveGeneration, Problem> {
    match header {
        None => Ok(current),
        Some(header) => match header {
            LockHeader::Init(generation) | LockHeader::Live(generation) => {
                if generation == current {
                    Ok(current)
                } else {
                    Err(Problem::Damaged(Damage::GenerationMismatch))
                }
            }
            LockHeader::Rotating { prev, next } => {
                if current == next {
                    // The manifest was published at the rotation's target: the
                    // commit point passed and only the header's finalization did
                    // not. The approvals are the committed ones.
                    Ok(current)
                } else if prev == Some(current) {
                    // Staged, not committed: the manifest still names the
                    // generation the rotation is replacing. This is not a
                    // readable store with a stale header; it is a change that
                    // was announced and never finished, so it fails closed.
                    Err(Problem::Damaged(Damage::InterruptedRotation))
                } else {
                    Err(Problem::Damaged(Damage::GenerationMismatch))
                }
            }
        },
    }
}

fn should_finalize(live_header: Option<LockHeader>) -> bool {
    // A live header is already final; init and rotating are both pre-final.
    !matches!(live_header, Some(LockHeader::Live(_)))
}

/// Re-read the reviewed project config and refuse unless it is still the file
/// that review read.
///
/// One function so the early check (before any snapshot byte is written) and the
/// final one (immediately before the manifest rename) cannot drift apart: both
/// must hold, and both are the same fence (#739 finding 1).
fn verify_revision(revision: Option<&ProjectRevision>, config: &Path) -> Result<(), WriteError> {
    match revision {
        Some(revision) => revision.verify(config),
        None => Ok(()),
    }
}

/// Take the project config writer's lock for a commit that records a review.
///
/// Verified through the same store descriptor as every other name this commit
/// touches, and created when absent exactly as the first `save` bootstrap does:
/// a writer that starts after this commit must find and contend on this inode
/// rather than create a second one.
fn open_config_lock(
    dir: &VerifiedStoreDir,
    wait: std::time::Duration,
) -> Result<OpenedLock, WriteError> {
    let path = dir.store_dir.join(CONFIG_LOCK_FILE);
    let lock = open_verified_lock_at(&dir.store_fd, OsStr::new(CONFIG_LOCK_FILE), dir.euid, &path)
        .map_err(|error| WriteError::ConfigLockUnopenable(error_chain(&error)))?;
    match crate::host_paths::flock_exclusive_within(&lock.file, wait, |_| {})
        .map_err(|error| WriteError::ConfigLockBusy(error_chain(&error)))?
    {
        FlockWait::Acquired => Ok(lock),
        FlockWait::TimedOut => Err(WriteError::ConfigLockBusy(format!(
            "timed out after {}s waiting for another agent-vm config writer",
            wait.as_secs()
        ))),
    }
}

/// One opened and verified project store.
struct VerifiedStoreDir {
    projects_fd: OwnedFd,
    store_fd: OwnedFd,
    project_id: OsString,
    store_dir: PathBuf,
    store_dir_id: FileIdentity,
    euid: u32,
}

impl VerifiedStoreDir {
    fn open(route: &ProjectTierPaths) -> Result<Option<Self>, Problem> {
        let Some(dir) = Self::open_verified(route)? else {
            return Ok(None);
        };
        // The descriptor is the anchor; the route check adds the ADR-0073 alias
        // refusal. Running it after the descriptor open lets a symlinked store
        // directory be reported as `DirNotDirectory`, not as an opaque route.
        check_store_route(route).map_err(|error| Problem::Unreadable(error_chain(&error)))?;
        Ok(Some(dir))
    }

    /// [`Self::open`] for a reset that must reach a store the route refuses only
    /// because its bytes are damaged. The directory route itself is still
    /// verified.
    fn open_force(route: &ProjectTierPaths) -> Result<Self, Problem> {
        let dir = Self::open_verified(route)?
            .ok_or_else(|| Problem::Unreadable("no source pin store".to_owned()))?;
        check_store_route(route).map_err(|error| Problem::Unreadable(error_chain(&error)))?;
        Ok(dir)
    }

    fn open_verified(route: &ProjectTierPaths) -> Result<Option<Self>, Problem> {
        let store_dir = route
            .config
            .parent()
            .ok_or_else(|| Problem::Unreadable("the store has no directory".to_owned()))?
            .to_path_buf();
        let projects_dir = store_dir
            .parent()
            .ok_or_else(|| Problem::Unreadable("the store has no parent".to_owned()))?
            .to_path_buf();
        let project_id = store_dir
            .file_name()
            .ok_or_else(|| Problem::Unreadable("the store has no name".to_owned()))?
            .to_os_string();
        let euid = current_euid();
        let projects_fd = match rustix::fs::open(
            &projects_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP) | Err(rustix::io::Errno::NOTDIR) => {
                return Err(Problem::Untrusted(AuthorityRefusal::DirNotDirectory));
            }
            Err(error) => {
                return Err(Problem::Unreadable(format!(
                    "opening {}: {error}",
                    display(&projects_dir)
                )));
            }
        };
        let projects_facts = opened_dir_facts(&projects_fd, &display(&projects_dir))
            .map_err(|error| Problem::Unreadable(error_chain(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&projects_facts), euid) {
            return Err(Problem::Untrusted(refusal));
        }
        let store_fd = match rustix::fs::openat(
            &projects_fd,
            &project_id,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP) | Err(rustix::io::Errno::NOTDIR) => {
                return Err(Problem::Untrusted(AuthorityRefusal::DirNotDirectory));
            }
            Err(error) => {
                return Err(Problem::Unreadable(format!(
                    "opening {}: {error}",
                    display(&store_dir)
                )));
            }
        };
        let store_facts = opened_dir_facts(&store_fd, &display(&store_dir))
            .map_err(|error| Problem::Unreadable(error_chain(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&store_facts), euid) {
            return Err(Problem::Untrusted(refusal));
        }
        let store_dir_id = FileIdentity {
            dev: store_facts.dev,
            ino: store_facts.ino,
        };
        Ok(Some(Self {
            projects_fd,
            store_fd,
            project_id,
            store_dir,
            store_dir_id,
            euid,
        }))
    }

    fn lock_identity(&self) -> Result<Option<FileIdentity>, Problem> {
        match open_verified_lock_if_present_at(
            &self.store_fd,
            OsStr::new(LOCK_FILE),
            self.euid,
            &self.store_dir.join(LOCK_FILE),
        ) {
            Ok(lock) => Ok(lock.map(|lock| lock.identity)),
            Err(error) => Err(Problem::Unreadable(error_chain(&error))),
        }
    }

    fn read_lock_header(&self) -> Result<Option<LockHeader>, Problem> {
        let Some(lock) = open_verified_lock_if_present_at(
            &self.store_fd,
            OsStr::new(LOCK_FILE),
            self.euid,
            &self.store_dir.join(LOCK_FILE),
        )
        .map_err(|error| Problem::Unreadable(error_chain(&error)))?
        else {
            return Ok(None);
        };
        read_header_bytes(&lock.file)
    }

    /// Re-verify the descriptor pair and the live names after a lock was taken:
    /// a replaced store or lock must fail closed, never look like an absent one.
    fn verify_anchored(&self, lock: Option<&OpenedLock>) -> Result<(), Problem> {
        let projects_facts = opened_dir_facts(&self.projects_fd, &"the projects directory")
            .map_err(|error| Problem::Unreadable(error_chain(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&projects_facts), self.euid) {
            return Err(Problem::Untrusted(refusal));
        }
        let store_facts = opened_dir_facts(&self.store_fd, &"the project store")
            .map_err(|error| Problem::Unreadable(error_chain(&error)))?;
        if let Some(refusal) = authority_dir_refusal(dir_facts(&store_facts), self.euid) {
            return Err(Problem::Untrusted(refusal));
        }
        let anchored = rustix::fs::statat(
            &self.projects_fd,
            &self.project_id,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|_| Problem::Displaced)?;
        if FileType::from_raw_mode(anchored.st_mode) != FileType::Directory
            || anchored.st_dev as u64 != self.store_dir_id.dev
            || anchored.st_ino != self.store_dir_id.ino
        {
            return Err(Problem::Displaced);
        }
        if let Some(lock) = lock {
            let live = rustix::fs::statat(
                &self.store_fd,
                OsStr::new(LOCK_FILE),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|_| Problem::Displaced)?;
            let live_identity = FileIdentity {
                dev: live.st_dev as u64,
                ino: live.st_ino,
            };
            if FileType::from_raw_mode(live.st_mode) != FileType::RegularFile
                || live_identity != lock.identity
            {
                return Err(Problem::Displaced);
            }
        }
        Ok(())
    }

    fn read_manifest(&self) -> Result<Option<Current>, Problem> {
        self.read_manifest_inner()
    }

    /// Re-verify the live `config.lock` name against the inode this commit holds,
    /// immediately before the manifest rename.
    ///
    /// Nothing this protocol runs unlinks that inode, so this can only fail on a
    /// same-user replacement; when it does, the held descriptor no longer excludes
    /// a config writer and the commit must not publish.
    fn verify_config_lock_anchored(&self, held: &OpenedLock) -> Result<(), Problem> {
        let live = rustix::fs::statat(
            &self.store_fd,
            OsStr::new(CONFIG_LOCK_FILE),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|_| Problem::Displaced)?;
        // `st_dev` is 32-bit on macOS and 64-bit on Linux; the cast is what the
        // neighbouring fence uses, and clippy rejects a conversion that is a
        // no-op on the platform it runs on.
        let live_identity = FileIdentity {
            dev: live.st_dev as u64,
            ino: live.st_ino,
        };
        if FileType::from_raw_mode(live.st_mode) != FileType::RegularFile
            || live_identity != held.identity
        {
            return Err(Problem::Displaced);
        }
        Ok(())
    }
    fn read_manifest_force(&self, force: bool) -> Result<Option<ManifestState>, WriteError> {
        match self.read_manifest_inner() {
            Ok(None) => Ok(None),
            Ok(Some(current)) => Ok(Some(ManifestState::Current(current))),
            Err(Problem::Damaged(_)) if force => Ok(Some(ManifestState::Damaged)),
            Err(Problem::Newer { v }) => Err(WriteError::Newer { v }),
            Err(problem) => Err(problem.into()),
        }
    }

    fn read_manifest_inner(&self) -> Result<Option<Current>, Problem> {
        let path = self.store_dir.join(PINS_FILE);
        authority_manifest::read_settled(|| {
            match rustix::fs::statat(
                &self.store_fd,
                OsStr::new(PINS_FILE),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(stat) => {
                    let kind = FileType::from_raw_mode(stat.st_mode);
                    if kind == FileType::Symlink {
                        return Attempt::Done(Err(Problem::Untrusted(
                            AuthorityRefusal::ThroughSymlink,
                        )));
                    }
                    if kind != FileType::RegularFile {
                        return Attempt::Done(Err(Problem::Damaged(Damage::NotAFile(kind))));
                    }
                }
                Err(rustix::io::Errno::NOENT) => return Attempt::Done(Ok(None)),
                Err(error) => {
                    return Attempt::Done(Err(Problem::Unreadable(format!(
                        "stating {}: {error}",
                        display(&path)
                    ))));
                }
            }
            let opened = match open_regular_no_follow_at_classified_checkpointed(
                &self.store_fd,
                OsStr::new(PINS_FILE),
                &path,
                || {},
                || {},
            ) {
                Err(error) => {
                    return Attempt::Done(Err(Problem::Unreadable(error_chain(&error))));
                }
                Ok(crate::host_paths::OpenNoFollowOutcome::File(opened)) => opened,
                Ok(crate::host_paths::OpenNoFollowOutcome::Symlink) => {
                    return Attempt::Done(Err(Problem::Untrusted(
                        AuthorityRefusal::ThroughSymlink,
                    )));
                }
                Ok(crate::host_paths::OpenNoFollowOutcome::NotRegular(kind)) => {
                    return Attempt::Done(Err(Problem::Damaged(Damage::NotAFile(kind))));
                }
                Ok(crate::host_paths::OpenNoFollowOutcome::NotFound) => return Attempt::Retry,
            };
            let dir = || {
                opened_dir_facts(&self.store_fd, &"the project store")
                    .map(|facts| dir_facts(&facts))
                    .map_err(|error| ManifestProblem::Unreadable(error_chain(&error)))
            };
            Attempt::Done(
                match authority_manifest::classify_opened(opened, dir, self.euid, &POLICY) {
                    Attempt::Retry => return Attempt::Retry,
                    Attempt::Done(Ok(Measured::Bytes { bytes, .. })) => {
                        match Current::decode(&bytes) {
                            Ok(current) => Ok(Some(current)),
                            Err(DecodeFailure::Newer { v }) => Err(Problem::Newer { v }),
                            Err(DecodeFailure::OlderVersion(v)) => {
                                Err(Problem::Damaged(Damage::OlderVersion(v)))
                            }
                            Err(DecodeFailure::Undecodable) => {
                                Err(Problem::Damaged(Damage::Undecodable))
                            }
                            Err(DecodeFailure::Invalid(clause)) => {
                                Err(Problem::Damaged(Damage::Invalid(clause)))
                            }
                        }
                    }
                    Attempt::Done(Ok(Measured::OversizedNewer { v })) => Err(Problem::Newer { v }),
                    Attempt::Done(Err(problem)) => Err(problem.into()),
                },
            )
        })
        .unwrap_or(Err(Problem::Unsettled))
    }

    fn entry_kind(&self, name: &OsStr) -> Result<Option<FileType>, Problem> {
        match rustix::fs::statat(&self.store_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => Err(Problem::Unreadable(format!(
                "stating {}: {error}",
                display(&self.store_dir.join(name))
            ))),
        }
    }

    fn write_snapshot(&self, name: &OsStr, bytes: &[u8]) -> Result<(), WriteError> {
        atomic_write_at_with_prefix(
            &self.store_fd,
            PIN_TMP_PREFIX,
            name,
            bytes,
            0o600,
            &self.store_dir.join(name),
        )
        .map_err(|error| WriteError::SnapshotUnwritable(error_chain(&error)))
    }

    fn read_snapshot(&self, store_id: StoreId, hash: &ContentHash) -> Result<String, Unavailable> {
        let name = snapshot_name(store_id, hash);
        let path = self.store_dir.join(&name);
        match rustix::fs::statat(&self.store_fd, OsStr::new(&name), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                return Err(Unavailable::NotTrusted(AuthorityRefusal::ThroughSymlink));
            }
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
                return Err(Unavailable::NotAFile);
            }
            Ok(_) => {}
            Err(rustix::io::Errno::NOENT) => return Err(Unavailable::Missing),
            Err(error) => return Err(Unavailable::Unreadable(format!("{error}"))),
        }
        let opened = match open_regular_no_follow_at_classified_checkpointed(
            &self.store_fd,
            OsStr::new(&name),
            &path,
            || {},
            || {},
        ) {
            Ok(crate::host_paths::OpenNoFollowOutcome::File(opened)) => opened,
            Ok(crate::host_paths::OpenNoFollowOutcome::Symlink) => {
                return Err(Unavailable::NotTrusted(AuthorityRefusal::ThroughSymlink));
            }
            Ok(crate::host_paths::OpenNoFollowOutcome::NotRegular(_)) => {
                return Err(Unavailable::NotAFile);
            }
            Ok(crate::host_paths::OpenNoFollowOutcome::NotFound) => {
                return Err(Unavailable::Missing);
            }
            Err(error) => return Err(Unavailable::Unreadable(format!("{error:#}"))),
        };
        let facts = opened.facts();
        let store_dir_facts = match opened_dir_facts(&self.store_fd, &"the project store") {
            Ok(facts) => facts,
            Err(error) => return Err(Unavailable::Unreadable(format!("{error:#}"))),
        };
        if let Some(refusal) = authority_refusal(
            Reached::Direct(file_facts(&facts)),
            dir_facts(&store_dir_facts),
            self.euid,
        ) {
            return Err(Unavailable::NotTrusted(refusal));
        }
        if facts.size > MAX_SNAPSHOT_BYTES {
            return Err(Unavailable::TooLarge);
        }
        let bytes = match opened.read_bounded_classified(MAX_SNAPSHOT_BYTES) {
            Ok(bytes) => bytes,
            Err(ReadBoundedError::TooLarge) => return Err(Unavailable::TooLarge),
            Err(ReadBoundedError::Io(error)) => {
                return Err(Unavailable::Unreadable(format!("{error:#}")));
            }
        };
        if ContentHash::of(&bytes) != *hash {
            return Err(Unavailable::HashMismatch);
        }
        String::from_utf8(bytes).map_err(|_| Unavailable::NotUtf8)
    }

    /// Remove snapshots the committed manifest no longer references, plus
    /// abandoned pin temporaries, within fixed scan and unlink bounds.
    fn sweep(&self, next: &Current, warnings: &mut Vec<String>) -> SweepPass {
        let live: std::collections::BTreeSet<String> = next
            .records()
            .values()
            .flat_map(|state| state.approved.iter())
            .map(|approval| snapshot_name(next.generation().store_id, &approval.hash))
            .map(|name| name.to_ascii_lowercase())
            .collect();
        self.sweep_matching(
            MAX_SWEEP_SCAN_ENTRIES,
            MAX_SWEEP_UNLINKS,
            |name| {
                if let Some(kind) = temporary(name) {
                    return Some(kind);
                }
                (is_snapshot_name(OsStr::new(name)) && !live.contains(&name.to_ascii_lowercase()))
                    .then_some(Doomed::Snapshot)
            },
            warnings,
        )
    }

    fn sweep_all(&self, warnings: &mut Vec<String>) -> SweepPass {
        self.sweep_matching(
            MAX_RESET_SWEEP_ENTRIES,
            MAX_RESET_SWEEP_ENTRIES,
            |name| {
                temporary(name)
                    .or_else(|| is_snapshot_name(OsStr::new(name)).then_some(Doomed::Snapshot))
            },
            warnings,
        )
    }

    /// One bounded pass. The bound is charged per name **tried**, because that is
    /// the work: a doomed name whose unlink fails is still work, and a pass that
    /// counted only successes would not be bounded by a hostile directory.
    /// `snapshots` and `temporaries` count successes only, so nothing here reports
    /// an attempt as a removal; `unlinks_failed` and `read_errors` keep the two
    /// ways a name can be missed apart, and `stop` is why the pass stopped.
    fn sweep_matching(
        &self,
        scan_cap: usize,
        unlink_cap: usize,
        doomed: impl Fn(&str) -> Option<Doomed>,
        warnings: &mut Vec<String>,
    ) -> SweepPass {
        let mut pass = SweepPass::none();
        let Ok(mut dir) = rustix::fs::Dir::read_from(&self.store_fd) else {
            warnings.push(format!(
                "could not list {}: pin store cleanup did not run",
                display(&self.store_dir)
            ));
            pass.stop = SweepStop::NotRun;
            return pass;
        };
        let mut scanned = 0_usize;
        let mut attempts = 0_usize;
        while let Some(entry) = dir.read() {
            // The entry's own result first: a name the walk could not read is a
            // fact of this pass whether or not the bound is due, so it may not be
            // reported as the bound and may not hide behind it.
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    pass.read_errors += 1;
                    pass.stop = SweepStop::ReadFailed;
                    break;
                }
            };
            if scanned >= scan_cap {
                pass.stop = SweepStop::Bound;
                break;
            }
            scanned += 1;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let Ok(name) = std::str::from_utf8(bytes) else {
                continue;
            };
            if name.contains('/') {
                continue;
            }
            let Some(kind) = doomed(name) else {
                continue;
            };
            if attempts >= unlink_cap {
                pass.stop = SweepStop::Bound;
                break;
            }
            attempts += 1;
            match rustix::fs::unlinkat(&self.store_fd, entry.file_name(), AtFlags::empty()) {
                Ok(()) => match kind {
                    Doomed::Snapshot => pass.snapshots += 1,
                    Doomed::Temporary => pass.temporaries += 1,
                },
                // A failed unlink does not stop the pass: the next name may still
                // be removable, and the failure is reported by its own count.
                Err(_) => pass.unlinks_failed += 1,
            }
        }
        pass
    }
}

/// Which class of abandoned file a name is, when a pass may remove it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Doomed {
    /// `pin-<store id>-<digest>.toml`: the bytes of an approval.
    Snapshot,
    /// An abandoned `.agent-vm-pin-tmp-*`, never an approval's bytes.
    Temporary,
}

fn temporary(name: &str) -> Option<Doomed> {
    name.starts_with(PIN_TMP_PREFIX)
        .then_some(Doomed::Temporary)
}

/// Why a cleanup pass stopped, when it stopped short of the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SweepStop {
    /// Every name was listed and every doomed one was unlinked.
    End,
    /// The pass reached its scan or unlink bound first.
    Bound,
    /// A directory read failed, so the pass could not see the rest of the names.
    ReadFailed,
    /// The pass was not run at all; the warning that says so is the account.
    NotRun,
}

/// What one bounded cleanup pass did.
///
/// Every count is a fact about this pass and none of them is an estimate:
/// `snapshots` and `temporaries` are **successful** unlinks, `unlinks_failed` is
/// doomed names the pass tried and could not remove, `read_errors` is directory
/// reads that failed, and `stop` is why the pass stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SweepPass {
    pub(crate) snapshots: usize,
    pub(crate) temporaries: usize,
    pub(crate) unlinks_failed: usize,
    pub(crate) read_errors: usize,
    pub(crate) stop: SweepStop,
}

impl SweepPass {
    fn none() -> Self {
        Self {
            snapshots: 0,
            temporaries: 0,
            unlinks_failed: 0,
            read_errors: 0,
            stop: SweepStop::End,
        }
    }

    /// A pass that was never run, for a stage that stopped before it.
    fn not_run() -> Self {
        Self {
            stop: SweepStop::NotRun,
            ..Self::none()
        }
    }

    /// Whether this pass is the whole cleanup: the directory was read to its end
    /// and every doomed name it found is gone.
    pub(crate) fn complete(&self) -> bool {
        self.stop == SweepStop::End && self.unlinks_failed == 0
    }

    /// How many names the pass actually removed.
    pub(crate) fn removed(&self) -> usize {
        self.snapshots + self.temporaries
    }
}

fn kind_name(kind: FileType) -> &'static str {
    if kind.is_dir() {
        "a directory"
    } else {
        "not a regular file"
    }
}

fn read_header_bytes(file: &std::fs::File) -> Result<Option<LockHeader>, Problem> {
    use std::os::unix::fs::FileExt as _;
    let mut buffer = vec![0_u8; MAX_LOCK_HEADER_BYTES + 1];
    let mut read = 0_usize;
    while read < buffer.len() {
        match file.read_at(&mut buffer[read..], read as u64) {
            Ok(0) => break,
            Ok(count) => read += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(Problem::Unreadable(format!(
                    "reading a coordination lock header: {error}"
                )));
            }
        }
    }
    buffer.truncate(read);
    parse_lock_header(&buffer).map_err(Problem::Damaged)
}

fn write_lock_header(file: &std::fs::File, header: &LockHeader) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    let record = encode_lock_header(header);
    let mut written = 0_usize;
    while written < record.len() {
        let count = file.write_at(&record[written..], written as u64)?;
        if count == 0 {
            return Err(std::io::Error::other("short write of a lock header"));
        }
        written += count;
    }
    // A corrupt header may have been longer than one record; the record's own
    // length is the whole header, never a prefix of old bytes.
    rustix::fs::ftruncate(file, LOCK_HEADER_RECORD_BYTES as u64).map_err(std::io::Error::from)
}

fn unavailable_problem(problem: Problem) -> Unavailable {
    match problem {
        Problem::Untrusted(refusal) => Unavailable::NotTrusted(refusal),
        Problem::Damaged(damage) => Unavailable::Unreadable(damage.clause()),
        Problem::Newer { v } => {
            Unavailable::Unreadable(format!("written by a newer agent-vm (v{v})"))
        }
        Problem::Unreadable(error) => Unavailable::Unreadable(error),
        Problem::Unsettled => Unavailable::Unreadable("kept changing while read".to_owned()),
        Problem::Displaced => Unavailable::Unreadable("the store was replaced".to_owned()),
    }
}

/// Keep one read's batch changes pure and testable: this is the state machine
/// `update` applies under the lock.
impl Current {
    pub(crate) fn apply_batch(
        &mut self,
        batch: &CommitBatch,
        now_ms: i64,
    ) -> Result<Vec<Receipt>, WriteError> {
        let mut receipts = Vec::new();
        let mut batch_hashes: std::collections::BTreeMap<
            PinRecordKey,
            std::collections::BTreeSet<ContentHash>,
        > = std::collections::BTreeMap::new();
        for candidate in &batch.approve {
            batch_hashes
                .entry(candidate.key.clone())
                .or_default()
                .insert(candidate.hash);
        }
        let retained: std::collections::BTreeSet<PinRecordKey> =
            batch.retained_keys.iter().cloned().collect();

        // Every `activate` names a digest a load already used, so this batch only
        // *assumes* it is still approved. A peer may have evicted it as the least
        // recently active digest while the review was open; the manifest read
        // under this lock is the authority, and a batch that cannot honour what it
        // assumed must publish nothing.
        for (key, hash) in batch.activate.iter().chain(batch.witness.iter()) {
            if !matches!(
                self.lookup(key, hash),
                crate::config_pins::Lookup::Approved { .. }
            ) {
                return Err(WriteError::BatchStale);
            }
        }

        for candidate in &batch.approve {
            let already = self
                .records
                .get(&candidate.key)
                .is_some_and(|state| state.is_approved(&candidate.hash));
            if !already {
                if !self.records.contains_key(&candidate.key)
                    && self.records.len() >= MAX_PINNED_KEYS
                {
                    self.evict_key(&retained, &batch_hashes)?;
                }
                let state = self
                    .records
                    .entry(candidate.key.clone())
                    .or_insert_with(|| KeyState {
                        active: candidate.hash,
                        approved: vec![Approval {
                            hash: candidate.hash,
                            approved_ms: now_ms,
                            active_ms: now_ms,
                        }],
                    });
                if !state.is_approved(&candidate.hash) {
                    state.approved.push(Approval {
                        hash: candidate.hash,
                        approved_ms: now_ms,
                        active_ms: if candidate.activate { now_ms } else { 0 },
                    });
                }
                if candidate.activate || state.active == candidate.hash {
                    state.active = candidate.hash;
                    if let Some(approval) = state.approval_mut(&candidate.hash) {
                        approval.active_ms = now_ms;
                    }
                }
                Self::evict_approval(state, &candidate.key, &batch_hashes);
            } else if candidate.activate {
                // M5: someone else recorded this digest between the review and
                // this commit. A source's fresh approval still activates — the
                // review's consent is what activation records. A Dockerfile's does
                // not: only a launch's runtime preparation may move a Dockerfile
                // active digest (R16), so a peer-won Dockerfile candidate leaves
                // the peer's choice where it is.
                let state = self.records.get_mut(&candidate.key).expect("checked above");
                if candidate.key.purpose() != crate::config_pins::PinPurpose::Dockerfile
                    && state.active != candidate.hash
                {
                    state.active = candidate.hash;
                    if let Some(approval) = state.approval_mut(&candidate.hash) {
                        approval.active_ms = now_ms;
                    }
                }
            }
            receipts.push(Receipt {
                key: candidate.key.clone(),
                hash: candidate.hash,
                kind: if already {
                    ReceiptKind::AlreadyApproved
                } else {
                    ReceiptKind::Approved
                },
            });
        }
        // The approvals above can evict a digest this same batch activates (an
        // approval at the cap displaces the least recently active one), so the
        // activation is re-checked against the state that is about to be
        // published rather than against the state it was validated on.
        for (key, hash) in &batch.activate {
            if !self.mark_active(key, hash, now_ms) {
                return Err(WriteError::BatchStale);
            }
        }
        Ok(receipts)
    }

    fn evict_key(
        &mut self,
        retained: &std::collections::BTreeSet<PinRecordKey>,
        batch: &std::collections::BTreeMap<PinRecordKey, std::collections::BTreeSet<ContentHash>>,
    ) -> Result<(), WriteError> {
        let victim = self
            .records
            .iter()
            .filter(|(key, _)| !retained.contains(*key) && !batch.contains_key(*key))
            .min_by(|(left_key, left), (right_key, right)| {
                key_age(left)
                    .cmp(&key_age(right))
                    .then_with(|| left_key.cmp(right_key))
            })
            .map(|(key, _)| key.clone());
        let Some(victim) = victim else {
            return Err(WriteError::Full);
        };
        self.records.remove(&victim);
        Ok(())
    }

    /// Cap one key's approvals, protecting its active digest and every digest
    /// this batch writes for it. Eviction order is (active_ms, approved_ms,
    /// sha256): the least recently active, then the least recently approved,
    /// with a deterministic tie-break.
    fn evict_approval(
        state: &mut KeyState,
        key: &PinRecordKey,
        batch: &std::collections::BTreeMap<PinRecordKey, std::collections::BTreeSet<ContentHash>>,
    ) {
        let protected = batch.get(key);
        while state.approved.len() > MAX_APPROVED_PER_SOURCE {
            let victim = state
                .approved
                .iter()
                .enumerate()
                .filter(|(_, approval)| approval.hash != state.active)
                .filter(|(_, approval)| {
                    !protected.is_some_and(|hashes| hashes.contains(&approval.hash))
                })
                .min_by(|(_, left), (_, right)| {
                    (left.active_ms, left.approved_ms, left.hash).cmp(&(
                        right.active_ms,
                        right.approved_ms,
                        right.hash,
                    ))
                })
                .map(|(index, _)| index);
            let Some(index) = victim else {
                break;
            };
            state.approved.remove(index);
        }
    }
}

fn key_age(state: &KeyState) -> i64 {
    state
        .approved
        .iter()
        .find(|approval| approval.hash == state.active)
        .map_or(i64::MIN, |approval| approval.active_ms)
}
