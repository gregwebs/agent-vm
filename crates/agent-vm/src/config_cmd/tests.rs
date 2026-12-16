//! In-crate tests for `config approve`'s decision kernel and commit property.
//!
//! The rows here drive the same two functions production runs, in the same
//! order: [`crate::config_pins::prompt::run`] returns the exact reviewed set,
//! then [`crate::pins_cmd::commit_reviewed`] commits that set under the reviewed
//! project-config revision. The peers in these tests are real store commits, so
//! "evicted" and "replaced" are bytes this store wrote, not a mock's promise.

use std::fs;
use std::path::{Path, PathBuf};

use super::approve::{ExpectRow, expectations_hold};
use crate::config::ConfigPaths;
use crate::config_pins::prompt::{Answer, Outcome};
use crate::config_pins::store::{ApprovalCandidate, CommitBatch, CommitSeams, PinStore};
use crate::config_pins::{ContentHash, PinKey, PinRecordKey};
use crate::project_config_writer::ProjectConfigStore;

/// The kernel's contract against an oracle table, the way
/// `declarations_equivalent_matches_the_oracle_table` pins its adapter.
#[test]
fn expectations_hold_matches_the_oracle_table() {
    for length in 0..=4 {
        for bits in 0u16..(1 << (length * 2)) {
            let rows: Vec<ExpectRow> = (0..length)
                .map(|index| {
                    let shift = index * 2;
                    ExpectRow {
                        inspected: bits & (1 << shift) != 0,
                        digest_equal: bits & (1 << (shift + 1)) != 0,
                    }
                })
                .collect();
            assert_eq!(
                expectations_hold(&rows),
                rows.iter().all(|row| row.inspected && row.digest_equal),
                "for length {length} and bits {bits:016b}"
            );
        }
    }
    // The empty set is vacuously complete: `--expect` with no rows never
    // reaches the kernel (the interactive path does), but the kernel's own
    // contract must still hold.
    assert!(expectations_hold(&[]));
}

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    project: crate::project::ProjectDir,
    config: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let checkout = base.join("checkout");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&checkout).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
        let config = crate::project_config::path(&home, &project);
        Self {
            _root: root,
            home,
            project,
            config,
        }
    }

    fn paths(&self) -> ConfigPaths {
        ConfigPaths::for_test_captured(self.home.clone(), &self.project)
    }

    fn store_dir(&self) -> PathBuf {
        self.config.parent().unwrap().to_path_buf()
    }

    fn write_project(&self, body: &str) {
        let store = self.store_dir();
        fs::create_dir_all(&store).unwrap();
        fs::set_permissions(&store, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        fs::write(&self.config, body).unwrap();
    }

    fn write_repo(&self, relative: &str, body: &str) -> PathBuf {
        let path = self.project.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body).unwrap();
        path
    }

    fn store(&self) -> PinStore {
        PinStore::at_for_tests(&self.home, &self.project)
    }

    fn manifest(&self) -> Option<Vec<u8>> {
        fs::read(self.store_dir().join(crate::config_pins::PINS_FILE)).ok()
    }
}

/// A terminal that answers from a fixed value and counts nothing else.
struct FakeTerminal(Answer);

impl crate::config_pins::prompt::ApprovalTerminal for FakeTerminal {
    fn verify_foreground(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    fn discard_pending_input(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    fn read_answer(&mut self) -> std::io::Result<Answer> {
        Ok(self.0)
    }
}

fn project_with_two_sources(a: &Path, b: &Path) -> String {
    format!(
        "[[sources]]\nname = \"a\"\npath = {a:?}\n\
         [[sources]]\nname = \"b\"\npath = {b:?}\n"
    )
}

fn approve_candidate(
    store: &PinStore,
    key: &PinRecordKey,
    bytes: &[u8],
    activate: bool,
    retained: &[PinRecordKey],
) {
    let observed = store.observe().unwrap();
    store
        .update(
            &observed,
            &CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: key.clone(),
                    hash: ContentHash::of(bytes),
                    bytes: bytes.to_vec(),
                    activate,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: retained.to_vec(),
            },
            1_000,
        )
        .unwrap();
}

/// A captured project whose config declares two pinned sources, its pin-store
/// observation, a batch approving source `a`, and the revision the inspection
/// read: every input `ProjectConfigStore::commit_fenced_pins` takes, from the same
/// sources a `config approve` uses (`inspect_pinned_sources` → `observed()` /
/// `batch()`).
fn with_reviewed_commit(
    test: impl FnOnce(
        &Fixture,
        &PinStore,
        &crate::config_pins::store::ObservedStore,
        &CommitBatch,
        &crate::config_pins::ProjectRevision,
    ),
) {
    let fixture = Fixture::new();
    let a_path = fixture.write_repo("a.toml", "# a\n");
    let b_path = fixture.write_repo("b.toml", "# b\n");
    fixture.write_project(&project_with_two_sources(&a_path, &b_path));
    let inspection = crate::config::inspect_pinned_sources(
        &fixture.paths(),
        &crate::config::SourceSelection::All,
    )
    .unwrap();
    let observed = inspection
        .observed()
        .expect("a captured tier observes its pin store");
    let batch = inspection.batch();
    let revision = batch
        .revision
        .as_ref()
        .expect("a captured project config has a revision");
    let source = &inspection.pending()[0];
    let commit = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: source.key().clone(),
            hash: source.hash,
            bytes: source.candidate().to_vec(),
            activate: true,
        }],
        retained_keys: batch.all_declared_keys.iter().cloned().collect(),
        ..CommitBatch::default()
    };
    test(&fixture, &fixture.store(), &observed, &commit, revision);
}

/// `flock(LOCK_EX|LOCK_NB)` on a fresh open of `path`: `true` when this process could take
/// it (and it is released at once), `false` when another open file description holds it.
fn lock_is_free(path: &Path) -> bool {
    let file = fs::File::open(path)
        .unwrap_or_else(|error| panic!("open {}: {error}", crate::one_line::path(path)));
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => true,
        Err(rustix::io::Errno::WOULDBLOCK) => false,
        Err(error) => panic!("flock {}: {error}", crate::one_line::path(path)),
    }
}

/// `path` exists and its exclusive lock is held by someone else: a writer that started now
/// would wait, and a missing lock file excludes nobody either.
fn holds_lock(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok() && !lock_is_free(path)
}

/// Would a second *process* be excluded as well? `flock` is per open file description, so a
/// fresh open in this process answers for this process only; a save that contends is another
/// `agent-vm`, so the answer that matters is the one a child gives. `true` when the lock is
/// held elsewhere.
fn lock_is_held_elsewhere(path: &Path) -> bool {
    let status = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", "config_cmd::tests::out_of_process_lock_probe"])
        .env("AGENT_VM_LOCK_PROBE", path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("spawning the lock probe");
    match status.code() {
        Some(0) => false,
        Some(1) => true,
        other => panic!(
            "the lock probe for {} exited {other:?}",
            crate::one_line::path(path)
        ),
    }
}

/// The child half of [`lock_is_held_elsewhere`]: run alone with `--exact`, it answers one
/// question with its exit status. In a normal run it has nothing to say.
#[test]
fn out_of_process_lock_probe() {
    let Some(path) = std::env::var_os("AGENT_VM_LOCK_PROBE") else {
        return;
    };
    std::process::exit(if lock_is_free(Path::new(&path)) { 0 } else { 1 });
}

/// The instants one lock-window test observes: each field is the assertion that instant
/// runs, and an instant the test does not name does nothing.
#[derive(Default)]
struct Observed<'a> {
    locks_held: Option<&'a dyn Fn(&Path)>,
    before_publish: Option<&'a dyn Fn(&Path)>,
    renamed: Option<&'a dyn Fn(&Path)>,
    released: Option<&'a dyn Fn(&Path)>,
}

impl CommitSeams for Observed<'_> {
    fn locks_held(&mut self, store_dir: &Path) {
        observe(self.locks_held, store_dir);
    }

    fn before_publish(&mut self, store_dir: &Path) {
        observe(self.before_publish, store_dir);
    }

    fn renamed(&mut self, store_dir: &Path) {
        observe(self.renamed, store_dir);
    }

    fn released(&mut self, store_dir: &Path) {
        observe(self.released, store_dir);
    }
}

fn observe(seam: Option<&dyn Fn(&Path)>, store_dir: &Path) {
    if let Some(seam) = seam {
        seam(store_dir);
    }
}

/// Is an approved snapshot already on disk in `store_dir`?
fn has_snapshot(store_dir: &Path) -> bool {
    fs::read_dir(store_dir).unwrap().any(|entry| {
        entry
            .map(|entry| crate::config_pins::is_snapshot_name(&entry.file_name()))
            .unwrap_or(false)
    })
}

/// #863 §1.8.1: before the commit stages its first byte, it already holds `config.lock`
/// **and** `pins.lock`, so no config writer can publish a replacement for the whole commit,
/// in this process or another.
#[test]
fn the_reviewed_commit_holds_both_locks_before_the_write() {
    with_reviewed_commit(|fixture, store, observed, commit, revision| {
        let reached = std::cell::Cell::new(false);
        let at_locks = |store_dir: &Path| {
            reached.set(true);
            assert!(
                fixture.manifest().is_none(),
                "a manifest exists before the first staged byte"
            );
            assert!(
                holds_lock(&store_dir.join("config.lock")),
                "config.lock is not held before the first staged byte, so a save could publish there"
            );
            assert!(
                holds_lock(&store_dir.join("pins.lock")),
                "pins.lock is not held before the first staged byte"
            );
            assert!(
                lock_is_held_elsewhere(&store_dir.join("config.lock")),
                "another process can take config.lock before the first staged byte"
            );
        };
        let outcome = ProjectConfigStore::commit_fenced_pins_checkpointed(
            store,
            observed,
            commit,
            revision,
            2_000,
            Observed {
                locks_held: Some(&at_locks),
                ..Observed::default()
            },
        )
        .expect("the reviewed commit records the approval");
        assert_eq!(outcome.receipts.len(), 1, "one candidate is recorded");
        assert!(reached.get(), "the locks-held checkpoint ran");
        assert!(
            fixture.manifest().is_some(),
            "the commit published a manifest"
        );
    });
}

/// #863 §1.8.1: with every snapshot already written and the manifest not yet staged, both
/// locks are still held — the interval F-10 found unmeasured, since the pre-publish
/// checkpoint runs after the snapshots.
#[test]
fn the_commit_holds_both_locks_before_publishing_the_manifest() {
    with_reviewed_commit(|fixture, store, observed, commit, revision| {
        let reached = std::cell::Cell::new(false);
        let staged = |store_dir: &Path| {
            reached.set(true);
            assert!(
                has_snapshot(store_dir),
                "the approved bytes are not on disk, so this checkpoint is not after the snapshots"
            );
            assert!(
                fixture.manifest().is_none(),
                "a manifest exists before the pre-publish checkpoint"
            );
            assert!(
                holds_lock(&store_dir.join("config.lock")),
                "config.lock is not held at the pre-publish checkpoint"
            );
            assert!(
                holds_lock(&store_dir.join("pins.lock")),
                "pins.lock is not held at the pre-publish checkpoint"
            );
        };
        let outcome = ProjectConfigStore::commit_fenced_pins_checkpointed(
            store,
            observed,
            commit,
            revision,
            2_000,
            Observed {
                before_publish: Some(&staged),
                ..Observed::default()
            },
        )
        .expect("the reviewed commit records the approval");
        assert_eq!(outcome.receipts.len(), 1, "one candidate is recorded");
        assert!(reached.get(), "the pre-publish checkpoint ran");
        assert!(
            fixture.manifest().is_some(),
            "the commit published a manifest"
        );
    });
}

/// #863 §1.8.1: the manifest rename returns while `config.lock` is still held, so no config
/// writer can publish between the rename and the release — and `pins.lock` is still held for
/// the rest of the commit.
#[test]
fn the_commit_publishes_the_manifest_while_config_lock_is_held() {
    with_reviewed_commit(|fixture, store, observed, commit, revision| {
        let reached = std::cell::Cell::new(false);
        let published = |store_dir: &Path| {
            reached.set(true);
            assert!(
                fixture.manifest().is_some(),
                "the manifest rename had not returned when this checkpoint ran"
            );
            assert!(
                holds_lock(&store_dir.join("config.lock")),
                "config.lock was released at the rename, so a save could publish between the \
                 rename and the release"
            );
            assert!(
                lock_is_held_elsewhere(&store_dir.join("config.lock")),
                "another process can take config.lock while the manifest is published"
            );
            assert!(
                holds_lock(&store_dir.join("pins.lock")),
                "pins.lock is not held after the rename"
            );
        };
        let outcome = ProjectConfigStore::commit_fenced_pins_checkpointed(
            store,
            observed,
            commit,
            revision,
            2_000,
            Observed {
                renamed: Some(&published),
                ..Observed::default()
            },
        )
        .expect("the reviewed commit records the approval");
        assert_eq!(outcome.receipts.len(), 1, "one candidate is recorded");
        assert!(reached.get(), "the rename checkpoint ran");
    });
}

/// #863 §1.8.1: `config.lock` is released at the commit point — after the
/// manifest rename and before the finalization and sweep — while `pins.lock` is
/// still held for the rest of the commit.
#[test]
fn the_reviewed_commit_releases_config_lock_at_the_commit_point() {
    with_reviewed_commit(|fixture, store, observed, commit, revision| {
        let reached = std::cell::Cell::new(false);
        let released = |store_dir: &Path| {
            reached.set(true);
            assert!(
                fixture.manifest().is_some(),
                "the commit point passed before the manifest was published"
            );
            assert!(
                lock_is_free(&store_dir.join("config.lock")),
                "config.lock is still held after the commit point"
            );
            assert!(
                !lock_is_held_elsewhere(&store_dir.join("config.lock")),
                "another process cannot take config.lock after the commit point"
            );
            assert!(
                holds_lock(&store_dir.join("pins.lock")),
                "pins.lock is not held after the commit point"
            );
        };
        let outcome = ProjectConfigStore::commit_fenced_pins_checkpointed(
            store,
            observed,
            commit,
            revision,
            2_000,
            Observed {
                released: Some(&released),
                ..Observed::default()
            },
        )
        .expect("the reviewed commit records the approval");
        assert_eq!(outcome.receipts.len(), 1, "one candidate is recorded");
        assert!(reached.get(), "the post-publish checkpoint ran");
    });
}

/// #863 §1.10: a reviewed commit creates `config.lock` in an existing store that
/// has none, `0600` and one link, exactly as the first save's bootstrap does — so
/// a writer starting later contends on this inode instead of creating a second.
#[test]
fn a_store_without_config_lock_gets_one_from_the_reviewed_commit() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    with_reviewed_commit(|fixture, store, observed, commit, revision| {
        let lock = fixture.store_dir().join("config.lock");
        assert!(!lock.exists(), "the fixture writes only config.toml");
        ProjectConfigStore::commit_fenced_pins(store, observed, commit, Some(revision), 2_000)
            .expect("the reviewed commit records the approval");
        let facts = fs::symlink_metadata(&lock).expect("the commit created config.lock");
        assert!(facts.file_type().is_file(), "config.lock is a regular file");
        assert_eq!(
            facts.permissions().mode() & 0o777,
            0o600,
            "config.lock is 0600"
        );
        assert_eq!(facts.nlink(), 1, "config.lock has one link");
    });
}

/// #739 finding 1, the exact-set half: the commit records only the candidates
/// the prompt returned, never everything the inspection called pending.
///
/// `b` is pending at inspection and approved by a peer before the locked diff
/// read, so the prompt filters it (the question was already answered) and shows
/// only `a`. The commit must contain `a` alone: `b` appears in no receipt, and
/// its approved bytes are untouched.
#[test]
fn the_commit_records_only_the_reviewed_set() {
    let fixture = Fixture::new();
    let a_path = fixture.write_repo("a.toml", "# a\n");
    let b_path = fixture.write_repo("b.toml", "# b\n");
    fixture.write_project(&project_with_two_sources(&a_path, &b_path));
    let inspection = crate::config::inspect_pinned_sources(
        &fixture.paths(),
        &crate::config::SourceSelection::All,
    )
    .unwrap();
    assert_eq!(inspection.pending().len(), 2, "both sources start pending");
    let a_key = PinRecordKey::source(PinKey::for_source(&a_path).unwrap());
    let b_key = PinRecordKey::source(PinKey::for_source(&b_path).unwrap());
    let store = fixture.store();
    // The peer answers `b` between the inspection and the locked read.
    approve_candidate(
        &store,
        &b_key,
        b"# b\n",
        true,
        &[a_key.clone(), b_key.clone()],
    );
    let b_before = fixture.manifest().expect("the peer wrote a manifest");

    let state = store
        .read_for_diff(
            &inspection.observed().unwrap(),
            &inspection
                .pending()
                .iter()
                .map(|source| crate::config_pins::store::DiffRequest {
                    key: source.key(),
                    candidate: source.candidate(),
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let mut terminal = FakeTerminal(Answer::Approve);
    let mut transcript = Vec::new();
    let outcome = crate::config_pins::prompt::run(
        inspection.pending(),
        &state,
        &mut terminal,
        &mut transcript,
    )
    .unwrap();
    let Outcome::Approved(reviewed) = outcome else {
        panic!("a yes answers the one shown source: {outcome:?}");
    };
    assert_eq!(
        reviewed.approved,
        vec![(a_key.clone(), ContentHash::of(b"# a\n"))],
        "only `a` was shown"
    );
    assert_eq!(
        reviewed.witnesses,
        vec![(b_key.clone(), ContentHash::of(b"# b\n"))],
        "`b` is a witness, not an approvable candidate"
    );

    let mut receipts = Vec::new();
    crate::pins_cmd::commit_reviewed(&store, &inspection.batch(), &reviewed, &mut receipts, 2_000)
        .expect("the reviewed candidate commits");
    let receipts = String::from_utf8(receipts).unwrap();
    assert!(receipts.contains("==> approved a "), "{receipts}");
    assert!(
        !receipts.contains(" b ") && !receipts.contains("==> already approved b "),
        "a source the operator never saw must not be recorded or receipted: {receipts}"
    );
    let after = fixture.manifest().expect("the commit wrote a manifest");
    assert_ne!(after, b_before, "`a` was recorded");
    // `b`'s approved digests are exactly the peer's: no second approval.
    let (_, current) = store.read_state().unwrap();
    assert_eq!(
        current.key_state(&b_key).unwrap().approved.len(),
        1,
        "`b` gained no approval from an answer that never showed it"
    );
}

/// #739 finding 1, the witness half: a candidate the prompt filtered as
/// peer-approved, evicted before the commit, refuses the whole batch and writes
/// nothing.
#[test]
fn a_filtered_candidate_evicted_before_the_commit_refuses_and_writes_nothing() {
    let fixture = Fixture::new();
    let a_path = fixture.write_repo("a.toml", "# a\n");
    let b_path = fixture.write_repo("b.toml", "# b\n");
    fixture.write_project(&project_with_two_sources(&a_path, &b_path));
    let inspection = crate::config::inspect_pinned_sources(
        &fixture.paths(),
        &crate::config::SourceSelection::All,
    )
    .unwrap();
    let a_key = PinRecordKey::source(PinKey::for_source(&a_path).unwrap());
    let b_key = PinRecordKey::source(PinKey::for_source(&b_path).unwrap());
    let store = fixture.store();
    let retained = [a_key.clone(), b_key.clone()];
    approve_candidate(&store, &b_key, b"# b\n", true, &retained);
    let state = store
        .read_for_diff(
            &inspection.observed().unwrap(),
            &inspection
                .pending()
                .iter()
                .map(|source| crate::config_pins::store::DiffRequest {
                    key: source.key(),
                    candidate: source.candidate(),
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let mut terminal = FakeTerminal(Answer::Approve);
    let mut transcript = Vec::new();
    let Outcome::Approved(reviewed) = crate::config_pins::prompt::run(
        inspection.pending(),
        &state,
        &mut terminal,
        &mut transcript,
    )
    .unwrap() else {
        panic!("the review is answered");
    };
    assert!(
        reviewed.witnesses.iter().any(|(key, _)| key == &b_key),
        "`b` was filtered as peer-approved, so it is a witness"
    );

    // Evict `b`'s filtered digest inside the same generation: fill the key past
    // `MAX_APPROVED_PER_SOURCE` and move its active pointer, which is exactly
    // how a peer's eviction of the least recently active digest happens.
    let versions: Vec<Vec<u8>> = (1..=17)
        .map(|index| format!("# b version {index}\n").into_bytes())
        .collect();
    // Move the active pointer off the filtered digest, then fill the key to the
    // cap with that digest the only unprotected approval: the eviction pass
    // removes exactly it.
    approve_candidate(&store, &b_key, &versions[0], true, &retained);
    let batch: Vec<ApprovalCandidate> = versions[1..16]
        .iter()
        .map(|bytes| ApprovalCandidate {
            key: b_key.clone(),
            hash: ContentHash::of(bytes),
            bytes: bytes.clone(),
            activate: false,
        })
        .collect();
    let observed = store.observe().unwrap();
    store
        .update(
            &observed,
            &CommitBatch {
                approve: batch,
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: retained.to_vec(),
            },
            2_000,
        )
        .unwrap();
    let (_, current) = store.read_state().unwrap();
    assert!(
        !current.is_approved(&b_key, &ContentHash::of(b"# b\n")),
        "the filtered digest was evicted"
    );
    let before = fixture
        .manifest()
        .expect("the peer's eviction wrote a manifest");

    let error = crate::pins_cmd::commit_reviewed(
        &store,
        &inspection.batch(),
        &reviewed,
        &mut Vec::new(),
        3_000,
    )
    .expect_err("an evicted witness refuses the batch");
    assert!(
        format!("{error:#}").contains("an approval this review assumed was removed"),
        "{error:#}"
    );
    assert_eq!(
        fixture
            .manifest()
            .expect("the refused commit left the manifest"),
        before,
        "a refused batch writes no manifest bytes"
    );
}

/// #739 finding 1, the revision half: a project config replaced while the
/// review is open refuses the batch, and the approvals the config was reviewed
/// under are left byte-identical.
#[test]
fn a_project_config_replaced_during_the_review_refuses_and_writes_nothing() {
    let fixture = Fixture::new();
    let a_path = fixture.write_repo("a.toml", "# a\n");
    let b_path = fixture.write_repo("b.toml", "# b\n");
    fixture.write_project(&project_with_two_sources(&a_path, &b_path));
    let inspection = crate::config::inspect_pinned_sources(
        &fixture.paths(),
        &crate::config::SourceSelection::All,
    )
    .unwrap();
    let store = fixture.store();
    let state = store
        .read_for_diff(
            &inspection.observed().unwrap(),
            &inspection
                .pending()
                .iter()
                .map(|source| crate::config_pins::store::DiffRequest {
                    key: source.key(),
                    candidate: source.candidate(),
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let mut terminal = FakeTerminal(Answer::Approve);
    let mut transcript = Vec::new();
    let Outcome::Approved(reviewed) = crate::config_pins::prompt::run(
        inspection.pending(),
        &state,
        &mut terminal,
        &mut transcript,
    )
    .unwrap() else {
        panic!("the review is answered");
    };
    let before = fixture.manifest();
    // The operator's editor or a peer replaces the config after the answer. The
    // declarations are identical; only the bytes the operator did not review
    // differ, which is exactly what a path comparison cannot see.
    fixture.write_project(&format!(
        "# replaced after the review\n{}",
        project_with_two_sources(&a_path, &b_path)
    ));

    let error = crate::pins_cmd::commit_reviewed(
        &store,
        &inspection.batch(),
        &reviewed,
        &mut Vec::new(),
        2_000,
    )
    .expect_err("a replaced config refuses the batch");
    assert!(
        format!("{error:#}").contains("this project's config was replaced"),
        "{error:#}"
    );
    assert_eq!(
        fixture.manifest(),
        before,
        "a refused batch writes no manifest bytes"
    );
}

/// #863 B08, the identity half: a project config replaced while the review is
/// open by a *new* file with the **same bytes** refuses the batch.
///
/// The digest of the bytes is unchanged, so only the opened file's identity
/// tells the replacement from the reviewed file. A fence that compared bytes
/// alone would record the approval under a file nobody answered for.
#[test]
fn a_reviewed_config_replaced_by_identical_bytes_refuses_and_writes_nothing() {
    let fixture = Fixture::new();
    let a_path = fixture.write_repo("a.toml", "# a\n");
    let b_path = fixture.write_repo("b.toml", "# b\n");
    fixture.write_project(&project_with_two_sources(&a_path, &b_path));
    let inspection = crate::config::inspect_pinned_sources(
        &fixture.paths(),
        &crate::config::SourceSelection::All,
    )
    .unwrap();
    let store = fixture.store();
    let state = store
        .read_for_diff(
            &inspection.observed().unwrap(),
            &inspection
                .pending()
                .iter()
                .map(|source| crate::config_pins::store::DiffRequest {
                    key: source.key(),
                    candidate: source.candidate(),
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let mut terminal = FakeTerminal(Answer::Approve);
    let mut transcript = Vec::new();
    let Outcome::Approved(reviewed) = crate::config_pins::prompt::run(
        inspection.pending(),
        &state,
        &mut terminal,
        &mut transcript,
    )
    .unwrap() else {
        panic!("the review is answered");
    };
    let before = fixture.manifest();
    // A peer publishes the *same* bytes as a new file: the declarations, the
    // length and every byte are identical, and only the inode differs.
    let bytes = fs::read(&fixture.config).unwrap();
    let replacement = fixture.store_dir().join(".replacement");
    fs::write(&replacement, &bytes).unwrap();
    fs::rename(&replacement, &fixture.config).unwrap();

    let error = crate::pins_cmd::commit_reviewed(
        &store,
        &inspection.batch(),
        &reviewed,
        &mut Vec::new(),
        2_000,
    )
    .expect_err("a replaced config refuses the batch");
    assert!(
        format!("{error:#}").contains("this project's config was replaced"),
        "{error:#}"
    );
    assert_eq!(
        fixture.manifest(),
        before,
        "a refused batch writes no manifest bytes"
    );
}

// ---------------------------------------------------------------------------
// #879 config show consumes the carried resolution state and captured header
// ---------------------------------------------------------------------------

#[test]
fn show_renders_carried_state_after_the_config_file_is_deleted() {
    let fixture = Fixture::new();
    fixture.write_project(
        "image = \"localhost:1/p:latest\"\n[[tools]]\nname = \"sentinel\"\ncommand = \"true\"\n",
    );
    let paths = fixture.paths();
    let header = super::capture_show_header(&Ok::<_, anyhow::Error>(fixture.paths())).unwrap();
    let config = crate::config::ConfigState::from_result(crate::config::load_for_dispatch(&paths));
    fs::remove_file(&fixture.config).unwrap();
    let route = super::ConfigShowRoute::Observed { header, config };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = super::show::run_with(route, &mut out, &mut err).unwrap();
    assert_eq!(status, 0);
    let out = String::from_utf8(out).unwrap();
    let err = String::from_utf8(err).unwrap();
    assert!(err.is_empty(), "{err}");
    assert!(
        out.starts_with(&format!(
            "project config: {} (found)\n",
            crate::one_line::path(&fixture.config)
        )),
        "{out}"
    );
    assert!(out.contains("localhost:1/p:latest"), "{out}");
}

#[test]
fn show_headers_an_absent_config_and_renders_the_implicit_home_source() {
    let fixture = Fixture::new();
    let paths = fixture.paths();
    let header = super::capture_show_header(&Ok::<_, anyhow::Error>(fixture.paths())).unwrap();
    let config = crate::config::ConfigState::from_result(crate::config::load_for_dispatch(&paths));
    let route = super::ConfigShowRoute::Observed { header, config };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = super::show::run_with(route, &mut out, &mut err).unwrap();
    assert_eq!(status, 0);
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("(absent; the implicit home source applies)"),
        "{out}"
    );
    assert!(out.contains("sources: implicit"), "{out}");
    assert!(String::from_utf8(err).unwrap().is_empty());
}

#[test]
fn show_refusals_keep_exact_discovery_and_missing_home_text() {
    let discovery_error = anyhow::anyhow!("discovery failed");
    let error = super::capture_show_header(&Err::<ConfigPaths, _>(discovery_error)).unwrap_err();
    assert!(
        format!("{error:#}").starts_with("config show: discovery failed"),
        "{error:#}"
    );

    let no_home = ConfigPaths {
        user: None,
        project: None,
        home: None,
        project_root: None,
    };
    let error = super::capture_show_header(&Ok::<_, anyhow::Error>(no_home)).unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        "config show: this project has no project config path without $HOME"
    );
}

#[test]
fn show_writes_header_then_load_failure_error_and_returns_one() {
    let fixture = Fixture::new();
    let header = super::capture_show_header(&Ok::<_, anyhow::Error>(fixture.paths())).unwrap();
    let config = crate::config::ConfigState::load_failed(anyhow::anyhow!("sentinel failure"));
    let route = super::ConfigShowRoute::Observed { header, config };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = super::show::run_with(route, &mut out, &mut err).unwrap();
    assert_eq!(status, 1);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("(absent; the implicit home source applies)")
    );
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("error: sentinel failure")
    );
}

#[test]
fn show_catalog_fold_failure_retains_image_rows_and_returns_one() {
    let fixture = Fixture::new();
    fixture.write_project(
        "image = \"localhost:1/p:latest\"\n[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"missing\"]\n",
    );
    let paths = fixture.paths();
    let header = super::capture_show_header(&Ok::<_, anyhow::Error>(fixture.paths())).unwrap();
    let report = crate::config::load(&paths)
        .unwrap()
        .with_catalog_error_for_test(anyhow::anyhow!("fold sentinel"));
    assert!(report.catalog().is_err());
    let route = super::ConfigShowRoute::Observed {
        header,
        config: crate::config::ConfigState::Loaded(Box::new(report)),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = super::show::run_with(route, &mut out, &mut err).unwrap();
    assert_eq!(status, 1);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("localhost:1/p:latest"), "{out}");
    assert!(String::from_utf8(err).unwrap().contains("fold sentinel"));
}
