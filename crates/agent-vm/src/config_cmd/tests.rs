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
use crate::config_pins::store::{ApprovalCandidate, CommitBatch, PinStore};
use crate::config_pins::{ContentHash, PinKey, PinRecordKey};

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
