//! In-crate tests for the pin gate: the eligibility conjunction, the one
//! question, the one commit and the one reload (V28-V32, V41).

use std::cell::Cell;
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::*;
use crate::config_pins::PendingReason;
use crate::config_pins::diff::MAX_LINE_CHARS;
use crate::config_pins::prompt::Answer;
use crate::config_pins::store::{Receipt, ReceiptKind};

/// A real host-managed project store plus a checkout and a `$HOME`, all under
/// one canonical temp base, so the ADR-0073 route checks are real observations.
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

    fn write_project(&self, body: &str) -> &Self {
        let store = self.store_dir();
        fs::create_dir_all(&store).unwrap();
        fs::set_permissions(&store, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        fs::write(&self.config, body).unwrap();
        self
    }

    fn write_repo(&self, relative: &str, body: &str) -> PathBuf {
        let path = self.project.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body).unwrap();
        path
    }

    /// The store's directory listing, sorted, to prove nothing was created.
    fn store_entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.store_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn pin_store(&self) -> PinStore {
        PinStore::at_for_tests(&self.home, &self.project)
    }

    /// The load, so a test starts from the typed refusal a launch sees.
    fn refusal(&self) -> UnapprovedSources {
        self.paths_load_error()
            .downcast::<UnapprovedSources>()
            .unwrap()
    }

    fn paths_load_error(&self) -> anyhow::Error {
        config::load(&self.paths()).expect_err("the fixture's sources are pending")
    }
}

/// The two source bodies the tests approve: valid config text, so an approved
/// source still loads.
const SOURCE: &str = "# pinned\n";
const OTHER_SOURCE: &str = "# pinned changed\n";

/// A path as the TOML string literal a `[[sources]] path =` needs, without a
/// `display()` site (this crate renders paths for people through `one_line`).
fn toml_path(path: &Path) -> String {
    format!("{path:?}")
}

/// One project body declaring a tool plus one pinned source.
fn project_with_source(source: &Path) -> String {
    format!(
        "\
         [[tools]]\nname = \"t\"\ncommand = \"true\"\n\
         [[sources]]\nname = \"repo\"\npath = {}\n",
        toml_path(source)
    )
}

/// A terminal that answers from a fixed list and counts what it was asked.
struct FakeTerminal {
    answers: VecDeque<Answer>,
    reads: Rc<Cell<usize>>,
    flushes: Rc<Cell<usize>>,
    foreground: bool,
}

impl FakeTerminal {
    fn answering(answers: &[Answer]) -> Self {
        Self {
            answers: answers.iter().copied().collect(),
            reads: Rc::new(Cell::new(0)),
            flushes: Rc::new(Cell::new(0)),
            foreground: true,
        }
    }

    fn reads(&self) -> usize {
        self.reads.get()
    }

    fn flushes(&self) -> usize {
        self.flushes.get()
    }
}

impl ApprovalTerminal for FakeTerminal {
    fn verify_foreground(&mut self) -> std::io::Result<()> {
        if self.foreground {
            Ok(())
        } else {
            Err(std::io::Error::other("not the foreground process group"))
        }
    }

    fn discard_pending_input(&mut self) -> std::io::Result<()> {
        self.flushes.set(self.flushes.get() + 1);
        Ok(())
    }

    fn read_answer(&mut self) -> std::io::Result<Answer> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.answers.pop_front().unwrap_or(Answer::NoAnswer))
    }
}

fn interact(
    fixture: &Fixture,
    refusal: UnapprovedSources,
    route: Option<LaunchRoute>,
    terminal: Option<&mut FakeTerminal>,
    now_ms: i64,
) -> (
    std::result::Result<ConfigReport, crate::config::LoadFailure>,
    String,
) {
    let mut transcript = Vec::new();
    let result = gate_with(
        Err(crate::config::LoadFailure::from(anyhow::Error::new(
            refusal,
        ))),
        route,
        Some(&fixture.paths()),
        terminal.map(|terminal| terminal as &mut dyn ApprovalTerminal),
        &mut transcript,
        now_ms,
    );
    (result, String::from_utf8(transcript).unwrap())
}

/// The exact phase-4 refusal text, which every ineligible route must reproduce.
fn refusal_text(refusal: &UnapprovedSources) -> String {
    format!("{refusal}")
}

#[test]
fn a_pending_launch_in_an_eligible_terminal_prompts_once_and_continues() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let candidate = refusal.pending()[0].hash;
    let before = fixture.store_entries();

    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );

    let report = result.expect("the reloaded configuration continues the launch");
    assert_eq!(terminal.reads(), 1, "one question, asked once");
    assert_eq!(
        terminal.flushes(),
        1,
        "input is flushed once, before the read"
    );
    assert!(
        transcript.contains("==> source "),
        "the review names the source: {transcript}"
    );
    assert!(
        transcript.contains("+# pinned"),
        "the review shows the candidates's bytes: {transcript}"
    );
    assert!(
        transcript.contains("Approve 1 pinned source change for this project? [y/N] "),
        "{transcript}"
    );
    assert!(
        transcript.contains("==> approved repo "),
        "the receipt is printed after the commit: {transcript}"
    );
    assert!(
        transcript.contains(&format!("{candidate}")),
        "the receipt names the approved digest: {transcript}"
    );

    let entry = &report.sources().entries()[0];
    let pin = entry.pin().expect("the reloaded source is approved");
    assert_eq!(pin.hash(), candidate);
    assert!(pin.active(), "the approval is the active baseline");
    // The store was created by the commit, which is the only write.
    let after = fixture.store_entries();
    assert!(
        after.iter().any(|name| name == "pins.json"),
        "the commit recorded the approval: {after:?}"
    );
    assert!(
        after.iter().any(|name| name == "pins.lock"),
        "the commit created the lock: {after:?}"
    );
    assert!(
        after.iter().any(|name| name == "config.lock"),
        "the commit took the config writer's lock: {after:?}"
    );
    assert_eq!(
        before.len() + 4,
        after.len(),
        "only the two locks, the manifest and one snapshot were added: {before:?} -> {after:?}"
    );
    assert_eq!(
        after
            .iter()
            .filter(|name| crate::config_pins::is_snapshot_name(std::ffi::OsStr::new(name)))
            .count(),
        1,
        "exactly one snapshot was written: {after:?}"
    );
}

#[test]
fn declining_refuses_without_committing() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let before = fixture.store_entries();

    let mut terminal = FakeTerminal::answering(&[Answer::Decline]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );

    let error = format!("{:#}", result.expect_err("a decline refuses the launch"));
    assert!(
        error.contains("the pinned source change was not approved; nothing was recorded"),
        "{error}"
    );
    assert_eq!(terminal.reads(), 1);
    assert!(!transcript.contains("==> approved"), "{transcript}");
    assert_eq!(
        fixture.store_entries(),
        before,
        "a decline writes no pin state"
    );
}

#[test]
fn no_answer_refuses() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let before = fixture.store_entries();

    let mut terminal = FakeTerminal::answering(&[]);
    let (result, _) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );

    let error = format!("{:#}", result.expect_err("an absent answer refuses"));
    assert!(
        error.contains("no answer was read (end of input); nothing was approved"),
        "{error}"
    );
    assert_eq!(terminal.reads(), 1);
    assert_eq!(fixture.store_entries(), before);
}

#[test]
fn a_truncated_review_refuses_with_the_cap_named_and_asks_nothing() {
    let fixture = Fixture::new();
    let long = format!("key = \"{}\"\n", "x".repeat(MAX_LINE_CHARS + 1));
    let source = fixture.write_repo("conf/agent-vm.toml", &long);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let before = fixture.store_entries();

    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );

    let error = format!("{:#}", result.expect_err("an oversized review refuses"));
    assert_eq!(
        terminal.reads(),
        0,
        "a truncated review must never ask the question"
    );
    assert_eq!(terminal.flushes(), 0, "and never touches the input queue");
    assert!(!transcript.contains("[y/N]"), "{transcript}");
    assert!(
        transcript.contains("too large to approve interactively"),
        "{transcript}"
    );
    assert!(
        error.contains(&format!(
            "a diff line is longer than {MAX_LINE_CHARS} characters"
        )),
        "the cap is named: {error}"
    );
    // The refusal names the source and the exact candidate, so a reviewer can
    // tell which pending version was too large to show.
    let candidate = crate::config_pins::ContentHash::of(long.as_bytes());
    assert!(
        transcript.contains(&format!(
            "for repo \"{}\"",
            crate::config_pins::diff::escape_review_line(source.to_str().unwrap().as_bytes())
        )),
        "the source key is named: {transcript}"
    );
    assert!(
        transcript.contains(&format!("current {candidate}")),
        "the exact candidate digest is named: {transcript}"
    );
    // The advice sends the reviewer to the surface that prints the whole
    // exact-set command. It cannot print one itself: an approval is the set of
    // every declared pin, and a review that could not render one candidate has no
    // inventory to spell the rest from.
    assert!(
        transcript.contains("Review it another way, e.g. `agent-vm config diff repo`"),
        "the advice names the typed alias: {transcript}"
    );
    assert!(
        !transcript.contains("config approve"),
        "no partial exact-set command is offered: {transcript}"
    );
    assert!(
        !transcript.contains("expect /")
            && !transcript.contains("give it the source's actual path"),
        "the escaped display is not offered as a flag value: {transcript}"
    );
    assert_eq!(
        fixture.store_entries(),
        before,
        "a truncated review writes nothing"
    );
}

/// Every route that is not a launch: no prompt, no lock, no pin state, and the
/// phase-4 refusal byte for byte.
#[test]
fn an_ineligible_route_or_terminal_never_prompts() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let before = fixture.store_entries();

    // (route, terminal) combinations the gate must refuse without asking.
    let mut cases: Vec<(Option<LaunchRoute>, bool)> = vec![
        // Not a launch: help, version, built-in, `config …`, a usage error.
        (None, true),
        // A launch, but no eligible (foreground, TTY) terminal.
        (Some(LaunchRoute::Verb), false),
        (Some(LaunchRoute::Direct), false),
    ];
    // `None` for the terminal is `StdTerminal::detect()` having returned none.
    for (route, with_terminal) in cases.drain(..) {
        let refusal = fixture.refusal();
        let expected = refusal_text(&refusal);
        let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
        let (result, transcript) = interact(
            &fixture,
            refusal,
            route,
            with_terminal.then_some(&mut terminal),
            1_000,
        );
        let error = result.expect_err("an ineligible route refuses");
        assert_eq!(
            format!("{error}"),
            expected,
            "the refusal must stay byte-identical"
        );
        assert_eq!(terminal.reads(), 0, "no question is asked for {route:?}");
        assert_eq!(terminal.flushes(), 0);
        assert_eq!(transcript, "", "nothing is printed for {route:?}");
        assert_eq!(
            fixture.store_entries(),
            before,
            "no lock or pin state for {route:?}"
        );
    }
}

#[test]
fn a_broken_configuration_is_never_reviewed() {
    let fixture = Fixture::new();
    fixture.write_project("[[tools]]\nname = \"t\"\ncommand = \"true\"\n");
    let before = fixture.store_entries();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut transcript = Vec::new();
    let result = gate_with(
        Err(crate::config::LoadFailure::from(anyhow::anyhow!(
            "config: sentinel",
        ))),
        Some(LaunchRoute::Verb),
        Some(&fixture.paths()),
        Some(&mut terminal),
        &mut transcript,
        1_000,
    );
    assert_eq!(
        format!(
            "{}",
            result.expect_err("a broken config is not a pin refusal")
        ),
        "config: sentinel"
    );
    assert_eq!(terminal.reads(), 0);
    assert!(transcript.is_empty());
    assert_eq!(fixture.store_entries(), before);
}

#[test]
fn a_source_that_changed_again_is_refused_by_the_one_reload() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let reviewed = refusal.pending()[0].hash;

    // The source changes again between the load and the review: the reviewed
    // bytes are still what the user is asked about, and what is committed.
    let changed = OTHER_SOURCE;
    fs::write(&source, changed).unwrap();
    let rewritten = crate::config_pins::ContentHash::of(changed.as_bytes());

    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );

    let error = format!(
        "{:#}",
        result.expect_err("the reload refuses the new bytes")
    );
    assert_eq!(
        terminal.reads(),
        1,
        "the changed source is never prompted a second time"
    );
    assert!(
        transcript.contains(&reviewed.to_string()),
        "the review is about the bytes that were read: {transcript}"
    );
    assert!(
        error.contains(&rewritten.to_string()),
        "the refusal names the bytes now on disk: {error}"
    );
    assert!(
        error.contains("review the change with `agent-vm config diff`"),
        "and is the phase-4 text: {error}"
    );
}

#[test]
fn a_committed_with_warning_receipt_is_printed_and_the_launch_continues() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();

    // A real post-commit warning from on-disk state, not a white-box fault: more
    // names in the store than the commit's bounded sweep scans (256,
    // `MAX_SWEEP_SCAN_ENTRIES`), so the committed manifest is followed by the
    // cleanup warning. The approvals are on disk, so this is a warning, never a
    // failure.
    for index in 0..300 {
        fs::write(fixture.store_dir().join(format!("junk-{index:03}")), b"").unwrap();
    }
    let store = fixture.pin_store();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut transcript = Vec::new();
    let decided = review_and_commit(
        &store,
        &refusal.batch(),
        &mut terminal,
        &mut transcript,
        1_000,
    )
    .expect("a post-commit warning is not an error");
    assert_eq!(decided, Interactive::Approved);
    let transcript = String::from_utf8(transcript).unwrap();
    assert!(transcript.contains("==> approved repo "), "{transcript}");
    assert!(
        transcript.contains("==> warning: pin store cleanup for "),
        "the warning names the cleanup it could not finish: {transcript}"
    );
    assert!(
        !transcript.contains("nothing was approved"),
        "a warning must not imply nothing was approved: {transcript}"
    );

    // The launch continues on bytes that are already approved.
    let report = config::load(&fixture.paths()).expect("the committed bytes load");
    assert!(report.sources().entries()[0].pin().unwrap().active());
}

#[test]
fn an_inactive_approval_is_activated_by_the_same_commit() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    let other = fixture.write_repo("conf/other.toml", OTHER_SOURCE);
    // `a` is approved, then `b` is a second pending source: `a`'s approved bytes
    // are no longer its active digest when the review happens.
    let body = format!(
        "\
         [[tools]]\nname = \"t\"\ncommand = \"true\"\n\
         [[sources]]\nname = \"repo\"\npath = {}\n\
         [[sources]]\nname = \"other\"\npath = {}\n",
        toml_path(&source),
        toml_path(&other)
    );
    fixture.write_project(&body);

    // Approve `a` alone first, through the real gate (the only approval path).
    let first = fixture.refusal();
    assert_eq!(first.pending().len(), 2);
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, _) = interact(
        &fixture,
        first,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );
    result.expect("the first review approves both");

    // Now rewind `a`'s bytes to an *older* digest that is still approved.
    let original = fs::read(&source).unwrap();
    let original_hash = crate::config_pins::ContentHash::of(&original);
    // A second approved digest for `a`, with the original still approved.
    fs::write(&source, OTHER_SOURCE).unwrap();
    approve_for_test(&fixture);
    fs::write(&source, &original).unwrap();

    let report = config::load(&fixture.paths()).expect("the rewind is approved bytes");
    let pinned = report
        .sources()
        .entries()
        .iter()
        .find(|entry| entry.alias().as_str() == "repo")
        .unwrap();
    assert_eq!(pinned.pin().unwrap().hash(), original_hash);
    assert!(
        !pinned.pin().unwrap().active(),
        "the rewind is approved but not active"
    );

    // The next launch records it as active: that is `record_active`'s job, not
    // the gate's.
    let updates = ActiveUpdates::of(&report).expect("one inactive approval");
    record_active(Some(&fixture.paths()), &updates).expect("recording succeeds");
    let report = config::load(&fixture.paths()).expect("reload");
    let pinned = report
        .sources()
        .entries()
        .iter()
        .find(|entry| entry.alias().as_str() == "repo")
        .unwrap();
    assert!(
        pinned.pin().unwrap().active(),
        "record_active marks the used digest active"
    );
}

/// Approve whatever is pending through the real store, the way the interactive
/// gate does, from the non-interactive side.
fn approve_for_test(fixture: &Fixture) {
    let refusal = fixture
        .paths_load_error()
        .downcast::<UnapprovedSources>()
        .expect("the rewritten source is pending");
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut transcript = Vec::new();
    review_and_commit(
        &fixture.pin_store(),
        &refusal.batch(),
        &mut terminal,
        &mut transcript,
        2_000,
    )
    .expect("the fixture's approval commits");
    assert_eq!(terminal.reads(), 1);
}

#[test]
fn record_active_after_a_reset_writes_nothing() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut transcript = Vec::new();
    review_and_commit(
        &fixture.pin_store(),
        &refusal.batch(),
        &mut terminal,
        &mut transcript,
        1_000,
    )
    .expect("approval commits");

    // An older, still-approved digest becomes active: approve a second version
    // and then rewind, so the load reports an inactive approval.
    let store = fixture.pin_store();
    let (_, current) = store.read_state().unwrap();
    let key = crate::config_pins::PinRecordKey::source(
        crate::config_pins::PinKey::for_source(&source).unwrap(),
    );
    let first = current.key_state(&key).unwrap().active;
    let second = OTHER_SOURCE.as_bytes();
    let second_hash = crate::config_pins::ContentHash::of(second);
    store
        .update(
            &store.observe().unwrap(),
            &CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: key.clone(),
                    hash: second_hash,
                    bytes: second.to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![key.clone()],
            },
            2_000,
        )
        .unwrap();
    // Rewind the file to the first version, which stays approved.
    fs::write(&source, SOURCE).unwrap();
    let (_, current) = store.read_state().unwrap();
    assert_eq!(current.key_state(&key).unwrap().active, second_hash);
    assert_eq!(
        first,
        crate::config_pins::ContentHash::of(SOURCE.as_bytes())
    );

    let report = config::load(&fixture.paths()).unwrap();
    let updates = ActiveUpdates::of(&report).expect("one inactive approval");

    // A reset between the load and the recording removes the key: activation is
    // not an approval, so this is an explicit no-update outcome.
    store
        .reset(crate::config_pins::store::ResetMode::Normal)
        .unwrap();
    record_active(Some(&fixture.paths()), &updates).expect("a reset is not an error");
    let (_, after) = store.read_state().unwrap();
    assert!(
        after.records().is_empty(),
        "a reset key is never recreated: {:?}",
        after.records().keys().collect::<Vec<_>>()
    );
}

/// R12/B4: the recording observes the generation the **load** did. A reset in
/// between means the store this launch read no longer exists, so there is
/// nothing to record into even when the new store approves the same key again.
/// A recorder that re-observed would find that new approval and move its active
/// pointer from a launch that never read it.
#[test]
fn a_reset_between_the_load_and_the_recorder_records_nothing() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let store = fixture.pin_store();

    // V1 approved and active, then V2 approved and active: V1 stays approved.
    approve_body(&fixture, &source, SOURCE, true, 1_000);
    approve_body(&fixture, &source, OTHER_SOURCE, true, 2_000);
    // The launch reads V1, which is approved but not active.
    fs::write(&source, SOURCE).unwrap();
    let report = config::load(&fixture.paths()).unwrap();
    let updates = ActiveUpdates::of(&report).expect("one inactive approval");
    let v1 = crate::config_pins::ContentHash::of(SOURCE.as_bytes());
    let v2 = crate::config_pins::ContentHash::of(OTHER_SOURCE.as_bytes());
    assert_eq!(recorded_active(&fixture, &source), v2);

    // A reset between the load and the recorder, then the new store approves
    // both versions again with V2 active: an observation taken now would find
    // V1 approved and inactive, and would happily resurrect it.
    store
        .reset(crate::config_pins::store::ResetMode::Normal)
        .unwrap();
    approve_body(&fixture, &source, SOURCE, false, 3_000);
    approve_body(&fixture, &source, OTHER_SOURCE, true, 4_000);
    assert_eq!(recorded_active(&fixture, &source), v2);
    let manifest = fs::read(fixture.store_dir().join(crate::config_pins::PINS_FILE)).unwrap();

    record_active(Some(&fixture.paths()), &updates).expect("a reset is not a failed launch");
    assert_eq!(
        fs::read(fixture.store_dir().join(crate::config_pins::PINS_FILE)).unwrap(),
        manifest,
        "the reset generation's manifest was not written by a stale recording"
    );
    assert_eq!(
        recorded_active(&fixture, &source),
        v2,
        "the load's inactive digest is not resurrected as active"
    );
    assert_ne!(v1, v2, "the fixture's two versions are distinct");
}

#[test]
fn a_load_with_no_inactive_approval_records_nothing() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut transcript = Vec::new();
    review_and_commit(
        &fixture.pin_store(),
        &refusal.batch(),
        &mut terminal,
        &mut transcript,
        1_000,
    )
    .expect("approval commits");

    let report = config::load(&fixture.paths()).unwrap();
    assert!(
        report.sources().entries()[0].pin().unwrap().active(),
        "the approved digest is active"
    );
    assert!(
        ActiveUpdates::of(&report).is_none(),
        "an all-active load has nothing to record"
    );

    // A load with no pinned sources at all captures nothing either.
    fixture.write_project("[[tools]]\nname = \"t\"\ncommand = \"true\"\n");
    let report = config::load(&fixture.paths()).unwrap();
    assert!(ActiveUpdates::of(&report).is_none());
}

#[test]
fn a_held_lock_is_reported_as_a_failed_recording() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut transcript = Vec::new();
    review_and_commit(
        &fixture.pin_store(),
        &refusal.batch(),
        &mut terminal,
        &mut transcript,
        1_000,
    )
    .expect("approval commits");

    // Make the loaded digest inactive, then hold the writer lock across
    // `record_active`: the recording must refuse rather than wait forever, and
    // the launch must still be able to continue.
    let store = fixture.pin_store();
    let key = crate::config_pins::PinRecordKey::source(
        crate::config_pins::PinKey::for_source(&source).unwrap(),
    );
    let (_, current) = store.read_state().unwrap();
    let loaded = current.key_state(&key).unwrap().active;
    let other = OTHER_SOURCE.as_bytes();
    store
        .update(
            &store.observe().unwrap(),
            &CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: key.clone(),
                    hash: crate::config_pins::ContentHash::of(other),
                    bytes: other.to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![key.clone()],
            },
            2_000,
        )
        .unwrap();
    fs::write(&source, SOURCE).unwrap();
    let report = config::load(&fixture.paths()).unwrap();
    assert_eq!(report.sources().entries()[0].pin().unwrap().hash(), loaded);
    let updates = ActiveUpdates::of(&report).expect("one inactive approval");

    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.store_dir().join(crate::config_pins::LOCK_FILE))
        .unwrap();
    use std::os::unix::io::AsRawFd as _;
    // SAFETY: `LOCK_EX` on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    let error = record_active(Some(&fixture.paths()), &updates)
        .expect_err("a held lock refuses the recording");
    let warning = record_active_warning(&error, &updates);
    assert!(
        warning.contains("the source pin store is busy"),
        "the warning names the cause: {warning}"
    );
    assert!(
        warning.contains(&crate::config_pins::diff::escape_review_line(
            key.path().as_str().as_bytes()
        )),
        "the warning names what was not recorded: {warning}"
    );
    assert!(
        warning.contains("the launch continues"),
        "a failed recording is never fatal: {warning}"
    );
    // SAFETY: releasing the lock this test took.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);

    // The approval itself is untouched by the failure.
    let report = config::load(&fixture.paths()).unwrap();
    assert_eq!(report.sources().entries()[0].pin().unwrap().hash(), loaded);
}

#[test]
fn a_commit_that_names_no_entry_is_still_printed() {
    // The receipts are the store's, not the inspection's: a commit whose
    // receipt has no inspected entry (only reachable through a hand-built
    // transaction) still prints truthfully, without inventing an alias.
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let committed = CommitOutcome {
        receipts: vec![Receipt {
            key: crate::config_pins::PinRecordKey::source(
                crate::config_pins::PinKey::for_source(Path::new("/tmp/not-inspected")).unwrap(),
            ),
            hash: crate::config_pins::ContentHash::of(b"x"),
            kind: ReceiptKind::Approved,
        }],
        warnings: vec!["a warning".to_owned()],
        generation: crate::config_pins::LiveGeneration {
            store_id: crate::config_pins::StoreId::parse_hex(&"0".repeat(32)).unwrap(),
            reset_epoch: 1,
        },
    };
    let mut transcript = Vec::new();
    print_commit(&mut transcript, refusal.entries(), &committed).unwrap();
    let transcript = String::from_utf8(transcript).unwrap();
    assert!(
        transcript.contains("==> approved /tmp/not-inspected sha256:"),
        "{transcript}"
    );
    assert!(
        transcript.contains("==> warning: a warning"),
        "{transcript}"
    );
}

// ---- U18: a receipt failure says truthfully what this invocation recorded ----

/// A transcript sink that fails on its first byte, so the commit point is
/// already past when the receipt cannot be printed.
struct FailingSink;

impl std::io::Write for FailingSink {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("no transcript today"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_receipt_failure_after_recording_says_the_approvals_were_recorded() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let pending = &refusal.pending()[0];
    let reviewed = Reviewed {
        approved: vec![(pending.key().clone(), pending.hash)],
        witnesses: Vec::new(),
    };
    let error = match commit_reviewed_typed(
        &fixture.pin_store(),
        &refusal.batch(),
        &reviewed,
        &mut FailingSink,
        1_000,
    ) {
        CommitDone::Recorded {
            recorded,
            receipt: Some(error),
        } => {
            assert_eq!(recorded, 1, "this invocation recorded the approval");
            error
        }
        _ => panic!("a failed receipt is the Recorded-with-receipt outcome"),
    };
    let message = error.to_string();
    assert!(
        message.contains(
            "the pinned source approvals were recorded, but their receipts could not \
                         be printed"
        ),
        "{message}"
    );
    assert!(message.contains("no transcript today"), "{message}");
    // The approval itself is on disk: the message is not "nothing happened".
    let report = config::load(&fixture.paths()).expect("the approved source loads");
    assert!(report.sources().entries()[0].pin().is_some());
}

#[test]
fn a_receipt_failure_after_a_peer_approved_claims_nothing() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", SOURCE);
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    let pending = &refusal.pending()[0];
    // The peer's approval exists before this commit, so the store reports the
    // batch's candidate as already approved: this invocation records nothing.
    approve_body(&fixture, &source, SOURCE, true, 1);
    let reviewed = Reviewed {
        approved: vec![(pending.key().clone(), pending.hash)],
        witnesses: Vec::new(),
    };
    let error = match commit_reviewed_typed(
        &fixture.pin_store(),
        &refusal.batch(),
        &reviewed,
        &mut FailingSink,
        2_000,
    ) {
        CommitDone::Recorded {
            recorded,
            receipt: Some(error),
        } => {
            assert_eq!(recorded, 0, "a peer's approval is not this invocation's");
            error
        }
        CommitDone::Failed(error) => panic!("the commit failed: {error:#}"),
        CommitDone::Recorded {
            recorded,
            receipt: None,
        } => {
            panic!("a failing sink cannot print a receipt (recorded {recorded})")
        }
    };
    let message = error.to_string();
    assert!(
        message.contains("another approval was recorded while this one was reviewed")
            && message.contains("this invocation recorded nothing"),
        "{message}"
    );
    assert!(
        !message.contains("approvals were recorded"),
        "no sentence may claim this invocation recorded an approval: {message}"
    );
}

// ---- B7/the live baseline: the review reads the store, not its own guess ----
//
// The baseline of a review is the key's `active` digest in the manifest read
// under the diff's shared lock. `PendingReason` is what the *load* observed, and
// another launch can move `active` between that inspection and the locked read,
// so a review that fetches the digests the pending reason named compares against
// a baseline the store no longer records. These rows drive the production join
// (`approve_interactively_with`) with a deterministic peer update in that
// window, which is where the defect lived: the store API alone was always fed
// the right digests by its tests.

/// Three distinct approved-able versions of the fixture's one source.
const V1: &str = "# pinned version one\n";
const V2: &str = "# pinned version two\n";
const V3: &str = "# pinned version three\n";

/// Approve `body` for the fixture's source through the real gate, with the
/// given activation choice, from the non-interactive side.
fn approve_body(fixture: &Fixture, path: &Path, body: &str, activate: bool, now_ms: i64) {
    fs::write(path, body).unwrap();
    let refusal = fixture
        .paths_load_error()
        .downcast::<UnapprovedSources>()
        .expect("the rewritten source is pending");
    let store = fixture.pin_store();
    let batch = CommitBatch {
        approve: refusal
            .pending()
            .iter()
            .map(|source| ApprovalCandidate {
                key: source.key().clone(),
                hash: source.hash,
                bytes: source.candidate().to_vec(),
                activate,
            })
            .collect(),
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: refusal.all_declared_keys().iter().cloned().collect(),
    };
    assert_eq!(refusal.pending().len(), 1, "one source in this fixture");
    store
        .update(&store.observe().unwrap(), &batch, now_ms)
        .unwrap();
}

/// The recorded active digest for the fixture's one source, from the manifest.
fn recorded_active(fixture: &Fixture, path: &Path) -> crate::config_pins::ContentHash {
    let store = fixture.pin_store();
    let (_, current) = store.read_state().unwrap();
    let key = crate::config_pins::PinRecordKey::source(
        crate::config_pins::PinKey::for_source(path).unwrap(),
    );
    current.key_state(&key).unwrap().active
}

#[test]
fn a_peer_update_before_the_locked_read_reviews_against_the_new_active_digest() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", V1);
    fixture.write_project(&project_with_source(&source));
    // V1 is active; V2 is approved but never activated.
    approve_body(&fixture, &source, V1, true, 1_000);
    approve_body(&fixture, &source, V2, false, 2_000);
    assert_eq!(
        recorded_active(&fixture, &source),
        crate::config_pins::ContentHash::of(V1.as_bytes()),
        "V2 is approved but V1 is still the recorded baseline"
    );

    // The load inspects V3 against V1, the active digest at that instant.
    fs::write(&source, V3).unwrap();
    let refusal = fixture.refusal();
    assert_eq!(
        refusal.pending()[0].reason(),
        PendingReason::Changed {
            last_active: crate::config_pins::ContentHash::of(V1.as_bytes())
        }
    );

    // A peer launch makes V2 active before the review takes its shared lock.
    {
        let store = fixture.pin_store();
        let key = crate::config_pins::PinRecordKey::source(
            crate::config_pins::PinKey::for_source(&source).unwrap(),
        );
        store
            .update(
                &store.observe().unwrap(),
                &CommitBatch {
                    approve: Vec::new(),
                    activate: vec![(
                        key.clone(),
                        crate::config_pins::ContentHash::of(V2.as_bytes()),
                    )],
                    witness: Vec::new(),
                    retained_keys: vec![key],
                },
                3_000,
            )
            .unwrap();
    }

    // The production join reviews V3 against what the store records now: V2.
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        4_000,
    );
    let v2 = crate::config_pins::ContentHash::of(V2.as_bytes());
    assert!(
        transcript.contains(&format!("--- {}\t(last approved {v2})", diff_path(&source))),
        "the baseline is the digest the locked manifest records: {transcript}"
    );
    assert!(
        transcript.contains("-# pinned version two\n"),
        "the peer's baseline is what the review removes: {transcript}"
    );
    assert!(
        !transcript.contains("is unavailable"),
        "V2's snapshot exists, so nothing is unavailable: {transcript}"
    );
    assert!(
        !transcript.contains("-# pinned version one\n"),
        "V1 is no longer the baseline: {transcript}"
    );
    result.expect("the reviewed approval commits and the reload succeeds");
    assert_eq!(
        recorded_active(&fixture, &source),
        crate::config_pins::ContentHash::of(V3.as_bytes()),
        "the approved candidate is the new baseline"
    );
}

/// The control: when the recorded baseline's snapshot is genuinely gone, the
/// review must still say so instead of calling the source never approved.
#[test]
fn a_missing_baseline_snapshot_is_labelled_unavailable_not_never_approved() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/agent-vm.toml", V1);
    fixture.write_project(&project_with_source(&source));
    approve_body(&fixture, &source, V1, true, 1_000);
    fs::write(&source, V2).unwrap();
    let refusal = fixture.refusal();

    // Remove the only snapshot file: the manifest still records V1 as active.
    let store_dir = fixture.store_dir();
    let entries = fs::read_dir(&store_dir).unwrap();
    let mut removed = 0;
    for entry in entries {
        let entry = entry.unwrap();
        if crate::config_pins::is_snapshot_name(&entry.file_name()) {
            fs::remove_file(entry.path()).unwrap();
            removed += 1;
        }
    }
    assert_eq!(removed, 1, "the fixture had exactly one snapshot");

    let mut terminal = FakeTerminal::answering(&[Answer::Decline]);
    let (_, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        2_000,
    );
    let v1 = crate::config_pins::ContentHash::of(V1.as_bytes());
    assert!(
        transcript.contains(&format!("last approved {v1} is unavailable (missing)")),
        "an absent snapshot is reported as unavailable: {transcript}"
    );
    assert!(
        !transcript.contains("never approved"),
        "and never as a first use: {transcript}"
    );
}

/// The review transcript's spelling of a fixture path.
fn diff_path(path: &Path) -> String {
    crate::config_pins::diff::escape_review_line(path.to_str().unwrap().as_bytes())
}

// ---- B3: only a verb the approval can make dispatchable may prompt ----
//
// A broken catalog registers no tool subcommands and absorbs every
// syntactically valid external verb, so the preflight cannot answer "will this
// dispatch after the reload" from the parse. It is asked what the pending
// sources could still contribute: an `allow = true` one may adopt `[[tools]]`,
// an `allow = false` one may only re-supply a name the project already claims.

fn argv_of(tokens: &[&str]) -> Vec<std::ffi::OsString> {
    tokens.iter().map(std::ffi::OsString::from).collect()
}

/// #749: a pending `allow = false` source may declare *any* bare tool, so a
/// bare verb is always a legitimate review — including one the parsed tiers do
/// not spell yet. The approval commits and the reloaded catalog dispatches it.
#[test]
fn a_pending_inert_source_may_supply_a_bare_verb() {
    let _env = crate::test_env::guard();
    let fixture = Fixture::new();
    let source = fixture.write_repo(
        "conf/agent-vm.toml",
        "[[tools]]\nname = \"lint\"\ncommand = \"true\"\n",
    );
    fixture.write_project(&project_with_source(&source));
    let refusal = fixture.refusal();
    assert!(
        refusal.pending().iter().all(|source| matches!(
            source.subject,
            crate::config_pins::PinSubject::Source { allow: false, .. }
        )),
        "the fixture's only pending source is allow = false"
    );

    let argv = argv_of(&["agent-vm", "lint"]);
    let route = crate::cli::preflight_unapproved_route(&argv, refusal.verb_candidates());
    assert_eq!(route, Some(LaunchRoute::Verb), "the source may supply it");

    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, _) = interact(&fixture, refusal, route, Some(&mut terminal), 1_000);
    assert_eq!(terminal.reads(), 1, "one question");
    let report = result.expect("the single reload succeeded");
    let catalog = report.catalog().expect("the approved catalog builds");
    assert!(
        catalog
            .as_slice()
            .iter()
            .any(|entry| entry.label() == "lint"),
        "the approved verb is in the catalog that dispatches"
    );
}

/// A qualified verb names one source: it may prompt only while that alias is
/// pending, and never when the pending set is unknown.
#[test]
fn a_qualified_verb_for_an_approved_source_cannot_prompt() {
    let _env = crate::test_env::guard();
    let fixture = Fixture::new();
    let repo = fixture.write_repo(
        "conf/repo.toml",
        "[[tools]]\nname = \"lint\"\ncommand = \"true\"\n",
    );
    // `home` is the default user config: it is read (and so approved) whether or
    // not the project names it, and its tools carry the `home:` spelling.
    let user = fixture.home.join(".config/agent-vm/config.toml");
    fs::create_dir_all(user.parent().unwrap()).unwrap();
    fs::write(&user, "[[tools]]\nname = \"other\"\ncommand = \"true\"\n").unwrap();
    fixture.write_project(&format!(
        "\
         [[tools]]\nname = \"t\"\ncommand = \"true\"\n\
         [[sources]]\nname = \"repo\"\npath = {}\n",
        toml_path(&repo),
    ));
    let refusal = fixture.refusal();
    assert_eq!(refusal.pending().len(), 1, "only repo is pending");

    let argv = argv_of(&["agent-vm", "home:other"]);
    assert_eq!(
        crate::cli::preflight_unapproved_route(&argv, refusal.verb_candidates()),
        None,
        "an approved alias is already in the catalog"
    );
    let argv = argv_of(&["agent-vm", "repo:lint"]);
    assert_eq!(
        crate::cli::preflight_unapproved_route(&argv, refusal.verb_candidates()),
        Some(LaunchRoute::Verb),
        "the pending alias may supply it"
    );
}

/// When the config failure is not a pending review, no source alias can be
/// confirmed, so only a bare verb may prompt.
#[test]
fn an_unknown_pending_set_never_prompts_for_a_qualified_verb() {
    let _env = crate::test_env::guard();
    let argv = argv_of(&["agent-vm", "foo:bar"]);
    assert_eq!(
        crate::cli::preflight_unapproved_route(&argv, crate::cli::VerbCandidates::AnyPendingSource),
        None
    );
    let argv = argv_of(&["agent-vm", "bar"]);
    assert_eq!(
        crate::cli::preflight_unapproved_route(&argv, crate::cli::VerbCandidates::AnyPendingSource),
        Some(LaunchRoute::Verb)
    );
}

/// The control: a pending `allow = true` source may supply the verb, so the
/// review is legitimate — one question, one commit, and the reloaded catalog
/// contains the verb that will dispatch.
#[test]
fn a_pending_allowed_source_that_supplies_the_verb_still_prompts() {
    let _env = crate::test_env::guard();
    let fixture = Fixture::new();
    let source = fixture.write_repo(
        "conf/agent-vm.toml",
        "[[tools]]\nname = \"lint\"\ncommand = \"true\"\n",
    );
    // The project claims the source's tool, so approving the source is what
    // puts `lint` into the catalog.
    fixture.write_project(&format!(
        "\
         [[sources]]\nname = \"repo\"\npath = {}\nallow = true\n",
        toml_path(&source)
    ));
    let refusal = fixture.refusal();
    assert!(refusal.pending().iter().all(|source| matches!(
        source.subject,
        crate::config_pins::PinSubject::Source { allow: true, .. }
    )));

    let argv = argv_of(&["agent-vm", "lint"]);
    let route = crate::cli::preflight_unapproved_route(&argv, refusal.verb_candidates());
    assert_eq!(route, Some(LaunchRoute::Verb), "the source may supply it");

    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, _) = interact(&fixture, refusal, route, Some(&mut terminal), 1_000);
    assert_eq!(terminal.reads(), 1, "one question");
    let report = result.expect("the single reload succeeded");
    let catalog = report.catalog().expect("the approved catalog builds");
    assert!(
        catalog
            .as_slice()
            .iter()
            .any(|entry| entry.tool().name() == "lint"),
        "the approved verb is in the catalog that dispatches"
    );
}

// --- The project Dockerfile's launch gate (ADR-0087 Phase 4) ----------------

/// One project body declaring a Dockerfile, and a real file for it.
fn dockerfile_project(fixture: &Fixture) -> String {
    fixture.write_repo("app/Dockerfile", "FROM scratch\n");
    "dockerfile = \"app/Dockerfile\"\n".to_owned()
}

/// The `ProjectDockerfile` a load of this fixture selected.
fn loaded_dockerfile(fixture: &Fixture) -> crate::config_pins::ProjectDockerfile {
    let report = config::load(&fixture.paths()).expect("a declared Dockerfile loads");
    report
        .images()
        .project_dockerfile()
        .expect("the project declares a dockerfile")
        .clone()
}

#[test]
fn a_pending_dockerfile_without_a_terminal_is_refused_and_writes_nothing() {
    let fixture = Fixture::new();
    fixture.write_project(&dockerfile_project(&fixture));
    let dockerfile = loaded_dockerfile(&fixture);
    let before = fixture.store_entries();

    let mut transcript = Vec::new();
    let error = approve_dockerfile_with(&dockerfile, None, &mut transcript, 1).unwrap_err();
    let shown = format!("{error:#}");
    assert!(
        shown.contains("the project dockerfile") && shown.contains(":dockerfile"),
        "the refusal names the subject and the alias: {shown}"
    );
    assert!(
        !shown.contains("never approved (current") || shown.contains("not approved"),
        "the refusal is the pending sentence: {shown}"
    );
    assert!(transcript.is_empty(), "no question was shown");
    assert_eq!(
        fixture.store_entries(),
        before,
        "no store file, lock or snapshot was created"
    );
    assert!(matches!(
        dockerfile.pin_state().unwrap(),
        crate::config_pins::PinState::Pending { .. }
    ));
}

#[test]
fn a_declined_dockerfile_review_records_nothing_and_says_so() {
    let fixture = Fixture::new();
    fixture.write_project(&dockerfile_project(&fixture));
    let dockerfile = loaded_dockerfile(&fixture);
    let mut terminal = FakeTerminal::answering(&[Answer::Decline]);
    let mut transcript = Vec::new();
    let error = approve_dockerfile_with(
        &dockerfile,
        Some(&mut terminal as &mut dyn ApprovalTerminal),
        &mut transcript,
        1,
    )
    .unwrap_err();
    let shown = format!("{error:#}");
    assert!(
        shown.contains("dockerfile") && shown.contains("not approved"),
        "the decline names the Dockerfile: {shown}"
    );
    assert_eq!(terminal.reads(), 1);
    assert!(matches!(
        dockerfile.pin_state().unwrap(),
        crate::config_pins::PinState::Pending { .. }
    ));
}

#[test]
fn an_approved_dockerfile_review_commits_activates_and_returns_the_approved_bytes() {
    let fixture = Fixture::new();
    fixture.write_project(&dockerfile_project(&fixture));
    let dockerfile = loaded_dockerfile(&fixture);
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut transcript = Vec::new();
    let approved = approve_dockerfile_with(
        &dockerfile,
        Some(&mut terminal as &mut dyn ApprovalTerminal),
        &mut transcript,
        1,
    )
    .expect("the review approved the Dockerfile");
    assert_eq!(approved.approved().bytes(), b"FROM scratch\n");
    assert_eq!(approved.approved().dockerfile(), &dockerfile);
    assert!(
        approved.approved().pin().active(),
        "a fresh commit activates its candidate"
    );
    assert!(
        approved.inactive_update().is_none(),
        "a fresh consent commit yields no inactive update"
    );
    let shown = String::from_utf8(transcript).unwrap();
    assert!(
        shown.contains(":dockerfile"),
        "the receipt names the typed alias: {shown}"
    );
    // The commit is visible to an independent lookup.
    assert_eq!(
        dockerfile.pin_state().unwrap(),
        crate::config_pins::PinState::Approved {
            hash: dockerfile.hash(),
            active: true
        }
    );
}

#[test]
fn a_second_identical_approval_needs_no_question() {
    let fixture = Fixture::new();
    fixture.write_project(&dockerfile_project(&fixture));
    let dockerfile = loaded_dockerfile(&fixture);
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    approve_dockerfile_with(
        &dockerfile,
        Some(&mut terminal as &mut dyn ApprovalTerminal),
        &mut Vec::new(),
        1,
    )
    .unwrap();
    // No terminal at all: an already-approved digest is returned with no I/O.
    let approved = approve_dockerfile_with(&dockerfile, None, &mut Vec::new(), 2)
        .expect("an approved digest needs no review");
    assert!(approved.approved().pin().active());
    assert_eq!(terminal.reads(), 1, "only the first approval asked");
}

/// A `Write` sink that performs one peer activation the moment the receipt is
/// written.
///
/// That is exactly the S5 window: the commit transaction has returned (and
/// released the store lock, which is why the peer can commit at all) and the
/// post-commit reread has not started.
struct PeerActivationOnReceipt<'a> {
    store: &'a PinStore,
    /// The other approved digest the peer makes active.
    witness: (
        crate::config_pins::PinRecordKey,
        crate::config_pins::ContentHash,
    ),
    acted: bool,
}

impl std::io::Write for PeerActivationOnReceipt<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // Only the receipt is written after the commit; the review transcript and
        // the question come earlier, through this same sink.
        let receipt = bytes
            .windows(b"==> approved".len())
            .any(|window| window == b"==> approved");
        if receipt && !self.acted {
            self.acted = true;
            // A peer's activation-only commit, through the same store transaction
            // a launch's recording uses: the digest is already approved, so this
            // moves the baseline without recording a new approval.
            let batch = CommitBatch {
                approve: Vec::new(),
                activate: vec![self.witness.clone()],
                witness: Vec::new(),
                retained_keys: [self.witness.0.clone()].into_iter().collect(),
            };
            self.store
                .update(&self.store.observe().unwrap(), &batch, 1)
                .expect("the peer's activation-only commit succeeds");
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// S5/M1: a peer that activates another approved digest between this launch's
/// fresh consent commit and its reread must not make this launch activate its own
/// digest a second time.
///
/// The reread still supplies the approved bytes — they are B, this invocation's
/// own consent — but the activation decision comes from the commit, which already
/// set B active. Deciding it from the reread alone (B is approved, and now not
/// active because the peer moved the baseline to A) would record a second
/// activation after materialization, over the peer's newer choice.
#[test]
fn a_peer_activation_between_the_commit_and_the_reread_is_not_undone_by_this_launch() {
    let fixture = Fixture::new();
    fixture.write_project(&dockerfile_project(&fixture));
    let first = loaded_dockerfile(&fixture);
    let first_hash = first.hash();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    approve_dockerfile_with(
        &first,
        Some(&mut terminal as &mut dyn ApprovalTerminal),
        &mut Vec::new(),
        1,
    )
    .expect("the first approval commits");

    // B: the reviewed revision. A (`first_hash`) stays approved but inactive.
    fixture.write_repo("app/Dockerfile", "FROM busybox\n");
    let second = loaded_dockerfile(&fixture);
    let key = second.key().clone();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let mut render = PeerActivationOnReceipt {
        store: &fixture.pin_store(),
        witness: (key.clone(), first_hash),
        acted: false,
    };
    let consent = approve_dockerfile_with(
        &second,
        Some(&mut terminal as &mut dyn ApprovalTerminal),
        &mut render,
        2,
    )
    .expect("the second approval commits");
    assert!(render.acted, "the peer committed between commit and reread");

    // What the store says now: B approved, A active (the peer's choice).
    assert_eq!(
        second.pin_state().expect("the store reads"),
        crate::config_pins::PinState::Approved {
            hash: second.hash(),
            active: false
        },
        "the peer's activation moved the baseline to A"
    );
    // The reread looks exactly like an already-inactive approval, which is what
    // the old code turned into a second activation...
    let reread = match second.check().expect("the reread reads the store") {
        crate::config_pins::dockerfile::DockerfilePin::Approved(approved) => approved,
        crate::config_pins::dockerfile::DockerfilePin::Pending(_) => {
            panic!("the reread sees the approved digest")
        }
    };
    assert!(
        reread.inactive_update().is_some(),
        "the defect this test is about: the reread alone asks for an activation"
    );
    // ...and this launch must not make it: its own commit already activated B.
    assert!(
        consent.inactive_update().is_none(),
        "a fresh consent commit yields no inactive update, whatever a peer does next"
    );
    assert_eq!(consent.approved().bytes(), b"FROM busybox\n");
    assert_eq!(
        source_key_active(&fixture, &key),
        first_hash.hex(),
        "the store still names the peer's digest active, with no launch write"
    );
}

/// The active digest the manifest records for one key, without going through the
/// product's reader.
fn source_key_active(fixture: &Fixture, key: &crate::config_pins::PinRecordKey) -> String {
    let bytes = fs::read(fixture.store_dir().join("pins.json")).expect("the manifest exists");
    let manifest: serde_json::Value = serde_json::from_slice(&bytes).expect("manifest JSON");
    manifest["records"]
        .as_array()
        .expect("a records array")
        .iter()
        .find(|record| {
            record["purpose"].as_str() == Some("dockerfile")
                && record["path"].as_str() == Some(key.path().as_str())
        })
        .unwrap_or_else(|| panic!("a dockerfile record for {}", key.path().as_str()))["active"]
        .as_str()
        .expect("an active digest")
        .to_owned()
}

/// M4/R13: every Dockerfile refusal that is not an approval prints the complete
/// exact-set advice — `config diff :dockerfile` plus one `--expect` flag per
/// declared pin — because a mixed project's approval names the source too.
#[test]
fn every_dockerfile_no_consent_outcome_prints_the_complete_exact_set_advice() {
    let fixture = Fixture::new();
    let source = fixture.write_repo("conf/repo.toml", SOURCE);
    fixture.write_project(&format!(
        "dockerfile = \"app/Dockerfile\"\n\n[[sources]]\nname = \"repo\"\npath = {}\ntrust = \
         false\n",
        toml_path(&source)
    ));
    fixture.write_repo("app/Dockerfile", "FROM scratch\n");
    // The source is approved and active, so only the Dockerfile is pending: the
    // exact set the approval needs still names both.
    approve_body(&fixture, &source, SOURCE, true, 1);
    let dockerfile = loaded_dockerfile(&fixture);
    let inventory = dockerfile.declared();
    assert_eq!(
        inventory.expect_flags().matches("--expect").count(),
        2,
        "the loaded inventory is the whole declared set: {}",
        inventory.expect_flags()
    );

    // Oversized: one line past the interactive cap, so nothing is rendered.
    let oversized = "x".repeat(MAX_LINE_CHARS + 1);
    fs::write(fixture.project.path().join("app/Dockerfile"), &oversized).unwrap();
    let oversized_dockerfile = loaded_dockerfile(&fixture);

    let cases: Vec<(
        &str,
        crate::config_pins::ProjectDockerfile,
        Option<FakeTerminal>,
    )> = vec![
        (
            "declined",
            dockerfile.clone(),
            Some(FakeTerminal::answering(&[Answer::Decline])),
        ),
        (
            "end of input",
            dockerfile.clone(),
            Some(FakeTerminal::answering(&[Answer::NoAnswer])),
        ),
        (
            "foreground lost",
            dockerfile.clone(),
            Some(FakeTerminal {
                answers: VecDeque::new(),
                reads: Rc::new(Cell::new(0)),
                flushes: Rc::new(Cell::new(0)),
                foreground: false,
            }),
        ),
        (
            "oversized",
            oversized_dockerfile,
            // The cap refuses before any question, so this terminal is never read.
            Some(FakeTerminal::answering(&[])),
        ),
    ];
    for (what, subject, terminal) in cases {
        let mut transcript = Vec::new();
        let mut owned = terminal;
        let error = approve_dockerfile_with(
            &subject,
            owned
                .as_mut()
                .map(|terminal| terminal as &mut dyn ApprovalTerminal),
            &mut transcript,
            2,
        )
        .unwrap_err();
        let shown = format!("{error:#}");
        let flags = subject.declared().expect_flags();
        assert!(
            shown.contains("`agent-vm config diff :dockerfile`"),
            "{what}: the advice names the Dockerfile review: {shown}"
        );
        assert!(
            shown.contains(&format!("`agent-vm config approve {flags}`")),
            "{what}: the advice prints the complete exact set ({flags}): {shown}"
        );
        if what == "oversized" {
            assert!(
                shown.contains("too large to approve interactively"),
                "{what}: the cap is the refusal: {shown}"
            );
            // The rendered refusal offers no executable command of its own; the
            // complete set is appended once, from the loaded inventory.
            let rendered = String::from_utf8_lossy(&transcript);
            assert!(
                !rendered.contains("config approve"),
                "{what}: the rendered refusal offers no partial command: {rendered}"
            );
        }
        assert!(
            subject.pin_state().unwrap()
                == crate::config_pins::PinState::Pending {
                    hash: subject.hash(),
                    reason: crate::config_pins::PendingReason::NeverApproved
                },
            "{what}: nothing was recorded"
        );
    }
}

// ---- #804: runtime-hook launch gate ----

const HOOK_V1: &str = "export HOOK_V=one\n";
const HOOK_V2: &str = "export HOOK_V=two\n";

fn hook_fixture(body: &str) -> (Fixture, PathBuf) {
    let fixture = Fixture::new();
    fixture.write_project("runtime_hook = true\nsources = []\n");
    let hook = fixture.write_repo(".agent-vm.runtime.sh", body);
    (fixture, hook)
}

#[test]
fn pending_runtime_hook_launch_gate_approves_once_and_names_the_hook() {
    let (fixture, hook) = hook_fixture(HOOK_V1);
    let refusal = fixture.refusal();
    assert_eq!(refusal.pending().len(), 1);
    assert_eq!(
        refusal.pending()[0].subject.kind(),
        crate::config_pins::PinSubjectKind::RuntimeHook
    );
    let candidate = refusal.pending()[0].hash;
    let before = fixture.store_entries();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );
    let report = result.expect("the approved hook reloads");
    assert_eq!(terminal.reads(), 1, "one question, asked once");
    let hook_path = diff_path(&hook);
    assert!(
        transcript.contains(&format!("==> runtime hook {hook_path}: never approved\n")),
        "{transcript}"
    );
    assert!(
        transcript.contains("==> declared: project runtime hook :runtime-hook, scope checkout\n"),
        "{transcript}"
    );
    assert!(
        transcript.contains(&format!("+++ {hook_path}\t(current {candidate})\n")),
        "{transcript}"
    );
    assert!(transcript.contains("+export HOOK_V=one\n"), "{transcript}");
    assert!(
        transcript.contains("Approve 1 pinned source change for this project? [y/N] "),
        "{transcript}"
    );
    assert!(
        transcript.contains("==> approved :runtime-hook /")
            && transcript.contains(&candidate.to_string()),
        "{transcript}"
    );
    let approved = report.runtime_hook().expect("approved hook on report");
    assert_eq!(approved.script().as_str(), HOOK_V1);
    assert_eq!(approved.hash(), candidate);
    assert!(approved.pin().active());
    let after = fixture.store_entries();
    assert!(after.iter().any(|name| name == "pins.json"), "{after:?}");
    assert!(
        after
            .iter()
            .any(|name| crate::config_pins::is_snapshot_name(name.as_ref())),
        "hook approval stores a reviewed snapshot: {after:?}"
    );
    assert_eq!(
        before.len() + 4,
        after.len(),
        "the locks, manifest and snapshot were added: {before:?} -> {after:?}"
    );
    let _ = hook;
}

#[test]
fn pending_runtime_hook_decline_eof_and_no_terminal_fail_closed() {
    for (case, answer, with_terminal) in [
        ("decline", Some(Answer::Decline), true),
        ("eof", None, true),
        ("no terminal", Some(Answer::Approve), false),
    ] {
        let (fixture, _hook) = hook_fixture(HOOK_V1);
        let refusal = fixture.refusal();
        let before = fixture.store_entries();
        let mut terminal = FakeTerminal {
            answers: answer.into_iter().collect(),
            reads: Rc::new(Cell::new(0)),
            flushes: Rc::new(Cell::new(0)),
            foreground: true,
        };
        let (result, transcript) = interact(
            &fixture,
            refusal,
            Some(LaunchRoute::Verb),
            with_terminal.then_some(&mut terminal),
            1_000,
        );
        let error = format!("{:#}", result.expect_err("no approval fails closed"));
        if case == "decline" {
            assert!(
                error.contains("the pinned source change was not approved; nothing was recorded"),
                "{error}"
            );
        } else if case == "eof" {
            assert!(
                error.contains("no answer was read (end of input); nothing was approved"),
                "{error}"
            );
        } else {
            assert!(
                error.contains("the project runtime hook is not approved")
                    && error.contains("project runtime hook :runtime-hook"),
                "{error}"
            );
            assert_eq!(transcript, "", "no transcript without an eligible terminal");
        }
        assert_eq!(
            terminal.reads(),
            usize::from(with_terminal),
            "{case}: only an eligible terminal reads an answer"
        );
        assert_eq!(
            fixture.store_entries(),
            before,
            "{case}: nothing was written"
        );
    }
}

#[test]
fn a_second_runtime_hook_change_during_review_is_not_prompted_twice() {
    let (fixture, hook) = hook_fixture(HOOK_V1);
    let refusal = fixture.refusal();
    let reviewed = refusal.pending()[0].hash;
    fs::write(&hook, HOOK_V2).unwrap();
    let rewritten = crate::config_pins::ContentHash::of(HOOK_V2.as_bytes());

    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );
    let error = format!(
        "{:#}",
        result.expect_err("the reload refuses the new bytes")
    );
    assert_eq!(
        terminal.reads(),
        1,
        "the hook is never prompted a second time"
    );
    assert!(transcript.contains(&reviewed.to_string()), "{transcript}");
    assert!(
        error.contains(&rewritten.to_string())
            && error.contains("the project runtime hook is not approved"),
        "{error}"
    );
}

#[test]
fn an_oversized_runtime_hook_review_asks_nothing_and_writes_nothing() {
    let oversized = format!("#{}\n", "x".repeat(MAX_LINE_CHARS + 1));
    let (fixture, _hook) = hook_fixture(&oversized);
    let refusal = fixture.refusal();
    let before = fixture.store_entries();
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );
    let error = format!(
        "{:#}",
        result.expect_err("an oversized hook review refuses")
    );
    assert_eq!(terminal.reads(), 0);
    assert!(
        transcript.contains("too large to approve interactively"),
        "{transcript}"
    );
    assert!(
        error.contains("too large to approve interactively"),
        "{error}"
    );
    assert_eq!(fixture.store_entries(), before);
}

#[test]
fn a_project_config_revision_swap_refuses_the_runtime_hook_review_commit() {
    let fixture = Fixture::new();
    fixture.write_project("runtime_hook = true\n");
    let _hook = fixture.write_repo(".agent-vm.runtime.sh", HOOK_V1);
    let refusal = fixture.refusal();
    let before = fixture.store_entries();
    fixture.write_project("runtime_hook = true\nsources = []\n# edited during review\n");
    let mut terminal = FakeTerminal::answering(&[Answer::Approve]);
    let (result, _transcript) = interact(
        &fixture,
        refusal,
        Some(LaunchRoute::Verb),
        Some(&mut terminal),
        1_000,
    );
    let error = format!(
        "{:#}",
        result.expect_err("the swapped revision refuses the commit")
    );
    assert_eq!(terminal.reads(), 1);
    assert!(
        error.contains("replaced while you were reviewing")
            && error.contains("nothing was approved"),
        "the refusal names the revision fence: {error}"
    );
    let after = fixture.store_entries();
    assert!(
        after.iter().any(|name| name == "pins.lock")
            && after.iter().any(|name| name == "config.lock"),
        "the commit took its coordination locks: {after:?}"
    );
    assert!(
        !after.iter().any(|name| name == "pins.json")
            && !after
                .iter()
                .any(|name| crate::config_pins::is_snapshot_name(name.as_ref())),
        "a stale revision writes no manifest or snapshot: {after:?} (before: {before:?})"
    );
}

#[test]
fn a_pending_load_time_pin_keeps_qualified_verbs_promptable() {
    let _env = crate::test_env::guard();
    let argv = argv_of(&["agent-vm", "home:other"]);
    // A project Dockerfile's pin is checked at its use site (`BootPlan`), not in
    // `config::load`, so a load-time `UnapprovedSources` blocker is the runtime
    // hook (or a pending source, which keeps the alias restriction above).
    let fixture = Fixture::new();
    fixture.write_project("runtime_hook = true\n");
    let _hook = fixture.write_repo(".agent-vm.runtime.sh", HOOK_V1);
    let refusal = fixture.refusal();
    assert_eq!(
        refusal.pending()[0].subject.kind(),
        crate::config_pins::PinSubjectKind::RuntimeHook
    );
    assert_eq!(
        crate::cli::preflight_unapproved_route(&argv, refusal.verb_candidates()),
        Some(LaunchRoute::Verb),
        "a pending runtime hook is a load-time pin, so the reload reveals declared verbs"
    );
    assert_eq!(
        crate::cli::preflight_unapproved_route(&argv, crate::cli::VerbCandidates::AnyPendingSource),
        None,
        "an unknown pending source set still never prompts for a qualified verb"
    );
}
