//! Domain tests for `ignore` orchestration: selection, state mapping, answer
//! mapping, marked fallback, sibling context and the independent project store.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::super::ignore::{IgnoreTransport, ignore_with_transport};
use super::super::unignore::unignore_with_transport;
use super::super::*;
use super::{entry, snapshot};
use crate::ignores::store::{FILE, LOCK_FILE, view_at_for_tests};
use crate::ignores::{Ignored, IgnoredName, RecordId};
use crate::project::ProjectDir;
use crate::refusal::log::SessionsDir;
use crate::refusal::{Destination, RefusalEntry, RefusalId, SessionId, SessionSnapshot};
use crate::session_control::{
    DirectoryObservation, LogObservation, SessionIgnoreAnswer, SessionUnignoreAnswer,
};

const SID: &str = "aaaaaaaa";
const OTHER_SID: &str = "bbbbbbbb";
const RID: &str = "0e7e41fb";
const NOW: i64 = 1_760_000_000_000;

fn host_entry(id: &str, mark: Option<&str>) -> RefusalEntry {
    let mut entry = entry(id, 0);
    entry.key.destination = Destination::Host {
        protocol: "tcp".into(),
        name: "quiet.example".into(),
        port: Some(443),
    };
    entry.ignored = mark.map(|tool| Ignored {
        tool: tool.to_owned(),
        count: 1,
    });
    entry
}

fn snapshot_for(id: &str, state: &str, entries: Vec<RefusalEntry>) -> SessionSnapshot {
    match state {
        "running" | "not_responding" | "ended_unclean" => snapshot(id, None, true, entries),
        "running_no_socket" => {
            let mut snapshot = snapshot(id, None, false, entries);
            snapshot.heartbeat_ms = Some(0);
            snapshot
        }
        "ended" => snapshot(id, Some(1), true, entries),
        _ => panic!("unknown state {state}"),
    }
}

fn discovery_for(state: &str, mark: Option<&str>) -> Discovery {
    let entries = vec![host_entry(RID, mark)];
    let snapshot = snapshot_for(SID, state, entries);
    let id = SessionId::parse(SID).unwrap();
    let live = state == "running";
    let unresponsive = state == "not_responding";
    Discovery {
        live: if live {
            vec![snapshot.clone()]
        } else {
            Vec::new()
        },
        logged: if live { Vec::new() } else { vec![snapshot] },
        unresponsive: if unresponsive { vec![id] } else { Vec::new() },
        live_allowances: Vec::new(),
        evicted_sessions: 0,
        warnings: Vec::new(),
        directory: DirectoryObservation::Enumerated,
        log: LogObservation::Readable,
        unresolved: Vec::new(),
        directory_notice: None,
    }
}

fn roster_in(state: &str, mark: Option<&str>) -> SessionRoster {
    SessionRoster::of(&discovery_for(state, mark), 0)
}

struct Fixture {
    _root: tempfile::TempDir,
    project: ProjectDir,
    project_id: crate::image_pin::ProjectId,
    sessions: SessionsDir,
    store_dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let project_path = root.path().join("project");
        std::fs::create_dir_all(&project_path).unwrap();
        let project = ProjectDir::from_path_for_tests(&project_path).unwrap();
        let project_id = crate::image_pin::ProjectId::of(&project);
        let sessions = SessionsDir::open_or_create(&root.path().join("sessions")).unwrap();
        let store_dir = root.path().join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        Self {
            _root: root,
            project,
            project_id,
            sessions,
            store_dir,
        }
    }

    fn view(&self) -> crate::ignores::ProjectIgnoreView {
        view_at_for_tests(&self.store_dir, &self.project_id)
    }

    fn store_file(&self) -> PathBuf {
        self.store_dir.join(FILE)
    }

    fn reset_store(&self) {
        let _ = std::fs::remove_file(self.store_file());
        let lock = self.store_dir.join(LOCK_FILE);
        if lock.is_dir() {
            let _ = std::fs::remove_dir_all(lock);
        } else {
            let _ = std::fs::remove_file(lock);
        }
    }
}

#[derive(Default)]
struct FakeIgnoreTransport {
    answers: RefCell<VecDeque<anyhow::Result<SessionIgnoreAnswer>>>,
    unignore_answers: RefCell<VecDeque<anyhow::Result<SessionUnignoreAnswer>>>,
    calls: RefCell<Vec<(String, String, String)>>,
    on_ask: RefCell<Option<Box<dyn FnMut()>>>,
}

impl FakeIgnoreTransport {
    fn with_answer(answer: anyhow::Result<SessionIgnoreAnswer>) -> Self {
        let transport = Self::default();
        transport.answers.borrow_mut().push_back(answer);
        transport
    }

    fn with_unignore_answer(answer: anyhow::Result<SessionUnignoreAnswer>) -> Self {
        let transport = Self::default();
        transport.unignore_answers.borrow_mut().push_back(answer);
        transport
    }

    fn calls(&self) -> usize {
        self.calls.borrow().len()
    }
}

impl IgnoreTransport for FakeIgnoreTransport {
    fn ignore(
        &self,
        _path: &Path,
        refusal: &RefusalId,
        name: &IgnoredName,
        record: &RecordId,
    ) -> anyhow::Result<SessionIgnoreAnswer> {
        self.calls.borrow_mut().push((
            refusal.as_str().to_owned(),
            name.as_str().to_owned(),
            record.as_str().to_owned(),
        ));
        if let Some(hook) = self.on_ask.borrow_mut().as_mut() {
            hook();
        }
        self.answers
            .borrow_mut()
            .pop_front()
            .expect("unexpected ignore call")
    }

    fn unignore(
        &self,
        _path: &Path,
        name: &IgnoredName,
        record: &RecordId,
    ) -> anyhow::Result<SessionUnignoreAnswer> {
        self.calls.borrow_mut().push((
            String::new(),
            name.as_str().to_owned(),
            record.as_str().to_owned(),
        ));
        if let Some(hook) = self.on_ask.borrow_mut().as_mut() {
            hook();
        }
        self.unignore_answers
            .borrow_mut()
            .pop_front()
            .expect("unexpected unignore call")
    }
}

#[derive(Clone, Copy, Debug)]
enum AnswerKind {
    Applied,
    AlreadyApplied,
    AlreadyPresent,
    Superseded,
    Declared,
    Project,
    NotIgnorable,
    Full,
    Ending,
    Older,
    Newer,
    Unsupported,
    Unreachable,
    Unknown,
    Error,
}

fn answer_for(kind: AnswerKind) -> anyhow::Result<SessionIgnoreAnswer> {
    use crate::ignores::SessionIgnoreResult as Result;
    use crate::session_control::SessionIgnoreAnswer as Answer;
    let destination = || "quiet.example".to_owned();
    let record = || "00000001".to_owned();
    match kind {
        AnswerKind::Applied => Ok(Answer::Reached(Result::Applied {
            destination: destination(),
            record_id: record(),
            generation: 1,
        })),
        AnswerKind::AlreadyApplied => Ok(Answer::Reached(Result::AlreadyApplied {
            destination: destination(),
            record_id: record(),
            generation: 1,
        })),
        AnswerKind::AlreadyPresent => Ok(Answer::Reached(Result::AlreadyPresent {
            destination: destination(),
            record_id: record(),
            generation: 1,
        })),
        AnswerKind::Superseded => Ok(Answer::Reached(Result::Superseded {
            destination: destination(),
            record_id: "0000000a".into(),
            generation: 1,
        })),
        AnswerKind::Declared => Ok(Answer::Reached(Result::Declared {
            destination: destination(),
            tool: "agy".into(),
            source: "session".into(),
        })),
        AnswerKind::Project => Ok(Answer::Reached(Result::Project {
            destination: destination(),
            record_id: record(),
        })),
        AnswerKind::NotIgnorable => Ok(Answer::Reached(Result::NotIgnorable {
            destination: destination(),
            reason: "policy lock".into(),
        })),
        AnswerKind::Full => Ok(Answer::Reached(Result::Full {
            destination: destination(),
            max: 10,
        })),
        AnswerKind::Ending => Ok(Answer::Reached(Result::Ending {
            destination: destination(),
        })),
        AnswerKind::Older => Ok(Answer::Older),
        AnswerKind::Newer => Ok(Answer::Newer),
        AnswerKind::Unsupported => Ok(Answer::Unsupported),
        AnswerKind::Unreachable => Ok(Answer::Unreachable),
        AnswerKind::Unknown => Ok(Answer::Unknown),
        AnswerKind::Error => Err(anyhow::anyhow!("transport down")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Applied,
    AlreadyApplied,
    AlreadyPresent,
    OwnedByProject,
    Declared,
    MarkedByTool,
    Refused,
    Full,
    Superseded,
    Ending,
    Older,
    Incompatible,
    Unreachable,
    Unknown,
    Failed,
    CannotConfirm,
    SessionEnded,
}

impl Expected {
    fn is_accepted(self) -> bool {
        matches!(
            self,
            Self::Applied | Self::AlreadyApplied | Self::AlreadyPresent | Self::OwnedByProject
        )
    }
}

fn check_outcome(outcome: IgnoreOutcome, expected: Expected, scope: IgnoreScope, marker: &str) {
    if expected.is_accepted() {
        let IgnoreOutcome::Accepted {
            accepted, project, ..
        } = outcome
        else {
            panic!("expected {expected:?}, got {outcome:?}; {marker}");
        };
        let accepted_matches = matches!(
            (expected, &accepted),
            (Expected::Applied, AcceptedIgnore::Applied { .. })
                | (
                    Expected::AlreadyApplied,
                    AcceptedIgnore::AlreadyApplied { .. }
                )
                | (
                    Expected::AlreadyPresent,
                    AcceptedIgnore::AlreadyPresent { .. }
                )
                | (
                    Expected::OwnedByProject,
                    AcceptedIgnore::OwnedByProject { .. }
                )
        );
        assert!(
            accepted_matches,
            "expected {expected:?}, got {accepted:?}; {marker}"
        );
        match scope {
            IgnoreScope::Session => {
                assert!(project.is_none(), "unexpected project write; {marker}");
            }
            IgnoreScope::SessionAndProject => {
                assert!(
                    matches!(project, Some(Ok(_))),
                    "expected a project write, got {project:?}; {marker}"
                );
            }
        }
        return;
    }
    let IgnoreOutcome::NotAccepted { reason, .. } = outcome else {
        panic!("expected {expected:?}, got {outcome:?}; {marker}");
    };
    let matches = match (expected, &reason) {
        (Expected::Declared, IgnoreNotAccepted::Declared { tool, source }) => {
            tool == "agy" && source == "session"
        }
        (Expected::MarkedByTool, IgnoreNotAccepted::MarkedByTool { tool }) => tool == "agy",
        (Expected::Refused, IgnoreNotAccepted::Refused { reason }) => reason == "policy lock",
        (Expected::Full, IgnoreNotAccepted::Full { max }) => *max == 10,
        (Expected::Superseded, IgnoreNotAccepted::Superseded { record_id }) => {
            record_id == "0000000a"
        }
        (Expected::Ending, IgnoreNotAccepted::Ending)
        | (Expected::Older, IgnoreNotAccepted::Older)
        | (Expected::Incompatible, IgnoreNotAccepted::Incompatible)
        | (Expected::Unreachable, IgnoreNotAccepted::Unreachable)
        | (Expected::Unknown, IgnoreNotAccepted::Unknown { .. })
        | (Expected::CannotConfirm, IgnoreNotAccepted::CannotConfirm)
        | (Expected::SessionEnded, IgnoreNotAccepted::SessionEnded) => true,
        (Expected::Failed, IgnoreNotAccepted::Failed { error, .. }) => {
            error.to_string().contains("transport down")
        }
        _ => false,
    };
    assert!(matches, "expected {expected:?}, got {reason:?}; {marker}");
}

const ANSWERKINDS: [AnswerKind; 15] = [
    AnswerKind::Applied,
    AnswerKind::AlreadyApplied,
    AnswerKind::AlreadyPresent,
    AnswerKind::Superseded,
    AnswerKind::Declared,
    AnswerKind::Project,
    AnswerKind::NotIgnorable,
    AnswerKind::Full,
    AnswerKind::Ending,
    AnswerKind::Older,
    AnswerKind::Newer,
    AnswerKind::Unsupported,
    AnswerKind::Unreachable,
    AnswerKind::Unknown,
    AnswerKind::Error,
];

/// (position in ANSWERKINDS, expected without a real declaring mark, expected with `agy` mark).
const RUNNING_ROWS: [(usize, Expected, Expected); 15] = [
    (0, Expected::Applied, Expected::Applied),
    (1, Expected::AlreadyApplied, Expected::AlreadyApplied),
    (2, Expected::AlreadyPresent, Expected::AlreadyPresent),
    (3, Expected::Superseded, Expected::Superseded),
    (4, Expected::Declared, Expected::Declared),
    (5, Expected::OwnedByProject, Expected::OwnedByProject),
    (6, Expected::Refused, Expected::Refused),
    (7, Expected::Full, Expected::Full),
    (8, Expected::Ending, Expected::MarkedByTool),
    (9, Expected::Older, Expected::MarkedByTool),
    (10, Expected::Incompatible, Expected::MarkedByTool),
    (11, Expected::Incompatible, Expected::MarkedByTool),
    (12, Expected::Unreachable, Expected::MarkedByTool),
    (13, Expected::Unknown, Expected::MarkedByTool),
    (14, Expected::Failed, Expected::Failed),
];

/// (state label, expected without a real declaring mark, expected with `agy` mark).
const NON_RUNNING_ROWS: [(&str, Expected, Expected); 5] = [
    (
        "running_no_dir",
        Expected::CannotConfirm,
        Expected::MarkedByTool,
    ),
    (
        "not_responding",
        Expected::CannotConfirm,
        Expected::MarkedByTool,
    ),
    (
        "running_no_socket",
        Expected::CannotConfirm,
        Expected::MarkedByTool,
    ),
    ("ended", Expected::SessionEnded, Expected::MarkedByTool),
    (
        "ended_unclean",
        Expected::SessionEnded,
        Expected::MarkedByTool,
    ),
];

fn expected_for(normal: Expected, fallback: Expected, mark: Option<&str>) -> Expected {
    if mark == Some("agy") {
        fallback
    } else {
        normal
    }
}

fn run_ignore_case(
    fixture: &Fixture,
    state: &str,
    mark: Option<&str>,
    scope: IgnoreScope,
    dir: Option<&SessionsDir>,
    before: &mut impl FnMut(&SiblingContext) -> anyhow::Result<()>,
    transport: &FakeIgnoreTransport,
) -> IgnoreOutcome {
    let roster = roster_in(state, mark);
    let request = IgnoreRequest {
        dir,
        project: &fixture.project,
        project_ignores: &fixture.view(),
        roster: &roster,
        id: RefusalId::parse(RID).unwrap(),
        wanted: None,
        scope,
        now_ms: NOW,
    };
    let report = ignore_with_transport(request, before, transport).unwrap();
    report.outcome
}

#[test]
fn ignore_reports_every_state_and_reply() {
    let fixture = Fixture::new();
    let marks = [None, Some("agy"), Some("session"), Some("project")];
    let scopes = [IgnoreScope::Session, IgnoreScope::SessionAndProject];
    for mark in marks {
        for scope in scopes {
            for (answer_index, normal, fallback) in RUNNING_ROWS {
                let kind = ANSWERKINDS[answer_index];
                let expected = expected_for(normal, fallback, mark);
                fixture.reset_store();
                let transport = FakeIgnoreTransport::with_answer(answer_for(kind));
                let outcome = run_ignore_case(
                    &fixture,
                    "running",
                    mark,
                    scope,
                    Some(&fixture.sessions),
                    &mut |_| Ok(()),
                    &transport,
                );
                check_outcome(
                    outcome,
                    expected,
                    scope,
                    &format!("running {kind:?} mark {mark:?} scope {scope:?}"),
                );
                assert_eq!(
                    transport.calls(),
                    1,
                    "running answer must ask once: {kind:?} mark {mark:?}"
                );
                if expected.is_accepted() && scope == IgnoreScope::SessionAndProject {
                    assert!(fixture.store_file().exists(), "accepted --project writes");
                } else {
                    assert!(
                        !fixture.store_file().exists(),
                        "non-accepted or --session-only must not write store: {kind:?} mark {mark:?} scope {scope:?}"
                    );
                }
            }
            for (state, normal, fallback) in NON_RUNNING_ROWS {
                let expected = expected_for(normal, fallback, mark);
                for kind in ANSWERKINDS {
                    fixture.reset_store();
                    let transport = FakeIgnoreTransport::with_answer(answer_for(kind));
                    let dir = if state == "running_no_dir" {
                        None
                    } else {
                        Some(&fixture.sessions)
                    };
                    let outcome = run_ignore_case(
                        &fixture,
                        if state == "running_no_dir" {
                            "running"
                        } else {
                            state
                        },
                        mark,
                        scope,
                        dir,
                        &mut |_| Ok(()),
                        &transport,
                    );
                    check_outcome(
                        outcome,
                        expected,
                        scope,
                        &format!("{state} {kind:?} mark {mark:?} scope {scope:?}"),
                    );
                    assert_eq!(
                        transport.calls(),
                        0,
                        "{state} must not ask the socket: {kind:?} mark {mark:?}"
                    );
                    assert!(
                        !fixture.store_file().exists(),
                        "unavailable session must not write store: {state} {kind:?} mark {mark:?} scope {scope:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn ignore_records_the_project_only_after_acceptance() {
    let fixture = Fixture::new();
    let marker = "row:ignore-recorded-without-acceptance";
    let marks = [None, Some("agy"), Some("session"), Some("project")];
    for mark in marks {
        for (answer_index, normal, fallback) in RUNNING_ROWS {
            let kind = ANSWERKINDS[answer_index];
            let expected = expected_for(normal, fallback, mark);
            fixture.reset_store();
            let transport = FakeIgnoreTransport::with_answer(answer_for(kind));
            let store_file = fixture.store_file();
            let asked = Rc::new(Cell::new(false));
            let asked_in_hook = Rc::clone(&asked);
            transport.on_ask.replace(Some(Box::new(move || {
                assert!(
                    !store_file.exists(),
                    "store was written before the session answered; {marker}"
                );
                asked_in_hook.set(true);
            })));
            let outcome = run_ignore_case(
                &fixture,
                "running",
                mark,
                IgnoreScope::SessionAndProject,
                Some(&fixture.sessions),
                &mut |_| Ok(()),
                &transport,
            );
            check_outcome(outcome, expected, IgnoreScope::SessionAndProject, marker);
            assert_eq!(transport.calls(), 1);
            assert!(
                asked.get(),
                "the transport was not called: {kind:?} {mark:?}"
            );
            let view = fixture.view();
            let name = IgnoredName::parse("quiet.example").unwrap();
            if expected.is_accepted() {
                assert!(
                    fixture.store_file().exists(),
                    "accepted answer must record the project ignore: {kind:?} {mark:?}"
                );
                assert!(
                    view.get(&name).is_some(),
                    "accepted answer must be readable in the store: {kind:?} {mark:?}"
                );
            } else {
                assert!(
                    !fixture.store_file().exists(),
                    "{marker}: non-accepted answer wrote the project store: {kind:?} {mark:?}"
                );
            }
        }
        for (state, normal, fallback) in NON_RUNNING_ROWS {
            let expected = expected_for(normal, fallback, mark);
            for kind in ANSWERKINDS {
                fixture.reset_store();
                let transport = FakeIgnoreTransport::with_answer(answer_for(kind));
                let dir = if state == "running_no_dir" {
                    None
                } else {
                    Some(&fixture.sessions)
                };
                let outcome = run_ignore_case(
                    &fixture,
                    if state == "running_no_dir" {
                        "running"
                    } else {
                        state
                    },
                    mark,
                    IgnoreScope::SessionAndProject,
                    dir,
                    &mut |_| Ok(()),
                    &transport,
                );
                check_outcome(outcome, expected, IgnoreScope::SessionAndProject, marker);
                assert_eq!(transport.calls(), 0);
                assert!(
                    !fixture.store_file().exists(),
                    "{marker}: unavailable state wrote the project store: {state} {kind:?} {mark:?}"
                );
            }
        }
    }
    for mark in marks {
        for kind in ANSWERKINDS {
            fixture.reset_store();
            let transport = FakeIgnoreTransport::with_answer(answer_for(kind));
            let outcome = run_ignore_case(
                &fixture,
                "running",
                mark,
                IgnoreScope::Session,
                Some(&fixture.sessions),
                &mut |_| Ok(()),
                &transport,
            );
            let expected = RUNNING_ROWS
                .iter()
                .find(|(index, _, _)| ANSWERKINDS[*index] as u8 == kind as u8)
                .map(|(_, normal, fallback)| expected_for(*normal, *fallback, mark))
                .unwrap();
            check_outcome(outcome, expected, IgnoreScope::Session, marker);
            assert_eq!(transport.calls(), 1);
            assert!(
                !fixture.store_file().exists(),
                "Session scope never writes the project store: {kind:?} {mark:?}"
            );
        }
    }
}

#[test]
fn ignore_reports_the_store_result_inside_acceptance() {
    let acceptances = [
        (AnswerKind::Applied, Expected::Applied),
        (AnswerKind::AlreadyApplied, Expected::AlreadyApplied),
        (AnswerKind::AlreadyPresent, Expected::AlreadyPresent),
        (AnswerKind::Project, Expected::OwnedByProject),
    ];
    for (kind, expected) in acceptances {
        for store_result in ["recorded", "already_recorded", "error"] {
            let fixture = Fixture::new();
            let name = IgnoredName::parse("quiet.example").unwrap();
            if store_result == "already_recorded" {
                fixture
                    .view()
                    .handle()
                    .record_path(
                        fixture.project_id.as_str(),
                        fixture.project.path(),
                        &name,
                        &RecordId::generate(),
                        NOW,
                    )
                    .unwrap();
            }
            if store_result == "error" {
                std::fs::create_dir(fixture.store_dir.join(LOCK_FILE)).unwrap();
            }
            let transport = FakeIgnoreTransport::with_answer(answer_for(kind));
            let mut before_called = false;
            let roster = roster_in("running", None);
            let request = IgnoreRequest {
                dir: Some(&fixture.sessions),
                project: &fixture.project,
                project_ignores: &fixture.view(),
                roster: &roster,
                id: RefusalId::parse(RID).unwrap(),
                wanted: None,
                scope: IgnoreScope::SessionAndProject,
                now_ms: NOW,
            };
            let report = ignore_with_transport(
                request,
                &mut |siblings| {
                    before_called = true;
                    assert_eq!(siblings.after, Some(SiblingAction::SessionIgnore));
                    assert!(siblings.before_rendered);
                    Ok(())
                },
                &transport,
            )
            .unwrap();
            assert!(before_called);
            let IgnoreOutcome::Accepted {
                accepted,
                project: project_result,
                ..
            } = report.outcome
            else {
                panic!("expected acceptance for {kind:?}");
            };
            match expected {
                Expected::Applied => assert!(matches!(accepted, AcceptedIgnore::Applied { .. })),
                Expected::AlreadyApplied => {
                    assert!(matches!(accepted, AcceptedIgnore::AlreadyApplied { .. }))
                }
                Expected::AlreadyPresent => {
                    assert!(matches!(accepted, AcceptedIgnore::AlreadyPresent { .. }))
                }
                Expected::OwnedByProject => {
                    assert!(matches!(accepted, AcceptedIgnore::OwnedByProject { .. }))
                }
                _ => unreachable!(),
            }
            let after = report.siblings.unwrap().after;
            match store_result {
                "recorded" => {
                    assert!(matches!(
                        project_result,
                        Some(Ok(crate::ignores::ProjectIgnoreRecordOutcome::Recorded(_)))
                    ));
                    assert_eq!(after, Some(SiblingAction::ProjectIgnoreRecorded));
                    assert!(fixture.view().get(&name).is_some());
                }
                "already_recorded" => {
                    assert!(matches!(
                        project_result,
                        Some(Ok(
                            crate::ignores::ProjectIgnoreRecordOutcome::AlreadyRecorded(_)
                        ))
                    ));
                    assert_eq!(after, Some(SiblingAction::ProjectIgnoreRecorded));
                    assert!(fixture.view().get(&name).is_some());
                }
                "error" => {
                    assert!(matches!(project_result, Some(Err(_))));
                    assert_eq!(after, Some(SiblingAction::SessionIgnore));
                    assert!(!fixture.store_file().exists());
                }
                _ => unreachable!(),
            }
        }
    }
}

#[test]
fn ignore_stops_before_changing_anything() {
    let fixture = Fixture::new();
    let sentinel = b"untouched store bytes";
    let write_sentinel = || std::fs::write(fixture.store_file(), sentinel).unwrap();
    let check_sentinel = || {
        assert_eq!(
            std::fs::read(fixture.store_file()).unwrap(),
            sentinel,
            "store bytes changed"
        );
    };

    // Unknown named session.
    fixture.reset_store();
    write_sentinel();
    let roster = roster_in("running", None);
    let transport = FakeIgnoreTransport::default();
    let mut before_called = false;
    let request = IgnoreRequest {
        dir: Some(&fixture.sessions),
        project: &fixture.project,
        project_ignores: &fixture.view(),
        roster: &roster,
        id: RefusalId::parse(RID).unwrap(),
        wanted: Some(&SessionId::parse(OTHER_SID).unwrap()),
        scope: IgnoreScope::SessionAndProject,
        now_ms: NOW,
    };
    let report = ignore_with_transport(
        request,
        &mut |_| {
            before_called = true;
            Ok(())
        },
        &transport,
    )
    .unwrap();
    assert!(matches!(
        report.outcome,
        IgnoreOutcome::NotSelected(RefusalNotSelected::UnknownSession { .. })
    ));
    assert!(report.siblings.is_none());
    assert!(!before_called);
    assert_eq!(transport.calls(), 0);
    check_sentinel();

    // Missing refusal.
    fixture.reset_store();
    write_sentinel();
    let missing = RefusalId::parse("11111111").unwrap();
    let request = IgnoreRequest {
        dir: Some(&fixture.sessions),
        project: &fixture.project,
        project_ignores: &fixture.view(),
        roster: &roster,
        id: missing,
        wanted: None,
        scope: IgnoreScope::SessionAndProject,
        now_ms: NOW,
    };
    let mut before_called = false;
    let report = ignore_with_transport(
        request,
        &mut |_| {
            before_called = true;
            Ok(())
        },
        &transport,
    )
    .unwrap();
    assert!(matches!(
        report.outcome,
        IgnoreOutcome::NotSelected(RefusalNotSelected::Missing { .. })
    ));
    assert!(!before_called);
    assert_eq!(transport.calls(), 0);
    check_sentinel();

    // Ambiguous refusal across two sessions.
    fixture.reset_store();
    write_sentinel();
    let snap_a = snapshot_for(SID, "running", vec![host_entry(RID, None)]);
    let snap_b = snapshot_for(OTHER_SID, "running", vec![host_entry(RID, None)]);
    let discovery = Discovery {
        live: vec![snap_a, snap_b],
        logged: Vec::new(),
        unresponsive: Vec::new(),
        live_allowances: Vec::new(),
        evicted_sessions: 0,
        warnings: Vec::new(),
        directory: DirectoryObservation::Enumerated,
        log: LogObservation::Readable,
        unresolved: Vec::new(),
        directory_notice: None,
    };
    let ambiguous = SessionRoster::of(&discovery, 0);
    let request = IgnoreRequest {
        dir: Some(&fixture.sessions),
        project: &fixture.project,
        project_ignores: &fixture.view(),
        roster: &ambiguous,
        id: RefusalId::parse(RID).unwrap(),
        wanted: None,
        scope: IgnoreScope::SessionAndProject,
        now_ms: NOW,
    };
    let mut before_called = false;
    let report = ignore_with_transport(
        request,
        &mut |_| {
            before_called = true;
            Ok(())
        },
        &transport,
    )
    .unwrap();
    assert!(matches!(
        report.outcome,
        IgnoreOutcome::NotSelected(RefusalNotSelected::Ambiguous { .. })
    ));
    assert!(!before_called);
    assert_eq!(transport.calls(), 0);
    check_sentinel();

    // Doubled refusal inside one session.
    fixture.reset_store();
    write_sentinel();
    let snap = snapshot_for(
        SID,
        "running",
        vec![host_entry(RID, None), host_entry(RID, None)],
    );
    let discovery = Discovery {
        live: vec![snap],
        logged: Vec::new(),
        unresponsive: Vec::new(),
        live_allowances: Vec::new(),
        evicted_sessions: 0,
        warnings: Vec::new(),
        directory: DirectoryObservation::Enumerated,
        log: LogObservation::Readable,
        unresolved: Vec::new(),
        directory_notice: None,
    };
    let doubled = SessionRoster::of(&discovery, 0);
    let request = IgnoreRequest {
        dir: Some(&fixture.sessions),
        project: &fixture.project,
        project_ignores: &fixture.view(),
        roster: &doubled,
        id: RefusalId::parse(RID).unwrap(),
        wanted: None,
        scope: IgnoreScope::SessionAndProject,
        now_ms: NOW,
    };
    let mut before_called = false;
    let report = ignore_with_transport(
        request,
        &mut |_| {
            before_called = true;
            Ok(())
        },
        &transport,
    )
    .unwrap();
    assert!(matches!(
        report.outcome,
        IgnoreOutcome::NotSelected(RefusalNotSelected::Doubled { .. })
    ));
    assert!(!before_called);
    assert_eq!(transport.calls(), 0);
    check_sentinel();

    // Structurally not ignorable (an address row).
    fixture.reset_store();
    write_sentinel();
    let address = entry(RID, 0);
    let snap = snapshot(SID, None, true, vec![address]);
    let discovery = Discovery {
        live: vec![snap],
        logged: Vec::new(),
        unresponsive: Vec::new(),
        live_allowances: Vec::new(),
        evicted_sessions: 0,
        warnings: Vec::new(),
        directory: DirectoryObservation::Enumerated,
        log: LogObservation::Readable,
        unresolved: Vec::new(),
        directory_notice: None,
    };
    let not_ignorable = SessionRoster::of(&discovery, 0);
    let request = IgnoreRequest {
        dir: Some(&fixture.sessions),
        project: &fixture.project,
        project_ignores: &fixture.view(),
        roster: &not_ignorable,
        id: RefusalId::parse(RID).unwrap(),
        wanted: None,
        scope: IgnoreScope::SessionAndProject,
        now_ms: NOW,
    };
    let mut before_called = false;
    let report = ignore_with_transport(
        request,
        &mut |_| {
            before_called = true;
            Ok(())
        },
        &transport,
    )
    .unwrap();
    assert!(matches!(report.outcome, IgnoreOutcome::NotIgnorable { .. }));
    assert!(report.siblings.is_none());
    assert!(!before_called);
    assert_eq!(transport.calls(), 0);
    check_sentinel();

    // Failing before hook.
    fixture.reset_store();
    write_sentinel();
    let request = IgnoreRequest {
        dir: Some(&fixture.sessions),
        project: &fixture.project,
        project_ignores: &fixture.view(),
        roster: &roster,
        id: RefusalId::parse(RID).unwrap(),
        wanted: None,
        scope: IgnoreScope::SessionAndProject,
        now_ms: NOW,
    };
    let mut before_called = false;
    let error = ignore_with_transport(
        request,
        &mut |_| {
            before_called = true;
            Err(anyhow::anyhow!("before failed"))
        },
        &transport,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("before failed"));
    assert!(before_called);
    assert_eq!(transport.calls(), 0);
    check_sentinel();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnignoreAnswerKind {
    Removed,
    AlreadyRemoved,
    NotIgnored,
    Superseded,
    Declared,
    Project,
    Ending,
    Older,
    Newer,
    Unsupported,
    Unreachable,
    Unknown,
    Error,
}

fn unignore_answer_for(kind: UnignoreAnswerKind) -> anyhow::Result<SessionUnignoreAnswer> {
    use crate::ignores::SessionUnignoreResult as Result;
    use crate::session_control::SessionUnignoreAnswer as Answer;
    let destination = || "quiet.example".to_owned();
    let record = || "00000001".to_owned();
    match kind {
        UnignoreAnswerKind::Removed => Ok(Answer::Reached(Result::Removed {
            destination: destination(),
            record_id: record(),
            removed_record_id: "00000002".into(),
            generation: 1,
        })),
        UnignoreAnswerKind::AlreadyRemoved => Ok(Answer::Reached(Result::AlreadyRemoved {
            destination: destination(),
            record_id: record(),
            generation: 1,
        })),
        UnignoreAnswerKind::NotIgnored => Ok(Answer::Reached(Result::NotIgnored {
            destination: destination(),
            generation: 1,
        })),
        UnignoreAnswerKind::Superseded => Ok(Answer::Reached(Result::Superseded {
            destination: destination(),
            record_id: "0000000a".into(),
            generation: 1,
        })),
        UnignoreAnswerKind::Declared => Ok(Answer::Reached(Result::Declared {
            destination: destination(),
            tool: "agy".into(),
            source: "session".into(),
        })),
        UnignoreAnswerKind::Project => Ok(Answer::Reached(Result::Project {
            destination: destination(),
            record_id: record(),
        })),
        UnignoreAnswerKind::Ending => Ok(Answer::Reached(Result::Ending {
            destination: destination(),
        })),
        UnignoreAnswerKind::Older => Ok(Answer::Older),
        UnignoreAnswerKind::Newer => Ok(Answer::Newer),
        UnignoreAnswerKind::Unsupported => Ok(Answer::Unsupported),
        UnignoreAnswerKind::Unreachable => Ok(Answer::Unreachable),
        UnignoreAnswerKind::Unknown => Ok(Answer::Unknown),
        UnignoreAnswerKind::Error => Err(anyhow::anyhow!("transport down")),
    }
}

const UNIGNORE_ANSWER_KINDS: [UnignoreAnswerKind; 13] = [
    UnignoreAnswerKind::Removed,
    UnignoreAnswerKind::AlreadyRemoved,
    UnignoreAnswerKind::NotIgnored,
    UnignoreAnswerKind::Superseded,
    UnignoreAnswerKind::Declared,
    UnignoreAnswerKind::Project,
    UnignoreAnswerKind::Ending,
    UnignoreAnswerKind::Older,
    UnignoreAnswerKind::Newer,
    UnignoreAnswerKind::Unsupported,
    UnignoreAnswerKind::Unreachable,
    UnignoreAnswerKind::Unknown,
    UnignoreAnswerKind::Error,
];

#[derive(Clone, Copy, Debug)]
enum UnignoreCase {
    Unavailable,
    NoActive,
    Listed(&'static str),
    Answer(UnignoreAnswerKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedUnignore {
    Unavailable,
    NoActive,
    Ended,
    CannotConfirm,
    Answered(UnignoreAnswerKind),
    Failed,
}

impl UnignoreCase {
    fn expected_session(self) -> ExpectedUnignore {
        match self {
            Self::Unavailable => ExpectedUnignore::Unavailable,
            Self::NoActive => ExpectedUnignore::NoActive,
            Self::Listed("ended") => ExpectedUnignore::Ended,
            Self::Listed(_) => ExpectedUnignore::CannotConfirm,
            Self::Answer(UnignoreAnswerKind::Error) => ExpectedUnignore::Failed,
            Self::Answer(kind) => ExpectedUnignore::Answered(kind),
        }
    }

    fn expect_calls(self) -> usize {
        match self {
            Self::Answer(_) => 1,
            _ => 0,
        }
    }

    fn expect_before(self) -> bool {
        !matches!(self, Self::Unavailable | Self::NoActive)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoreCase {
    Removed,
    Absent,
    Err,
}

const STORE_CASES: [StoreCase; 3] = [StoreCase::Removed, StoreCase::Absent, StoreCase::Err];

fn store_view(
    fixture: &Fixture,
    store: StoreCase,
    name: &IgnoredName,
) -> crate::ignores::ProjectIgnoreView {
    fixture.reset_store();
    if store == StoreCase::Removed {
        let view = fixture.view();
        view.handle()
            .record_path(
                fixture.project_id.as_str(),
                fixture.project.path(),
                name,
                &RecordId::generate(),
                NOW,
            )
            .unwrap();
    }
    let view = fixture.view();
    if store == StoreCase::Err {
        std::fs::create_dir(fixture.store_dir.join(LOCK_FILE)).unwrap();
    }
    view
}

fn check_unignore_project(
    fixture: &Fixture,
    name: &IgnoredName,
    store: StoreCase,
    with_project: bool,
    project: Option<
        Result<crate::ignores::store::ForgetOutcome, crate::ignores::store::WriteError>,
    >,
    marker: &str,
) {
    let view = fixture.view();
    if !with_project {
        assert!(project.is_none(), "project must not be attempted; {marker}");
        if store == StoreCase::Removed {
            assert!(
                view.get(name).is_some(),
                "project record must survive; {marker}"
            );
        } else {
            assert!(
                view.get(name).is_none(),
                "project must stay empty; {marker}"
            );
        }
        return;
    }
    let result = project.unwrap_or_else(|| panic!("expected project attempt; {marker}"));
    match store {
        StoreCase::Removed => {
            assert!(
                matches!(result, Ok(crate::ignores::store::ForgetOutcome::Removed(_))),
                "expected Removed, got {result:?}; {marker}"
            );
            assert!(
                view.get(name).is_none(),
                "project record must be gone; {marker}"
            );
        }
        StoreCase::Absent => {
            assert!(
                matches!(result, Ok(crate::ignores::store::ForgetOutcome::Unchanged)),
                "expected Unchanged, got {result:?}; {marker}"
            );
            assert!(
                view.get(name).is_none(),
                "project must stay empty; {marker}"
            );
        }
        StoreCase::Err => {
            assert!(
                result.is_err(),
                "expected store failure, got {result:?}; {marker}"
            );
            assert!(
                view.get(name).is_none(),
                "failed store must stay unchanged; {marker}"
            );
        }
    }
}

fn run_unignore_case(
    fixture: &Fixture,
    name: &IgnoredName,
    case: UnignoreCase,
    with_project: bool,
    store: StoreCase,
    marker: &str,
) {
    let view = store_view(fixture, store, name);
    let error = anyhow::anyhow!("sessions directory unavailable");
    let (discovery, roster, dir, transport) = match case {
        UnignoreCase::Unavailable => {
            let discovery = Discovery::absent();
            let roster = SessionRoster::of(&discovery, 0);
            (
                discovery,
                roster,
                Some(&fixture.sessions),
                FakeIgnoreTransport::default(),
            )
        }
        UnignoreCase::NoActive => {
            let discovery = Discovery::absent();
            let roster = SessionRoster::of(&discovery, 0);
            (
                discovery,
                roster,
                Some(&fixture.sessions),
                FakeIgnoreTransport::default(),
            )
        }
        UnignoreCase::Listed(state) => {
            let (discovery, dir) = if state == "running_no_dir" {
                (discovery_for("running", None), None)
            } else {
                (discovery_for(state, None), Some(&fixture.sessions))
            };
            let roster = SessionRoster::of(&discovery, 0);
            (discovery, roster, dir, FakeIgnoreTransport::default())
        }
        UnignoreCase::Answer(kind) => {
            let discovery = discovery_for("running", None);
            let roster = SessionRoster::of(&discovery, 0);
            (
                discovery,
                roster,
                Some(&fixture.sessions),
                FakeIgnoreTransport::with_unignore_answer(unignore_answer_for(kind)),
            )
        }
    };
    let sid = SessionId::parse(SID).unwrap();
    let sessions = match case {
        UnignoreCase::Unavailable => UnignoreSessions::Unavailable(&error),
        UnignoreCase::Listed(_) => UnignoreSessions::Listed {
            dir,
            roster: &roster,
            discovery: &discovery,
            wanted: Some(&sid),
        },
        _ => UnignoreSessions::Listed {
            dir,
            roster: &roster,
            discovery: &discovery,
            wanted: None,
        },
    };
    let scope = if with_project {
        UnignoreScope::Both(sessions)
    } else {
        UnignoreScope::SessionOnly(sessions)
    };
    let request = UnignoreRequest {
        project: &fixture.project,
        project_ignores: &view,
        name,
        scope,
    };
    let mut before_called = false;
    let report = unignore_with_transport(
        request,
        &mut |_| {
            before_called = true;
            Ok(())
        },
        &transport,
    )
    .unwrap();
    assert_eq!(before_called, case.expect_before(), "before hook; {marker}");
    assert_eq!(
        transport.calls(),
        case.expect_calls(),
        "socket calls; {marker}"
    );
    let UnignoreOutcome::Attempted { session, project } = report.outcome else {
        panic!("expected Attempted; {marker}");
    };
    match (case.expected_session(), session) {
        (ExpectedUnignore::Unavailable, Some(SessionUnignore::SessionsUnavailable(actual))) => {
            assert!(
                std::ptr::eq(actual, &error),
                "unavailable must carry the error; {marker}"
            );
        }
        (ExpectedUnignore::NoActive, Some(SessionUnignore::NoActiveSession)) => {}
        (
            ExpectedUnignore::Ended,
            Some(SessionUnignore::Targeted {
                result: TargetedUnignore::Ended,
                ..
            }),
        ) => {}
        (
            ExpectedUnignore::CannotConfirm,
            Some(SessionUnignore::Targeted {
                result: TargetedUnignore::CannotConfirm,
                ..
            }),
        ) => {}
        (
            ExpectedUnignore::Answered(kind),
            Some(SessionUnignore::Targeted {
                result: TargetedUnignore::Answered { answer, .. },
                ..
            }),
        ) => {
            assert_eq!(
                answer,
                unignore_answer_for(kind).unwrap(),
                "answer; {marker}"
            );
        }
        (
            ExpectedUnignore::Failed,
            Some(SessionUnignore::Targeted {
                result: TargetedUnignore::Failed { error, .. },
                ..
            }),
        ) => {
            assert!(
                error.to_string().contains("transport down"),
                "failed error; {marker}"
            );
        }
        (expected, actual) => panic!("expected {expected:?}, got {actual:?}; {marker}"),
    }
    check_unignore_project(fixture, name, store, with_project, project, marker);
}

#[test]
fn unignore_attempts_both_halves() {
    let fixture = Fixture::new();
    let name = IgnoredName::parse("quiet.example").unwrap();
    let mut cases = vec![
        UnignoreCase::Unavailable,
        UnignoreCase::NoActive,
        UnignoreCase::Listed("ended"),
    ];
    for state in [
        "running_no_dir",
        "not_responding",
        "running_no_socket",
        "ended_unclean",
    ] {
        cases.push(UnignoreCase::Listed(state));
    }
    for kind in UNIGNORE_ANSWER_KINDS {
        cases.push(UnignoreCase::Answer(kind));
    }
    assert_eq!(cases.len(), 20);
    for case in cases {
        for with_project in [true, false] {
            for store in STORE_CASES {
                let mut marker = format!("{case:?} project {with_project} store {store:?}");
                if case.expected_session() == ExpectedUnignore::CannotConfirm {
                    marker.push_str(" row:unignore-skips-project-after-session-failure");
                }
                run_unignore_case(&fixture, &name, case, with_project, store, &marker);
            }
        }
    }
}

#[test]
fn unignore_project_only_contacts_no_session() {
    let fixture = Fixture::new();
    let name = IgnoredName::parse("quiet.example").unwrap();
    for store in STORE_CASES {
        let view = store_view(&fixture, store, &name);
        let transport = FakeIgnoreTransport::default();
        let mut before_called = false;
        let request = UnignoreRequest {
            project: &fixture.project,
            project_ignores: &view,
            name: &name,
            scope: UnignoreScope::ProjectOnly,
        };
        let report = unignore_with_transport(
            request,
            &mut |_| {
                before_called = true;
                Ok(())
            },
            &transport,
        )
        .unwrap();
        let marker = format!("store {store:?}");
        assert!(
            report.siblings.is_none(),
            "project-only has no siblings; {marker}"
        );
        let UnignoreOutcome::Attempted { session, project } = report.outcome else {
            panic!("expected Attempted; {marker}");
        };
        assert!(
            session.is_none(),
            "project-only contacts no session; {marker}"
        );
        assert!(!before_called, "before must not run; {marker}");
        assert_eq!(transport.calls(), 0, "no socket calls; {marker}");
        check_unignore_project(&fixture, &name, store, true, project, &marker);
    }
}

#[test]
fn an_unclear_unignore_attempts_neither_half() {
    let fixture = Fixture::new();
    let name = IgnoredName::parse("quiet.example").unwrap();
    let unknown = SessionId::parse("cccccccc").unwrap();
    let other_id = SessionId::parse(OTHER_SID).unwrap();
    let sid = SessionId::parse(SID).unwrap();

    let mut two_active = discovery_for("running", None);
    two_active.live.push(snapshot_for(
        OTHER_SID,
        "running",
        vec![host_entry(RID, None)],
    ));
    let mut active_and_unlogged = discovery_for("running", None);
    active_and_unlogged.unresponsive.push(other_id.clone());

    enum ExpectedUnclear {
        Unknown(SessionId),
        Ambiguous(Vec<(SessionId, SessionState)>),
    }
    let patterns: Vec<(&str, Discovery, Option<SessionId>, ExpectedUnclear)> = vec![
        (
            "unknown ID",
            discovery_for("running", None),
            Some(unknown.clone()),
            ExpectedUnclear::Unknown(unknown.clone()),
        ),
        (
            "two active",
            two_active,
            None,
            ExpectedUnclear::Ambiguous(vec![
                (sid.clone(), SessionState::Running),
                (other_id.clone(), SessionState::Running),
            ]),
        ),
        (
            "active plus unlogged not-responding",
            active_and_unlogged,
            None,
            ExpectedUnclear::Ambiguous(vec![
                (sid.clone(), SessionState::Running),
                (other_id.clone(), SessionState::NotResponding),
            ]),
        ),
    ];

    for (label, discovery, wanted, expected_unclear) in patterns {
        let roster = SessionRoster::of(&discovery, 0);
        let view = store_view(&fixture, StoreCase::Removed, &name);
        let bytes_before = std::fs::read(fixture.store_file()).unwrap();
        let transport = FakeIgnoreTransport::default();
        let mut before_called = false;
        let request = UnignoreRequest {
            project: &fixture.project,
            project_ignores: &view,
            name: &name,
            scope: UnignoreScope::Both(UnignoreSessions::Listed {
                dir: Some(&fixture.sessions),
                roster: &roster,
                discovery: &discovery,
                wanted: wanted.as_ref(),
            }),
        };
        let report = unignore_with_transport(
            request,
            &mut |_| {
                before_called = true;
                Ok(())
            },
            &transport,
        )
        .unwrap();
        let marker = label;
        assert!(!before_called, "before not called; {marker}");
        assert_eq!(transport.calls(), 0, "no socket calls; {marker}");
        assert!(report.siblings.is_none(), "no siblings; {marker}");
        match (expected_unclear, report.outcome) {
            (
                ExpectedUnclear::Unknown(expected),
                UnignoreOutcome::Unclear(UnclearTarget::UnknownSession { given }),
            ) => {
                assert_eq!(given, expected, "unknown session; {marker}");
            }
            (
                ExpectedUnclear::Ambiguous(expected),
                UnignoreOutcome::Unclear(UnclearTarget::Ambiguous { active }),
            ) => {
                let actual: Vec<(SessionId, SessionState)> =
                    active.into_iter().map(|s| (s.id, s.state)).collect();
                assert_eq!(actual, expected, "ambiguous active set; {marker}");
            }
            (_, other) => panic!("expected Unclear, got {other:?}; {marker}"),
        }
        assert_eq!(
            std::fs::read(fixture.store_file()).unwrap(),
            bytes_before,
            "store unchanged; {marker}"
        );
    }

    // Failing `before` stops both halves and leaves the store untouched.
    let discovery = discovery_for("running", None);
    let roster = SessionRoster::of(&discovery, 0);
    let view = store_view(&fixture, StoreCase::Removed, &name);
    let bytes_before = std::fs::read(fixture.store_file()).unwrap();
    let transport = FakeIgnoreTransport::default();
    let mut before_calls = 0;
    let request = UnignoreRequest {
        project: &fixture.project,
        project_ignores: &view,
        name: &name,
        scope: UnignoreScope::Both(UnignoreSessions::Listed {
            dir: Some(&fixture.sessions),
            roster: &roster,
            discovery: &discovery,
            wanted: None,
        }),
    };
    let error = unignore_with_transport(
        request,
        &mut |_| {
            before_calls += 1;
            anyhow::bail!("before failed")
        },
        &transport,
    )
    .err()
    .expect("failing before must return an error");
    assert!(error.to_string().contains("before failed"));
    assert_eq!(before_calls, 1);
    assert_eq!(transport.calls(), 0);
    assert_eq!(
        std::fs::read(fixture.store_file()).unwrap(),
        bytes_before,
        "failing before leaves store unchanged"
    );
}
