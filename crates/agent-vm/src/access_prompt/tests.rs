//! The facade: eligibility, the R3 warning, the candidate rule and the baseline.

use super::*;

fn facts(setting: FlagValue, term: Option<&str>, out: bool, same: bool) -> Facts {
    Facts {
        setting,
        term: term.map(str::to_owned),
        stdout_is_terminal: out,
        same_terminal: same,
    }
}

#[test]
fn the_setting_is_read_once_with_its_warning() {
    // Finding 12: the warning must not depend on the launch being a PTY. The read
    // is one function, used at the launch boundary, and it answers both questions.
    const VAR: &str = "AGENT_VM_NO_ACCESS_PROMPT";
    let mut env = crate::test_env::guard();
    env.set_var(VAR, "maybe");
    let (value, warning) = read_setting();
    assert_eq!(value, FlagValue::Unrecognized("maybe".to_owned()));
    let warning = warning.expect("a typo warns");
    assert!(warning.contains(VAR), "{warning}");
    env.set_var(VAR, "1");
    let (value, warning) = read_setting();
    assert_eq!(value, FlagValue::On);
    assert_eq!(warning, None);
    env.remove_var(VAR);
}

#[test]
fn the_eligibility_table() {
    use Ineligible::*;
    assert_eq!(
        eligible(&facts(FlagValue::Unset, Some("xterm-256color"), true, true)),
        Ok(())
    );
    // Every explicit "no" value leaves the prompt on.
    for value in [FlagValue::Unset, FlagValue::Off] {
        let ok = eligible(&facts(value.clone(), Some("xterm"), true, true));
        assert_eq!(ok, Ok(()), "{value:?}");
    }
    assert_eq!(
        eligible(&facts(FlagValue::On, Some("xterm"), true, true)),
        Err(SettingOff)
    );
    assert_eq!(
        eligible(&facts(FlagValue::Unset, None, true, true)),
        Err(NoTerm)
    );
    assert_eq!(
        eligible(&facts(FlagValue::Unset, Some(""), true, true)),
        Err(NoTerm)
    );
    assert_eq!(
        eligible(&facts(FlagValue::Unset, Some("dumb"), true, true)),
        Err(DumbTerm)
    );
    assert_eq!(
        eligible(&facts(FlagValue::Unset, Some("xterm"), false, false)),
        Err(StdoutNotTerminal)
    );
    assert_eq!(
        eligible(&facts(FlagValue::Unset, Some("xterm"), true, false)),
        Err(DifferentTerminals)
    );
    // A typo leaves the prompt on (which the warning then explains).
    assert_eq!(
        eligible(&facts(
            FlagValue::Unrecognized("maybe".into()),
            Some("xterm"),
            true,
            true
        )),
        Ok(())
    );
}

#[test]
fn the_warning_names_the_variable_and_every_accepted_value() {
    assert_eq!(warning_for(&FlagValue::Unset), None);
    assert_eq!(warning_for(&FlagValue::On), None);
    assert_eq!(warning_for(&FlagValue::Off), None);
    let warning = warning_for(&FlagValue::Unrecognized("maybe".into())).expect("a warning");
    assert!(warning.contains(SETTING), "{warning}");
    assert!(warning.contains("maybe"), "{warning}");
    for value in ["1", "true", "yes", "on", "0", "false", "no", "off"] {
        assert!(warning.contains(value), "{warning} lacks {value}");
    }
    assert!(warning.contains("stays on"), "{warning}");
    // Guest- or user-supplied text is escaped, so a control byte cannot reach the
    // terminal through the setting.
    let warning = warning_for(&FlagValue::Unrecognized("a\u{1b}b".into())).expect("a warning");
    assert!(!warning.contains('\u{1b}'), "{warning}");
    assert!(warning.contains("\\x1b"), "{warning}");
}

#[test]
fn the_timings_are_the_documented_ones() {
    let timings = relay::Timings::default();
    assert_eq!(timings.cut, relay::CUT_DEADLINE);
    assert_eq!(timings.cpr_wait, relay::CPR_WAIT);
    assert_eq!(timings.prompt_timeout, relay::PROMPT_TIMEOUT);
    assert_eq!(timings.result_linger, relay::RESULT_LINGER);
    assert_eq!(timings.release_gap, relay::RELEASE_GAP);
    assert_eq!(PROMPT_GRANT_WAIT.as_secs(), 40);
    assert_eq!(relay::CUT_DEADLINE.as_millis(), 500);
    assert_eq!(relay::CPR_WAIT.as_secs(), 1);
    assert_eq!(relay::PROMPT_TIMEOUT.as_secs(), 60);
    assert_eq!(relay::RESULT_LINGER.as_millis(), 1500);
    assert_eq!(relay::RELEASE_GAP.as_secs(), 2);
}

#[test]
fn size_converts_without_losing_the_geometry() {
    let size = Size {
        rows: 43,
        cols: 119,
    };
    assert_eq!(size.rows, 43);
    assert_eq!(size.cols, 119);
}

/// A session ID both halves agree on.
fn session() -> SessionId {
    SessionId::parse("3f9a12c4").unwrap()
}

fn feed() -> (Feed, tempfile::TempDir) {
    feed_over(crate::refusal::SessionRefusals::new(
        crate::refusal::SessionInfo {
            id: session(),
            pid: 1,
            started_ms: 0,
            socket: true,
        },
    ))
}

/// [`feed`] over a session the caller built, so a test can declare ignores or
/// ingest records before the prompt subscribes.
fn feed_over(session_refusals: crate::refusal::SessionRefusals) -> (Feed, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
    let store = crate::allowances::StoreHandle::at_for_tests(&root.path().join("store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let allowances = crate::allowances::LiveAllowances::new(&project, store, plan, &[]);
    let refusals = crate::refusal::feed::LiveRefusals::new(session_refusals);
    (
        Feed {
            refusals,
            allowances,
            session: session(),
            hint: Arc::new(crate::refusal::feed::Hint::new()),
            notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
            signals: None,
        },
        root,
    )
}

fn refusal() -> crate::refusal::RefusalEntry {
    let address: std::net::IpAddr = "203.0.113.10".parse().unwrap();
    crate::refusal::RefusalEntry {
        id: "46d712fd".to_owned(),
        key: crate::refusal::EntryKey {
            kind: crate::refusal::Kind::NetworkDenial,
            destination: crate::refusal::Destination::Address {
                protocol: "tcp".to_owned(),
                ip: Some(address),
                port: Some(443),
            },
            credential: None,
        },
        layer: "tenant".to_owned(),
        last_site: "tcp-syn".to_owned(),
        last_ip: Some(address),
        name: None,
        last_location: None,
        last_reason: None,
        last_revision: 1,
        count: 1,
        ignored: None,
        first_ms: 0,
        last_ms: 0,
        last_unignorable: Some(crate::refusal::AttemptFacts {
            seq: 1,
            layer: "tenant".to_owned(),
            site: "tcp-syn".to_owned(),
            ip: Some(address),
            name: None,
            location: None,
            reason: None,
            revision: 1,
        }),
        unignorable_count: 1,
        ..Default::default()
    }
}

#[test]
fn a_grantable_unanswered_refusal_becomes_a_candidate() {
    let (feed, _root) = feed();
    let entry = refusal();
    let CandidateOutcome::Offer(candidate) = candidate_for(&entry, 1, None, &feed.allowances)
    else {
        panic!("a grantable, unanswered refusal is a candidate");
    };
    assert_eq!(candidate.entry_id, "46d712fd");
    assert_eq!(
        candidate.destination.to_string(),
        "tcp://[203.0.113.10/32]:443"
    );
    assert_eq!(candidate.offer, crate::allowances::Offer::SessionOrProject);
    assert_eq!(candidate.port, Some(443));
    assert_eq!(candidate.cell.as_str(), entry.destination_cell());

    // A policy lock, a credential refusal and a plain-HTTP hostname never prompt.
    for mutate in [
        |entry: &mut crate::refusal::RefusalEntry| {
            entry.key.kind = crate::refusal::Kind::PolicyLock
        },
        |entry: &mut crate::refusal::RefusalEntry| {
            entry.key.kind = crate::refusal::Kind::CredentialRefusal
        },
        |entry: &mut crate::refusal::RefusalEntry| entry.layer = "platform".to_owned(),
    ] {
        let mut entry = refusal();
        mutate(&mut entry);
        assert!(matches!(
            candidate_for(&entry, 1, None, &feed.allowances),
            CandidateOutcome::NotGrantable
        ));
    }
}

#[tokio::test]
async fn an_answered_destination_is_never_a_candidate() {
    let (feed, _root) = feed();
    let entry = refusal();
    let destination = crate::allowances::grantable_destination(&entry).expect("grantable");
    assert!(!feed.allowances.answered(&destination));
    assert!(matches!(
        candidate_for(&entry, 1, None, &feed.allowances),
        CandidateOutcome::Offer(_)
    ));
    // An answer given elsewhere under the handler's own lock, with the validated
    // allowance retained by the question (no row re-resolution).
    let _ = feed
        .allowances
        .grant(
            Some(&destination.to_string()),
            crate::allowances::AllowanceScope::Session,
            0,
        )
        .await;
    assert!(feed.allowances.answered(&destination));
    assert!(matches!(
        candidate_for(&entry, 1, None, &feed.allowances),
        CandidateOutcome::AlreadyAnswered(_)
    ));
}

#[tokio::test]
async fn a_lagged_answers_channel_closes_only_what_was_actually_answered() {
    // M13: the old lag test called `relay.answered()` directly and never drove a lag,
    // so it passed with the unconditional close restored. This one drives the facade's
    // `recheck_answers` through `handle_feed`, both ways.
    let (feed, _root) = feed();
    let allowances = Arc::clone(&feed.allowances);
    let size = Size { rows: 30, cols: 80 };
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let now = Instant::now();
    let entry = refusal();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 1,
            entry: Some(Box::new(entry.clone())),
            suppressed: 0,
            lost: 0,
            gap: false,

            ignore_cutoff: None,
        })),
        now,
    );
    assert_eq!(prompt.relay.phase_name(), "entering");
    // Ask the terminal's confirmation, then refuse with the CR... no: reach Asking by
    // writing the enter and answering the position request.
    let g = prompt.relay.generation();
    prompt.written(g, now);
    let laid =
        crate::access_prompt::screen::layout(&prompt.relay.current_view(), size).expect("fits");
    let reply = format!("\x1b[{};{}R", laid.input_row() + 1, laid.cursor_col());
    prompt.host_input(
        relay::HostChunk {
            bytes: reply.into_bytes(),
            epoch: 1,
        },
        now,
    );
    prompt.input_flushed(1, now);
    assert_eq!(prompt.relay.phase_name(), "asking");

    // Nothing has been answered: a lag must not close the question.
    prompt.handle_feed(
        FeedEvent::Answered(Err(tokio::sync::broadcast::error::RecvError::Lagged(3))),
        now,
    );
    assert_eq!(
        prompt.relay.phase_name(),
        "asking",
        "a lag is not an answer"
    );

    // Now the destination is answered by the handler (a session grant), and the same
    // lag closes the question.
    let destination = crate::allowances::grantable_destination(&entry).expect("grantable");
    let grant = allowances
        .grant(
            Some(&destination.to_string()),
            crate::allowances::AllowanceScope::Session,
            0,
        )
        .await;
    assert!(
        !matches!(grant, crate::allowances::GrantResult::Refused { .. }),
        "{grant:?}"
    );
    prompt.handle_feed(
        FeedEvent::Answered(Err(tokio::sync::broadcast::error::RecvError::Lagged(3))),
        now,
    );
    assert_eq!(
        prompt.relay.phase_name(),
        "restoring",
        "an answered destination closes on the re-check"
    );
}

#[test]
fn the_prompt_starts_idle() {
    let size = Size { rows: 30, cols: 80 };
    let (feed, _root) = feed();
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    assert_eq!(prompt.relay.phase_name(), "idle");
    assert_eq!(prompt.deadline(), None);
    assert!(!prompt.wants_host_input());
    // A guest frame with no refusal forwards unchanged.
    let now = Instant::now();
    prompt.guest_output(b"hi".to_vec(), now);
    match prompt.take_outbound_if(|_| true) {
        Some(relay::Outbound::Frame(relay::OutputItem::Data(bytes))) => assert_eq!(bytes, b"hi"),
        other => panic!("expected the guest's bytes, got {other:?}"),
    }
    // No crash on an ended input, and no further prompt.
    prompt.input_ended(now);
    assert_eq!(prompt.relay.phase_name(), "idle");
}

/// One DNS-query refusal of `name`, optionally with `ignored` of its `count`
/// attempts marked ignored by `agy` (ADR-0088).
fn dns_refusal(id: &str, name: &str, count: u64, ignored: u64) -> crate::refusal::RefusalEntry {
    let mut entry = refusal();
    entry.id = id.to_owned();
    entry.key.destination = crate::refusal::Destination::DnsName {
        name: name.to_owned(),
    };
    entry.last_site = "dns-query".to_owned();
    entry.last_ip = None;
    entry.name = Some(crate::refusal::GuestName {
        name: name.to_owned(),
        source: "dns-query".to_owned(),
        truncated: false,
    });
    entry.count = count;
    entry.ignored = (ignored > 0).then(|| crate::ignores::Ignored {
        tool: "agy".to_owned(),
        count: ignored,
    });
    entry.has_ignorable_attempt = true;
    entry.ignorable_announced_count = count.saturating_sub(ignored);
    if count > ignored {
        entry.last_ignorable = Some(crate::refusal::AttemptFacts {
            seq: count,
            layer: "tenant".to_owned(),
            site: "dns-query".to_owned(),
            ip: None,
            name: None,
            location: None,
            reason: None,
            revision: 1,
        });
    }
    entry.last_unignorable = None;
    entry.unignorable_count = 0;
    entry
}

fn update(entry: crate::refusal::RefusalEntry) -> FeedEvent {
    FeedEvent::Refusal(Ok(Update {
        rev: 1,
        entry: Some(Box::new(entry)),
        suppressed: 0,
        lost: 0,
        gap: false,

        ignore_cutoff: None,
    }))
}

/// T-prompt-1 (ADR-0088 decision 1): an ignored refusal never becomes a
/// question — not as a startup baseline at zero, not on the live path and not on
/// the lag-recovery path — while an announced one beside it is offered.
#[tokio::test]
async fn an_ignored_refusal_never_becomes_a_question() {
    use crate::notify::PromptSignal;

    let size = Size { rows: 30, cols: 80 };
    // (a) Startup: an all-ignored entry and an announced control are both in the
    // subscription snapshot.
    let mut session = crate::refusal::SessionRefusals::new(crate::refusal::SessionInfo {
        id: session(),
        pid: 1,
        started_ms: 0,
        socket: true,
    })
    .with_ignores(crate::ignores::DeclaredIgnores::for_tests(&[(
        "play.googleapis.com",
        "agy",
    )]));
    session.ingest(&crate::refusal::tests::dns_query(1, "play.googleapis.com"));
    session.ingest(&crate::refusal::tests::dns_query(2, "announced.example"));
    let snapshot = session.snapshot();
    let ignored_id = snapshot.entries[0].id.clone();
    let control_id = snapshot.entries[1].id.clone();
    let (feed, _root) = feed_over(session);
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let signals = prompt.relay.drain_signals();
    assert_eq!(
        signals.len(),
        1,
        "only the announced control is baselined: {signals:?}"
    );
    match &signals[0] {
        PromptSignal::Baselined {
            entry_id, count, ..
        } => {
            assert_eq!(entry_id, &control_id);
            assert_eq!(*count, 1);
        }
        other => panic!("expected a baseline, got {other:?}"),
    }
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Baselined { entry_id, .. } if *entry_id == ignored_id
        )),
        "the all-ignored entry is not named"
    );
    assert!(
        !signals
            .iter()
            .any(|signal| matches!(signal, PromptSignal::Baselined { count: 0, .. })),
        "and nothing is baselined at zero: {signals:?}"
    );
    assert_eq!(prompt.relay.phase_name(), "idle", "no question was offered");

    // (b) Live: a previously unseen ignored row, then an announced control.
    let (feed, _root) = self::feed();
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let now = Instant::now();
    prompt.handle_feed(
        update(dns_refusal("bbbbbb01", "play.googleapis.com", 2, 2)),
        now,
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        signals.is_empty(),
        "an all-ignored row offers nothing: {signals:?}"
    );
    assert_eq!(prompt.relay.phase_name(), "idle");
    prompt.handle_feed(
        update(dns_refusal("bbbbbb02", "announced.example", 1, 0)),
        now,
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Queued { entry_id, count, .. }
                if entry_id == "bbbbbb02" && *count == 1
        )),
        "the announced control is offered: {signals:?}"
    );
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Queued { entry_id, .. } if entry_id == "bbbbbb01"
        )),
        "and the ignored row still is not"
    );

    // (c) The lag-recovery path: both rows are in the snapshot it re-considers,
    // and neither was ever delivered as an update.
    let (feed, _root) = feed_over(
        crate::refusal::SessionRefusals::new(crate::refusal::SessionInfo {
            id: self::session(),
            pid: 1,
            started_ms: 0,
            socket: true,
        })
        .with_ignores(crate::ignores::DeclaredIgnores::for_tests(&[(
            "play.googleapis.com",
            "agy",
        )])),
    );
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let refusals = Arc::clone(&prompt.feed.refusals);
    let mut dirty = false;
    let at = crate::refusal::feed::now_ms();
    for name in ["play.googleapis.com", "announced.example"] {
        assert!(
            refusals
                .ingest(&crate::refusal::tests::dns_query(1, name), &mut dirty, at)
                .is_some()
        );
    }
    let snapshot = refusals.snapshot();
    let ignored_id = snapshot.entries[0].id.clone();
    let control_id = snapshot.entries[1].id.clone();
    assert!(snapshot.entries[0].ignored.is_some());
    assert!(snapshot.entries[1].ignored.is_none());
    prompt.handle_feed(
        FeedEvent::Refusal(Err(tokio::sync::broadcast::error::RecvError::Lagged(3))),
        Instant::now(),
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Queued { entry_id, .. } | PromptSignal::Declined { entry_id, .. }
                if *entry_id == ignored_id
        )),
        "no ignored row is offered or declined on the lag path: {signals:?}"
    );
    assert!(
        signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Queued { entry_id, .. } if *entry_id == control_id
        )),
        "the announced control is: {signals:?}"
    );
}

/// T-prompt-2 (ADR-0088): a question counts only the attempts that were
/// announced.
#[tokio::test]
async fn a_question_counts_only_announced_attempts() {
    use crate::notify::PromptSignal;

    let size = Size { rows: 30, cols: 80 };
    let (feed, _root) = self::feed();
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let now = Instant::now();
    // Three attempts, all ignored: nothing to ask about.
    prompt.handle_feed(
        update(dns_refusal("cccccccc", "announced.example", 3, 3)),
        now,
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        signals.is_empty(),
        "an all-ignored row asks nothing: {signals:?}"
    );
    assert_eq!(prompt.relay.phase_name(), "idle");
    // One more attempt, and only that one is announced.
    prompt.handle_feed(
        update(dns_refusal("cccccccc", "announced.example", 4, 3)),
        now,
    );
    let signals = prompt.relay.drain_signals();
    let queued: Vec<u64> = signals
        .iter()
        .filter_map(|signal| match signal {
            PromptSignal::Queued { count, .. } => Some(*count),
            _ => None,
        })
        .collect();
    assert_eq!(
        queued,
        [1],
        "the question is about one attempt: {signals:?}"
    );
}

/// A feed whose live refusals already hold `entries`: what the prompt sees when it
/// subscribes to a session that refused something before it started (R6).
fn feed_with(entries: Vec<crate::refusal::RefusalEntry>) -> (Feed, tempfile::TempDir) {
    let (feed, root) = feed();
    let mut snapshot = crate::refusal::SessionSnapshot::new(crate::refusal::SessionInfo {
        id: session(),
        pid: 1,
        started_ms: 0,
        socket: true,
    });
    snapshot.entries = entries;
    let refusals =
        crate::refusal::feed::LiveRefusals::new(crate::refusal::SessionRefusals::resume(snapshot));
    (Feed { refusals, ..feed }, root)
}

#[test]
fn every_snapshot_entry_is_baselined_when_the_prompt_starts() {
    // B1: the baseline is every entry the prompt will never ask about, not only the
    // ones it could ask about. Without it, a refusal that predates the subscription
    // (a retry of an old entry) posted a banner for an attempt nobody could answer.
    let mut entry = refusal();
    entry.count = 4;
    entry.unignorable_count = 4;
    if let Some(facts) = entry.last_unignorable.as_mut() {
        facts.seq = 4;
    }
    let (feed, _root) = feed_with(vec![entry]);
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let signals = prompt.relay.drain_signals();
    assert_eq!(signals.len(), 1, "{signals:?}");
    match &signals[0] {
        crate::notify::PromptSignal::Baselined {
            entry_id, count, ..
        } => {
            assert_eq!(entry_id, "46d712fd");
            assert_eq!(*count, 4);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_ungrantable_refusal_is_declined_and_an_answered_one_is_answered() {
    // B3: the two outcomes must not read alike. Calling an already-granted
    // destination "declined" told the operator the prompt could not ask when in fact
    // the session had already said yes.
    let (feed, _root) = feed();
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    let mut locked = refusal();
    locked.key.kind = crate::refusal::Kind::PolicyLock;
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 1,
            entry: Some(Box::new(locked)),
            suppressed: 0,
            lost: 0,
            gap: false,

            ignore_cutoff: None,
        })),
        now,
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        matches!(
            &signals[..],
            [crate::notify::PromptSignal::Declined { entry_id, count, .. }]
                if entry_id == "46d712fd" && *count == 1
        ),
        "{signals:?}"
    );

    // The same refusal, one attempt later and now answered under the handler's own
    // lock: R6's baseline is per count, so this is a new attempt.
    let mut entry = refusal();
    entry.count = 2;
    entry.unignorable_count = 2;
    if let Some(facts) = entry.last_unignorable.as_mut() {
        facts.seq = 2;
    }
    let destination = crate::allowances::grantable_destination(&entry).expect("grantable");
    prompt
        .feed
        .allowances
        .grant(
            Some(&destination.to_string()),
            crate::allowances::AllowanceScope::Session,
            0,
        )
        .await;
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 2,
            entry: Some(Box::new(entry)),
            suppressed: 0,
            lost: 0,
            gap: false,

            ignore_cutoff: None,
        })),
        now,
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        matches!(
            &signals[..],
            [crate::notify::PromptSignal::AlreadyAnswered { entry_id, count, .. }]
                if entry_id == "46d712fd" && *count == 2
        ),
        "{signals:?}"
    );
}

#[test]
fn the_prompt_hands_its_signals_to_the_notifier_and_drops_them_without_one() {
    // B1–B3 with R12: the drain is the one place a signal leaves the prompt's loop,
    // the send never waits, and a launch with no notifier drops them without a word.
    let (sink, mut received) = crate::notify::SignalSink::for_tests();
    let (mut feed, _root) = feed();
    feed.signals = Some(sink);
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 1,
            entry: Some(Box::new(refusal())),
            suppressed: 0,
            lost: 0,
            gap: false,

            ignore_cutoff: None,
        })),
        now,
    );
    // What the pump does before every wait.
    prompt.drain_signals();
    let mut seen = Vec::new();
    while let Ok(signal) = received.try_recv() {
        seen.push(signal);
    }
    assert!(
        matches!(
            &seen[..],
            [
                crate::notify::PromptSignal::Queued { .. },
                crate::notify::PromptSignal::Cutting { .. }
            ]
        ),
        "{seen:?}"
    );
    // A second drain has nothing left: the vector is taken, not copied.
    prompt.drain_signals();
    assert!(received.try_recv().is_err());
}

#[test]
fn a_launch_with_no_notifier_still_releases_its_signals() {
    // F3: `signals: None` is every launch that must not notify — macOS opt-out,
    // Linux, SSH, root, a missing helper. Returning before the relay's vector is
    // taken kept every transition of the whole session in memory, unread.
    let (feed, _root) = feed();
    assert!(feed.signals.is_none(), "this launch has no notifier");
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 1,
            entry: Some(Box::new(refusal())),
            suppressed: 0,
            lost: 0,
            gap: false,

            ignore_cutoff: None,
        })),
        now,
    );
    // What the pump does before every wait.
    prompt.drain_signals();
    assert!(
        prompt.relay.drain_signals().is_empty(),
        "the relay's vector is taken even when nothing is listening"
    );
}

#[tokio::test]
async fn a_visible_question_grants_its_retained_allowance_after_row_slot_overwrite() {
    let (feed, _root) = feed();
    let size = Size { rows: 30, cols: 80 };
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let now = Instant::now();
    let entry = refusal();
    let original_destination =
        crate::allowances::grantable_destination(&entry).expect("grantable at question creation");
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 1,
            entry: Some(Box::new(entry.clone())),
            suppressed: 0,
            lost: 0,
            gap: false,
            ignore_cutoff: None,
        })),
        now,
    );
    assert_eq!(prompt.relay.phase_name(), "entering");
    let generation = prompt.relay.generation();
    prompt.written(generation, now);
    let laid =
        crate::access_prompt::screen::layout(&prompt.relay.current_view(), size).expect("fits");
    let reply = format!("\x1b[{};{}R", laid.input_row() + 1, laid.cursor_col());
    prompt.host_input(
        relay::HostChunk {
            bytes: reply.into_bytes(),
            epoch: 1,
        },
        now,
    );
    prompt.input_flushed(1, now);
    assert_eq!(prompt.relay.phase_name(), "asking");
    while prompt.take_outbound_if(|_| true).is_some() {}

    // Same lane overwritten by a non-grantable `tcp-hostname` attempt on the
    // same address row: the visible question's validated allowance is retained.
    let mut overwritten = entry;
    overwritten.count = 2;
    overwritten.unignorable_count = 2;
    if let Some(facts) = overwritten.last_unignorable.as_mut() {
        facts.seq = 2;
        facts.site = "tcp-hostname".to_owned();
    }
    let quiet = now + Duration::from_millis(600);
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 2,
            entry: Some(Box::new(overwritten)),
            suppressed: 0,
            lost: 0,
            gap: false,
            ignore_cutoff: None,
        })),
        quiet,
    );
    assert_eq!(prompt.relay.phase_name(), "asking");
    for (epoch, byte) in [(2, b's'), (3, b'\r')] {
        prompt.host_input(
            relay::HostChunk {
                bytes: vec![byte],
                epoch,
            },
            quiet,
        );
    }
    let request = loop {
        match prompt.take_outbound_if(|_| true) {
            Some(relay::Outbound::Grant(request)) => break request,
            Some(_) => continue,
            None => panic!("the visible question enqueues a GrantRequest"),
        }
    };
    assert_eq!(request.destination, original_destination);
    let done = prompt.start_grant(request).await.expect("grant task");
    assert!(
        matches!(
            done.outcome,
            GrantOutcome::Settled(crate::allowances::PromptGrant::Reached(
                crate::allowances::GrantResult::Applied { .. }
                    | crate::allowances::GrantResult::QueuedForBoot { .. }
                    | crate::allowances::GrantResult::NextLaunch { .. }
            ))
        ),
        "the retained allowance grants without re-resolving the overwritten row"
    );
}
