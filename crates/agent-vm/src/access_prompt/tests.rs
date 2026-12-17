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
    }
}

#[test]
fn a_grantable_unanswered_refusal_becomes_a_candidate() {
    let (feed, _root) = feed();
    let entry = refusal();
    let CandidateOutcome::Offer(candidate) = candidate_for(&entry, &feed.allowances) else {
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
            candidate_for(&entry, &feed.allowances),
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
        candidate_for(&entry, &feed.allowances),
        CandidateOutcome::Offer(_)
    ));
    // An answer given elsewhere under the handler's own lock.
    let grant = feed
        .allowances
        .grant_unless_answered(
            &feed.refusals,
            &entry.id,
            crate::allowances::AllowanceScope::Session,
            0,
        )
        .await;
    // The refusal is not in the live feed, so the handler cannot resolve it: what
    // this asserts is that an unresolvable ID is reported, not granted.
    assert!(matches!(
        grant,
        crate::allowances::PromptGrant::Reached(crate::allowances::GrantResult::Refused { .. })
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
    entry
}

fn update(entry: crate::refusal::RefusalEntry) -> FeedEvent {
    FeedEvent::Refusal(Ok(Update {
        rev: 1,
        entry: Some(Box::new(entry)),
        suppressed: 0,
        lost: 0,
        gap: false,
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

#[test]
fn the_prompt_installs_the_subscription_snapshot_baseline_in_the_cold_ledger() {
    // #915: the immutable subscription baseline prefix is the raw row count
    // (the admitted ordinal), installed under the live lock at subscription,
    // never extended by later observation.
    let mut entry = refusal();
    entry.count = 4;
    let (feed, _root) = feed_with(vec![entry]);
    let refusals = std::sync::Arc::clone(&feed.refusals);
    let _prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let baseline = refusals.with_session(|session| {
        session
            .cold_ledger(crate::refusal::announcement::Surface::Prompt)
            .baselines
            .get("46d712fd")
            .copied()
    });
    assert_eq!(baseline, Some(crate::refusal::announcement::Ordinal(4)));
}

#[test]
fn the_prompt_records_observed_separately_from_baseline() {
    // #915: observation above the subscription baseline stays debt, never
    // baseline and never discharge. The raw row count is the admitted ordinal.
    let (feed, _root) = feed();
    let refusals = std::sync::Arc::clone(&feed.refusals);
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());

    let baseline_empty = refusals.with_session(|session| {
        session
            .cold_ledger(crate::refusal::announcement::Surface::Prompt)
            .baselines
            .is_empty()
    });
    assert!(
        baseline_empty,
        "an empty subscription snapshot baselines nothing"
    );

    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: 1,
            entry: Some(Box::new(refusal())),
            suppressed: 0,
            lost: 0,
            gap: false,
        })),
        Instant::now(),
    );
    let (baseline, observed) = refusals.with_session(|session| {
        let ledger = session.cold_ledger(crate::refusal::announcement::Surface::Prompt);
        (
            ledger.baselines.get("46d712fd").copied(),
            ledger.observed.get("46d712fd").copied(),
        )
    });
    assert_eq!(baseline, None, "consider never extends the baseline");
    assert_eq!(observed, Some(crate::refusal::announcement::Ordinal(1)));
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

// ---------------------------------------------------------------------------
// #915: exact presentation, offer authority, first-frame gate and the
// cold prompt-state mirror.
// ---------------------------------------------------------------------------

/// A `PresentedRow` with the given offer-authority sides, over the shared
/// grantable `refusal` fixture (an `Address` row), so a test pins exactly one
/// of the two mismatch directions.
fn presented_row(
    witness: Option<crate::egress_policy::Allowance>,
    raw: Option<crate::egress_policy::Allowance>,
    actionable: Option<crate::egress_policy::Allowance>,
) -> crate::refusal::announcement::PresentedRow {
    use crate::refusal::announcement as ann;
    let mut row = refusal();
    row.count = 3;
    ann::PresentedRow {
        row,
        witness: ann::AttemptEvidence {
            name: Some(crate::refusal::GuestName {
                name: "a.example".to_owned(),
                source: "sni".to_owned(),
                truncated: false,
            }),
            site: "tls-sni".to_owned(),
            ip: Some("198.51.100.7".parse().unwrap()),
            observed_ms: 1,
            policy_revision: 2,
        },
        witness_ordinal: ann::Ordinal(3),
        first_ordinal: ann::Ordinal(1),
        raw_ordinal: ann::Ordinal(3),
        lanes: ann::LaneSet::default(),
        authority: ann::OfferAuthority {
            witness,
            raw,
            actionable,
        },
        complete: ann::Completeness::Complete,
    }
}

fn coverage_one() -> crate::refusal::announcement::LaneSet {
    use crate::refusal::announcement as ann;
    let mut lanes = ann::LaneSet::default();
    lanes.other.union_interval(ann::Ordinal(1), ann::Ordinal(1));
    lanes
}

#[test]
fn the_exact_presentation_reaches_candidate_for() {
    use crate::refusal::announcement::ViewGen;
    let (feed, _root) = feed();
    let destination = crate::allowances::grantable_destination(&refusal()).expect("grantable");
    let presented = presented_row(
        Some(destination.clone()),
        Some(destination.clone()),
        Some(destination.clone()),
    );
    let coverage = coverage_one();
    let CandidateOutcome::Offer(candidate) =
        candidate_for_presented(&presented, ViewGen(7), coverage.clone(), &feed.allowances)
    else {
        panic!("an agreed presentation is a candidate");
    };
    assert_eq!(candidate.count, 3, "the selected count, not a running max");
    assert_eq!(candidate.cell.as_str(), presented.row.destination_cell());
    assert_eq!(candidate.destination, destination);
    let projection = candidate.projection.expect("the projection rides along");
    assert_eq!(projection.view_gen, ViewGen(7));
    assert_eq!(projection.coverage, coverage);
    assert_eq!(projection.witness, Some(destination));
}

#[test]
fn offer_authority_mismatches_decline_in_both_directions() {
    let (feed, _root) = feed();
    let destination = crate::allowances::grantable_destination(&refusal()).expect("grantable");

    // Forward: witness grantable, raw rejects -> capped/declined.
    let forward = presented_row(Some(destination.clone()), None, None);
    assert!(matches!(
        candidate_for_presented(
            &forward,
            crate::refusal::announcement::ViewGen(0),
            coverage_one(),
            &feed.allowances,
        ),
        CandidateOutcome::NotGrantable
    ));

    // Reverse: raw grantable, witness does not survive -> capped/declined.
    let reverse = presented_row(None, Some(destination), None);
    assert!(matches!(
        candidate_for_presented(
            &reverse,
            crate::refusal::announcement::ViewGen(0),
            coverage_one(),
            &feed.allowances,
        ),
        CandidateOutcome::NotGrantable
    ));
}

#[test]
fn the_first_frame_gate_commits_and_releases_by_raw_agreement() {
    use crate::refusal::announcement::{FrameGen, FrameTag, OpGen, Ordinal, StageOutcome, Surface};

    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let mut dirty = false;
    refusals.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        crate::refusal::feed::now_ms(),
    );
    let id = refusals.snapshot().entries[0].id.clone();
    let destination = crate::allowances::grantable_destination(&refusals.snapshot().entries[0])
        .expect("grantable");
    refusals.with_live(|session| session.activate_projection());

    let op = OpGen(1);
    let fg = FrameGen(1);
    let coverage = coverage_one();
    refusals.with_live(|session| {
        let book = session.book_mut().expect("projection active");
        assert!(matches!(
            book.stage(Surface::Prompt, &id, op, &coverage, FrameTag::Reserved(fg)),
            StageOutcome::Staged
        ));
    });

    let owner = Owner::new(&feed);
    // Agreement runs frame_written (Reserved -> Visible).
    assert!(owner.first_frame(&id, op, fg, Some(&destination)));
    refusals.with_live(|session| {
        let book = session.book_mut().expect("projection active");
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(crate::refusal::announcement::AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
    });

    // A mismatched witness releases the reservation.
    let other = crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:8443")
        .expect("a distinct allowance");
    refusals.with_live(|session| {
        let book = session.book_mut().expect("projection active");
        assert!(matches!(
            book.stage(Surface::Prompt, &id, op, &coverage, FrameTag::Reserved(fg)),
            StageOutcome::NotOwed
        ));
    });
    // Re-stage a fresh reservation to exercise the reject branch.
    refusals.with_live(|session| {
        let book = session.book_mut().expect("projection active");
        book.states.insert(
            (Surface::Prompt, id.clone(), Ordinal(1)),
            crate::refusal::announcement::AttemptState::Staged {
                op,
                frame: FrameTag::Reserved(fg),
            },
        );
    });
    assert!(!owner.first_frame(&id, op, fg, Some(&other)));
    refusals.with_live(|session| {
        let book = session.book_mut().expect("projection active");
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(crate::refusal::announcement::AttemptState::Owed { .. })
        ));
    });
}

#[test]
fn the_answer_commit_ignores_raw_drift_after_handoff() {
    use crate::refusal::announcement::{
        AnswerCommitOutcome, FrameGen, FrameTag, OpGen, Ordinal, Surface,
    };

    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let mut dirty = false;
    refusals.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        crate::refusal::feed::now_ms(),
    );
    let id = refusals.snapshot().entries[0].id.clone();
    let destination = crate::allowances::grantable_destination(&refusals.snapshot().entries[0])
        .expect("grantable");
    refusals.with_live(|session| session.activate_projection());

    let op = OpGen(1);
    let fg = FrameGen(1);
    let coverage = coverage_one();
    let owner = Owner::new(&feed);
    // Hand the frame off (Visible) before the raw drift.
    refusals.with_live(|session| {
        let book = session.book_mut().expect("projection active");
        book.stage(Surface::Prompt, &id, op, &coverage, FrameTag::Reserved(fg));
    });
    assert!(owner.first_frame(&id, op, fg, Some(&destination)));

    // Drift the raw row: the same key now speaks plain HTTP, so a raw recheck
    // would refuse. The answer commit must not recheck raw.
    refusals.ingest(
        &crate::refusal::tests::refusal(
            2,
            microsandbox::logs::RefusalSite::HttpAuthority,
            microsandbox::logs::RefusalLayer::Tenant,
            microsandbox_types::Protocol::Tcp,
            "198.51.100.7",
            Some(443),
            Some("a.example"),
            microsandbox::logs::NameSource::HttpHost,
            2,
        ),
        &mut dirty,
        crate::refusal::feed::now_ms(),
    );

    let outcome = owner.commit_answer(
        &id,
        op,
        &coverage,
        crate::allowances::AllowanceScope::Session,
        crate::refusal::announcement::AnswerKind::CountScoped,
        &[destination],
    );
    assert_eq!(
        outcome,
        AnswerCommitOutcome::Committed,
        "no raw recheck at answer commit"
    );
    refusals.with_live(|session| {
        let book = session.book_mut().expect("projection active");
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(crate::refusal::announcement::AttemptState::Answered { .. })
        ));
    });
}

#[test]
fn a_drifted_raw_row_rejects_the_first_frame_without_a_question() {
    use crate::notify::PromptSignal;

    let size = Size { rows: 30, cols: 80 };
    let (feed, _root) = feed();
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let refusals = Arc::clone(&prompt.feed.refusals);
    let mut dirty = false;
    refusals.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        crate::refusal::feed::now_ms(),
    );
    let id = refusals.snapshot().entries[0].id.clone();
    refusals.with_live(|session| {
        session.derive_fixed_presentation(
            crate::refusal::announcement::Surface::Prompt,
            &id,
            std::time::Instant::now(),
            std::time::Duration::from_secs(1),
        );
        session.activate_projection();
    });

    let now = Instant::now();
    let entry = refusals.snapshot().entries[0].clone();
    prompt.handle_feed(update(entry), now);
    assert_eq!(prompt.relay.phase_name(), "entering");

    // Drift the raw row after the question was reserved.
    refusals.ingest(
        &crate::refusal::tests::refusal(
            2,
            microsandbox::logs::RefusalSite::HttpAuthority,
            microsandbox::logs::RefusalLayer::Tenant,
            microsandbox_types::Protocol::Tcp,
            "198.51.100.7",
            Some(443),
            Some("a.example"),
            microsandbox::logs::NameSource::HttpHost,
            2,
        ),
        &mut dirty,
        crate::refusal::feed::now_ms(),
    );

    let g = prompt.relay.generation();
    prompt.written(g, now);
    let signals = prompt.relay.drain_signals();
    assert!(
        signals
            .iter()
            .any(|signal| matches!(signal, PromptSignal::Declined { .. })),
        "the gate rejects with a Declined signal: {signals:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|signal| matches!(signal, PromptSignal::Shown { .. })),
        "the question never became visible: {signals:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|signal| matches!(signal, PromptSignal::Answered { .. })),
        "no answer signal: {signals:?}"
    );
    assert_eq!(
        prompt.relay.phase_name(),
        "restoring",
        "withdrawn, not asked"
    );
}

#[test]
fn the_prompt_records_the_shown_and_waiting_questions() {
    use crate::refusal::announcement::{ColdQuestionState, Surface};

    let size = Size { rows: 30, cols: 80 };
    let (feed, _root) = feed();
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let refusals = Arc::clone(&prompt.feed.refusals);
    let mut dirty = false;
    let at = crate::refusal::feed::now_ms();
    refusals.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        at,
    );
    refusals.ingest(
        &crate::refusal::tests::sni(2, "b.example", 443),
        &mut dirty,
        at,
    );
    let entries: Vec<_> = refusals.snapshot().entries.clone();
    refusals.with_live(|session| {
        for entry in &entries {
            session.derive_fixed_presentation(
                Surface::Prompt,
                &entry.id,
                std::time::Instant::now(),
                std::time::Duration::from_secs(1),
            );
        }
        session.activate_projection();
    });

    let now = Instant::now();
    for entry in entries {
        prompt.handle_feed(update(entry), now);
    }

    let questions = refusals.with_live(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .prompt
            .as_ref()
            .expect("the prompt ledger exists")
            .questions
            .clone()
    });
    assert_eq!(questions.len(), 2, "shown + waiting: {questions:?}");
    assert!(
        questions
            .iter()
            .any(|q| q.state == ColdQuestionState::Visible
                || matches!(q.state, ColdQuestionState::Reserved(_)))
    );
    assert!(
        questions
            .iter()
            .any(|q| q.state == ColdQuestionState::Queued)
    );
}

// ---------------------------------------------------------------------------
// #915 epilogue abandon and Cut-before-enter wiring
// ---------------------------------------------------------------------------

fn gated_feed() -> (
    Feed,
    tempfile::TempDir,
    Arc<crate::refusal::announcement::HintGate>,
    Arc<crate::refusal::feed::Hint>,
    Arc<crate::refusal::feed::Hint>,
) {
    let root = tempfile::tempdir().unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
    let store = crate::allowances::StoreHandle::at_for_tests(&root.path().join("store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let allowances = crate::allowances::LiveAllowances::new(&project, store, plan, &[]);
    let refusals = crate::refusal::feed::LiveRefusals::new(crate::refusal::SessionRefusals::new(
        crate::refusal::SessionInfo {
            id: session(),
            pid: 1,
            started_ms: 0,
            socket: true,
        },
    ));
    let gate = refusals.hint_gate();
    let hint = Arc::new(crate::refusal::feed::Hint::new_with_gate(Arc::clone(&gate)));
    let off = Arc::new(crate::refusal::feed::Hint::notifications_off());
    (
        Feed {
            refusals,
            allowances,
            session: session(),
            hint: Arc::clone(&hint),
            notifications_off: Arc::clone(&off),
            signals: None,
        },
        root,
        gate,
        hint,
        off,
    )
}

fn gate_ticket(
    gate: &crate::refusal::announcement::HintGate,
    destination: &str,
    row: &str,
    active: bool,
) -> crate::refusal::announcement::HintTicket {
    use crate::refusal::announcement::{
        Epoch, HintAttempt, HintSource, HintTarget, Ordinal, PubSeq, Revision,
    };
    gate.with(|g| {
        g.note_announced(
            HintAttempt {
                target: HintTarget {
                    row_id: Some(row.to_owned()),
                    row_ordinal: Some(Ordinal(1)),
                    destination_text: Some(destination.to_owned()),
                    canonical: None,
                    evidence: None,
                    eligibility: true,
                    source: HintSource::Admitted,
                },
                covered_through: Ordinal(1),
            },
            active,
            0,
            Epoch(0),
            Revision(1),
            PubSeq(1),
        )
    })
}

#[test]
fn abandon_validates_the_typed_pending_hint_and_returns_it_exactly_once() {
    let size = Size { rows: 30, cols: 80 };
    let (feed, _root, gate, hint, off) = gated_feed();
    let mut prompt = Prompt::start_with_routes(feed, size, relay::Timings::default());
    let now = Instant::now();
    let ticket = gate_ticket(&gate, "a.example", "row-a", false);
    hint.fire_ticket(ticket);
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 1,
        },
        now,
    );
    off.fire(None);
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::NotificationsOff,
            generation: 1,
        },
        now,
    );
    let owed = prompt.abandon();
    assert_eq!(
        owed,
        vec![
            crate::refusal::feed::hint_line(Some("a.example")),
            crate::notify::NOTIFICATIONS_OFF.to_owned(),
        ],
        "each still-owed typed line exactly once"
    );
    assert!(
        prompt.abandon().is_empty(),
        "the routes are detached; nothing repeats"
    );
}

#[test]
fn abandon_uses_the_replacement_ticket_and_claim_is_terminal() {
    let size = Size { rows: 30, cols: 80 };
    let (feed, _root, gate, hint, off) = gated_feed();
    let mut prompt = Prompt::start_with_routes(feed, size, relay::Timings::default());
    let now = Instant::now();
    let a = gate_ticket(&gate, "a.example", "row-a", true);
    let _b = gate_ticket(&gate, "b.example", "row-b", true);
    hint.fire_ticket(a);
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 1,
        },
        now,
    );
    // Cut A before its bytes committed: B is armed with no further ingest.
    gate.with(|g| g.cut_matching(|ticket| ticket.target.row_id.as_deref() == Some("row-a")));
    // A stale A fire/permit writes nothing and does not change the owed line.
    hint.fire_ticket(gate_ticket(&gate, "a.example", "row-a", true));
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 2,
        },
        now,
    );
    off.fire(None);
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::NotificationsOff,
            generation: 1,
        },
        now,
    );
    // Claim the refusal line as a question would: terminal for the refusal only.
    prompt
        .relay
        .hint_route(relay::HintKind::Refusal)
        .expect("route")
        .claim();
    let owed = prompt.abandon();
    assert_eq!(
        owed,
        vec![crate::notify::NOTIFICATIONS_OFF.to_owned()],
        "a claimed refusal line is terminal; notifications-off stays independent"
    );
    assert_eq!(
        gate.armed_generation(),
        None,
        "claiming also marks the shared fence terminal"
    );

    // A separate replacement-only abandonment names B, never A.
    let (feed, _root, gate, hint, _off) = gated_feed();
    let mut prompt = Prompt::start_with_routes(feed, size, relay::Timings::default());
    let a = gate_ticket(&gate, "a.example", "row-a", true);
    let _b = gate_ticket(&gate, "b.example", "row-b", true);
    hint.fire_ticket(a);
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 1,
        },
        now,
    );
    gate.with(|g| g.cut_matching(|ticket| ticket.target.row_id.as_deref() == Some("row-a")));
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 2,
        },
        now,
    );
    assert_eq!(
        prompt.abandon(),
        vec![crate::refusal::feed::hint_line(Some("b.example"))]
    );
}

#[test]
fn a_cut_before_the_unsent_enter_returns_the_typed_outcome_to_the_loop() {
    use crate::refusal::announcement::Surface;

    let size = Size { rows: 30, cols: 80 };
    let root = tempfile::tempdir().unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
    let store = crate::allowances::StoreHandle::at_for_tests(&root.path().join("store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let allowances = crate::allowances::LiveAllowances::new(&project, store, plan, &[]);
    let refusals = crate::refusal::feed::LiveRefusals::new(crate::refusal::SessionRefusals::new(
        crate::refusal::SessionInfo {
            id: session(),
            pid: 1,
            started_ms: 0,
            socket: true,
        },
    ));
    let feed = Feed {
        refusals: Arc::clone(&refusals),
        allowances,
        session: session(),
        hint: Arc::new(crate::refusal::feed::Hint::new()),
        notifications_off: Arc::new(crate::refusal::feed::Hint::notifications_off()),
        signals: None,
    };
    // Subscribe before ingest so the admission is a new refusal, not baseline.
    let mut prompt = Prompt::start(feed, size, relay::Timings::default());
    let now = Instant::now();
    // Leave the tracker mid-sequence so the question starts in Cutting, not an
    // immediate Enter at a safe boundary.
    prompt.guest_output(b"\x1b[".to_vec(), now);
    let mut dirty = false;
    refusals.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        crate::refusal::feed::now_ms(),
    );
    let entry = refusals.snapshot().entries[0].clone();
    let id = entry.id.clone();
    refusals.with_live(|session| {
        session.activate_projection();
        session.derive_fixed_presentation(
            Surface::Prompt,
            &id,
            std::time::Instant::now(),
            crate::notify::coalesce::CUT_BACKSTOP,
        );
    });
    prompt.handle_feed(update(entry), now);
    assert_eq!(prompt.relay.phase_name(), "cutting");
    let g = prompt.relay.generation();
    // Cut the question's covered attempt while the Enter frame is still unsent.
    let canonical = match crate::egress_policy::Allowance::parse("a.example").expect("hostname") {
        crate::egress_policy::Allowance::Hostname(hostname) => hostname.into_request_parts().0,
        crate::egress_policy::Allowance::Address(_) => panic!("expected hostname"),
    };
    refusals.cut(Surface::Prompt, &canonical);
    prompt.handle_deadline(now + relay::CUT_DEADLINE + Duration::from_secs(1));
    assert_eq!(
        prompt.take_cancelled_before_enter(),
        Some(relay::CancelledBeforeEnter(g)),
        "the cut-cancelled unsent Enter is returned as a typed outcome"
    );
    assert_eq!(prompt.relay.phase_name(), "idle");
    assert!(
        !prompt.relay.at_safe_boundary_for_test(),
        "the pre-cut VT state is restored"
    );
    let mut out = Vec::new();
    while let Some(item) = prompt.take_outbound_if(|_| true) {
        out.push(item);
    }
    assert!(
        !out.iter().any(|item| matches!(
            item,
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. } | relay::Step::Leave,
                ..
            })
        )),
        "no Enter or Leave is queued for the cancelled question: {out:?}"
    );
}
const B5_TRANSCRIPT: &[u8] = b"guest-before\r\n\x1b[?1049h\x1b[?1003l\x1b[?1002l\x1b[?1001l\x1b[?1000l\x1b[?9l\x1b[?2004l\x1b[?6l\x1b[>0u\x1b[0m\x1b(B\x0f\x1b[H\x1b[2J\x1b[1H\x1b[2Kagent-vm: the sandbox refused a network request from the guest\x1b[2H\x1b[2K\x1b[3H\x1b[2K  tcp retry.example:443 (SNI, guest-supplied) \xc2\xb7 last IP 203.0.113.10\x1b[4H\x1b[2K  Refused 1 time(s), session 3f9a12c4.\x1b[5H\x1b[2K\x1b[6H\x1b[2KHow should this request be treated?\x1b[7H\x1b[2KType one of the below letters and press enter:\x1b[8H\x1b[2K_\x1b[9H\x1b[2K\x1b[10H\x1b[2K  p project  allow for this project from the next launch (this launch does not\x1b[11H\x1b[2K             intercept port 443)\x1b[12H\x1b[2K  d deny     keep refusing (also Enter or Esc)\x1b[13H\x1b[2K  n never    keep refusing, and stop asking about it in this session\x1b[14H\x1b[2K\x1b[15H\x1b[2KThe request has already failed; retry it after allowing.\x1b[16H\x1b[2Krefuses in 60 s if unanswered\x1b[8;1H\x1b[6n\x1b[1H\x1b[2Kagent-vm: the sandbox refused a network request from the guest\x1b[2H\x1b[2K\x1b[3H\x1b[2K  tcp retry.example:443 (SNI, guest-supplied) \xc2\xb7 last IP 203.0.113.10\x1b[4H\x1b[2K  Refused 2 time(s), session 3f9a12c4.\x1b[5H\x1b[2K\x1b[6H\x1b[2KHow should this request be treated?\x1b[7H\x1b[2KType one of the below letters and press enter:\x1b[8H\x1b[2K_\x1b[9H\x1b[2K\x1b[10H\x1b[2K  p project  allow for this project from the next launch (this launch does not\x1b[11H\x1b[2K             intercept port 443)\x1b[12H\x1b[2K  d deny     keep refusing (also Enter or Esc)\x1b[13H\x1b[2K  n never    keep refusing, and stop asking about it in this session\x1b[14H\x1b[2K\x1b[15H\x1b[2KThe request has already failed; retry it after allowing.\x1b[16H\x1b[2Krefuses in 60 s if unanswered\x1b[17H\x1b[2K\x1b[18H\x1b[2K\x1b[19H\x1b[2K\x1b[20H\x1b[2K\x1b[21H\x1b[2K\x1b[22H\x1b[2K\x1b[23H\x1b[2K\x1b[24H\x1b[2K\x1b[25H\x1b[2K\x1b[26H\x1b[2K\x1b[27H\x1b[2K\x1b[28H\x1b[2K\x1b[29H\x1b[2K\x1b[30H\x1b[2K\x1b[8;1H\x1b[1H\x1b[2Kagent-vm: the sandbox refused a network request from the guest\x1b[2H\x1b[2K\x1b[3H\x1b[2K  tcp retry.example:443 (SNI, guest-supplied) \xc2\xb7 last IP 203.0.113.10\x1b[4H\x1b[2K  Refused 2 time(s), session 3f9a12c4.\x1b[5H\x1b[2K\x1b[6H\x1b[2KHow should this request be treated?\x1b[7H\x1b[2KType one of the below letters and press enter:\x1b[8H\x1b[2Kp_\x1b[9H\x1b[2K  allowing...\x1b[10H\x1b[2K  p project  allow for this project from the next launch (this launch does not\x1b[11H\x1b[2K             intercept port 443)\x1b[12H\x1b[2K  d deny     keep refusing (also Enter or Esc)\x1b[13H\x1b[2K  n never    keep refusing, and stop asking about it in this session\x1b[14H\x1b[2K\x1b[15H\x1b[2KThe request has already failed; retry it after allowing.\x1b[16H\x1b[2Krefuses in 60 s if unanswered\x1b[17H\x1b[2K\x1b[18H\x1b[2K\x1b[19H\x1b[2K\x1b[20H\x1b[2K\x1b[21H\x1b[2K\x1b[22H\x1b[2K\x1b[23H\x1b[2K\x1b[24H\x1b[2K\x1b[25H\x1b[2K\x1b[26H\x1b[2K\x1b[27H\x1b[2K\x1b[28H\x1b[2K\x1b[29H\x1b[2K\x1b[30H\x1b[2K\x1b[8;2H\x1b[1H\x1b[2K  recorded tcp://retry.example:443 for this project (2025-10-09 08:53Z);\x1b[2H\x1b[2K  TLS-intercepted ports are fixed at launch, so this allowance applies at the\x1b[3H\x1b[2K  next launch\x1b[4H\x1b[2K  Retry the request now.\x1b[5H\x1b[2K  Undo: agent-vm access revoke tcp://retry.example:443 --project\x1b[6H\x1b[2K\x1b[7H\x1b[2K\x1b[8H\x1b[2K\x1b[9H\x1b[2K\x1b[10H\x1b[2K\x1b[11H\x1b[2K\x1b[12H\x1b[2K\x1b[13H\x1b[2K\x1b[14H\x1b[2K\x1b[15H\x1b[2K\x1b[16H\x1b[2K\x1b[17H\x1b[2K\x1b[18H\x1b[2K\x1b[19H\x1b[2K\x1b[20H\x1b[2K\x1b[21H\x1b[2K\x1b[22H\x1b[2K\x1b[23H\x1b[2K\x1b[24H\x1b[2K\x1b[25H\x1b[2K\x1b[26H\x1b[2K\x1b[27H\x1b[2K\x1b[28H\x1b[2K\x1b[29H\x1b[2K\x1b[30H\x1b[2K\x1b[30;3H\x1b[0m\x1b[H\x1b[2J\x1b[<u\x1b[?1049lguest-after\r\n";

fn pty_transcript_item(item: relay::OutputItem, out: &mut Vec<u8>) {
    match item {
        relay::OutputItem::Data(bytes) => out.extend_from_slice(&bytes),
        relay::OutputItem::Takeover { bytes, .. } => out.extend_from_slice(&bytes),
        _ => {}
    }
}

fn drain_prompt_bytes(prompt: &mut Prompt) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let relay::Outbound::Frame(item) = outbound {
            pty_transcript_item(item, &mut out);
        }
    }
    out
}

fn host_retry_entry(count: u64, last_ip: &str, last_ms: i64) -> crate::refusal::RefusalEntry {
    crate::refusal::RefusalEntry {
        id: "46d712fd".to_owned(),
        key: crate::refusal::EntryKey {
            kind: crate::refusal::Kind::NetworkDenial,
            destination: crate::refusal::Destination::Host {
                protocol: "tcp".to_owned(),
                name: "retry.example".to_owned(),
                port: Some(443),
            },
            credential: None,
        },
        layer: "tenant".to_owned(),
        last_site: "tls-sni".to_owned(),
        last_ip: Some(last_ip.parse().expect("an ip")),
        name: Some(crate::refusal::GuestName {
            name: "retry.example".to_owned(),
            source: "sni".to_owned(),
            truncated: false,
        }),
        last_location: None,
        last_reason: None,
        last_revision: count,
        count,
        ignored: None,
        first_ms: 0,
        last_ms,
    }
}

/// B5/A1: the uncut no-ignore PTY transcript through the Prompt facade stays
/// byte-identical: guest bytes, Enter frame, retry with different evidence
/// (count 2 + new IP), answer redraw, result redraw, Leave and trailing guest
/// output.
#[tokio::test]
async fn uncut_pty_transcript_bytes() {
    let size = Size { rows: 30, cols: 80 };
    let (feed, _root) = feed();
    let mut prompt = Prompt::start_with_routes(feed, size, relay::Timings::default());
    let now = Instant::now();
    let mut transcript = Vec::new();

    prompt.guest_output(b"guest-before\r\n".to_vec(), now);
    transcript.extend(drain_prompt_bytes(&mut prompt));

    prompt.handle_feed(update(host_retry_entry(1, "203.0.113.10", 1_000)), now);
    transcript.extend(drain_prompt_bytes(&mut prompt));
    let g = prompt.generation();
    prompt.written(g, now);
    let laid = crate::access_prompt::screen::layout(&prompt.relay.current_view(), size)
        .expect("the question fits");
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

    prompt.handle_feed(update(host_retry_entry(2, "203.0.113.20", 2_000)), now);
    transcript.extend(drain_prompt_bytes(&mut prompt));

    let quiet = now + relay::SETTLE_MS + Duration::from_millis(1);
    prompt.host_input(
        relay::HostChunk {
            bytes: b"p".to_vec(),
            epoch: 2,
        },
        quiet,
    );
    prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        quiet,
    );
    transcript.extend(drain_prompt_bytes(&mut prompt));
    prompt.granted(
        GrantDone {
            generation: g,
            outcome: GrantOutcome::Settled(crate::allowances::PromptGrant::Reached(
                crate::allowances::GrantResult::NextLaunch {
                    destination: "tcp://retry.example:443".to_owned(),
                    recorded_ms: 1_760_000_000_000,
                    reason: crate::allowances::NextLaunchReason::InterceptedPortsFixedAtLaunch,
                },
            )),
        },
        quiet,
    );
    transcript.extend(drain_prompt_bytes(&mut prompt));
    prompt.handle_deadline(quiet + relay::RESULT_LINGER + Duration::from_millis(1));
    transcript.extend(drain_prompt_bytes(&mut prompt));
    prompt.written(g, quiet + relay::RESULT_LINGER + Duration::from_millis(2));
    prompt.guest_output(b"guest-after\r\n".to_vec(), quiet);
    transcript.extend(drain_prompt_bytes(&mut prompt));

    let text = String::from_utf8_lossy(&transcript);
    assert!(
        text.contains("Refused 2 time(s)"),
        "the retry redraw is present: {text:?}"
    );
    assert!(
        text.contains("recorded tcp://retry.example:443"),
        "the answer result is present: {text:?}"
    );
    assert!(
        text.contains("Undo: agent-vm access revoke"),
        "the result redraw is present: {text:?}"
    );
    assert!(
        text.contains("guest-after"),
        "trailing guest output is present: {text:?}"
    );
    let _ = crate::test_fixtures::capture_bytes("B5/transcript.bin", &transcript);
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(
            transcript, B5_TRANSCRIPT,
            "uncut PTY transcript bytes differ"
        );
    }
}

/// T6: a stale/replaced ticket cannot escape through the drain tail or the
/// detach epilogue; only the current replacement generation is drained/owed and
/// once delivered or claimed nothing repeats.
#[test]
fn hint_ticket_cannot_escape_drain_or_detach() {
    let size = Size { rows: 30, cols: 80 };
    let (feed, _root, gate, hint, _off) = gated_feed();
    let mut prompt = Prompt::start_with_routes(feed, size, relay::Timings::default());
    let now = Instant::now();
    let a = gate_ticket(&gate, "a.example", "row-a", true);
    let _b = gate_ticket(&gate, "b.example", "row-b", true);
    hint.fire_ticket(a.clone());
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 1,
        },
        now,
    );
    // A's frame is queued; cut A so B replaces it with no further ingest.
    gate.with(|g| g.cut_matching(|ticket| ticket.target.row_id.as_deref() == Some("row-a")));
    assert_eq!(gate.armed_generation(), Some(2));
    // Stale A fire cannot queue or replace anything.
    hint.fire_ticket(a);
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 2,
        },
        now,
    );
    // Drain tail carries only generation 2; stale generation 1 never escapes.
    let tail = prompt.finish(now);
    let hint_frames: Vec<(relay::HintKind, u64)> = tail
        .iter()
        .filter_map(|item| match item {
            relay::OutputItem::Hint { kind, generation } => Some((*kind, *generation)),
            _ => None,
        })
        .collect();
    assert_eq!(
        hint_frames,
        vec![(relay::HintKind::Refusal, 2)],
        "only B's replacement generation reaches the drain tail"
    );
    // Detach returns only B's typed line, exactly once.
    assert_eq!(
        prompt.abandon(),
        vec![crate::refusal::feed::hint_line(Some("b.example"))]
    );
    assert!(prompt.abandon().is_empty(), "delivered/detached once only");

    // Delivered leg: the writer handoff commits B; stale A's permit still fails
    // and a delivered route is never owed again by detach.
    let (feed, _root, gate, hint, _off) = gated_feed();
    let mut prompt = Prompt::start_with_routes(feed, size, relay::Timings::default());
    let a = gate_ticket(&gate, "a.example", "row-a", true);
    let _b = gate_ticket(&gate, "b.example", "row-b", true);
    hint.fire_ticket(a.clone());
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 1,
        },
        now,
    );
    gate.with(|g| g.cut_matching(|ticket| ticket.target.row_id.as_deref() == Some("row-a")));
    prompt.handle_feed(
        FeedEvent::Hint {
            kind: relay::HintKind::Refusal,
            generation: 2,
        },
        now,
    );
    let route = prompt
        .relay
        .take_hint(relay::HintKind::Refusal)
        .expect("route");
    assert!(route.take_generation(1).is_none());
    assert_eq!(route.take_generation(2), Some(2));
    assert!(route.line().contains("b.example"));
    assert!(!route.line().contains("a.example"));
    assert!(prompt.abandon().is_empty());
    assert!(prompt.finish(now).iter().all(|item| !matches!(
        item,
        relay::OutputItem::Hint {
            kind: relay::HintKind::Refusal,
            generation: 1
        }
    )));
}

/// T7: Prompt-only withdrawal promotes the covered Desktop pending wait to
/// the Immediate fallback, leaves other waits untouched, and emits no answer,
/// suppression, hint claim or grant; a Desktop-only cut leaves the Prompt
/// question intact.
#[tokio::test(start_paused = true)]
async fn prompt_only_withdrawal_releases_desktop_wait() {
    use crate::egress_policy::Allowance;
    use crate::refusal::announcement::{
        AttemptState, FrameTag, LaneSet, OpGen, Ordinal, Surface, WaitDisposition,
    };
    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let allowances = Arc::clone(&feed.allowances);
    let size = Size { rows: 30, cols: 80 };
    let mut prompt = Prompt::start_with_routes(feed, size, relay::Timings::default());
    let now = Instant::now();
    let canonical = match Allowance::parse("withdraw.example").expect("hostname") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    refusals.cut(Surface::Hint, &{
        match Allowance::parse("unrelated.example").unwrap() {
            Allowance::Hostname(host) => host.into_request_parts().0,
            _ => panic!("hostname"),
        }
    });
    let mut dirty = false;
    let sni = |rev: u64, ip: &str| {
        crate::refusal::tests::refusal(
            1,
            microsandbox::logs::RefusalSite::TlsSni,
            microsandbox::logs::RefusalLayer::Tenant,
            microsandbox_types::Protocol::Tcp,
            ip,
            Some(443),
            Some("withdraw.example"),
            microsandbox::logs::NameSource::Sni,
            rev,
        )
    };
    assert!(
        refusals
            .ingest(&sni(1, "203.0.113.10"), &mut dirty, 0)
            .is_some()
    );
    refusals.cut(Surface::Prompt, &canonical);
    refusals.cut(Surface::Desktop, &canonical);
    assert!(
        refusals
            .ingest(&sni(2, "203.0.113.20"), &mut dirty, 0)
            .is_some()
    );
    let entry = refusals.snapshot().entries[0].clone();
    let id = entry.id.clone();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: refusals.snapshot().rev,
            entry: Some(Box::new(entry)),
            suppressed: 0,
            lost: 0,
            gap: false,
        })),
        now,
    );
    let mut saw_enter = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. },
                ..
            })
        ) {
            saw_enter = true;
        }
    }
    assert!(saw_enter);
    let g = prompt.generation();
    prompt.written(g, now);
    let ask_at = now + relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(ask_at);
    prompt.input_flushed(1, ask_at);
    assert!(prompt.wants_host_input());
    let op = refusals
        .with_session(|session| session.book().unwrap().next_op[Surface::Prompt.index()] - 1);
    let op = OpGen(op);
    let mut name2 = LaneSet::default();
    name2.name.union_interval(Ordinal(2), Ordinal(2));
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    refusals.with_live(|session| {
        let book = session.book_mut().unwrap();
        assert!(matches!(
         book.states
        .get(&(Surface::Prompt, id.clone(), Ordinal(2))),
         Some(AttemptState::Staged {
         op: staged,
         frame: FrameTag::Visible
         }) if *staged == op
                ));
    });
    // Ingest #3 (after the question's visible coverage) to have a separate
    // Desktop wait; both are Owed with distinct waits.
    assert!(
        refusals
            .ingest(&sni(3, "203.0.113.30"), &mut dirty, 0)
            .is_some()
    );
    refusals.with_live(|session| {
        let book = session.book_mut().unwrap();
        book.set_disposition(
            Surface::Desktop,
            &id,
            &[Ordinal(2)],
            WaitDisposition::Visible { deadline },
        );
        book.set_disposition(
            Surface::Desktop,
            &id,
            &[Ordinal(3)],
            WaitDisposition::Visible {
                deadline: deadline + Duration::from_secs(60),
            },
        );
    });
    // Withdraw the visible question on Prompt only through the production relay
    // retire path: only covered #2 is promoted to Immediate.
    prompt.relay.retire(&id, ask_at);
    refusals.with_live(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Withdrawn { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Owed {
                wait: WaitDisposition::Immediate
            })
        ));
        assert!(matches!(
         book.states
        .get(&(Surface::Desktop, id.clone(), Ordinal(3))),
         Some(AttemptState::Owed {
         wait: WaitDisposition::Visible { deadline: preserved }
         }) if *preserved == deadline + Duration::from_secs(60)
                ));
    });
    // No answer/never/grant: Prompt cold ledger has only the withdrawal receipt.
    refusals.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("prompt receipts");
        assert!(receipts.answered.is_empty());
        assert!(receipts.declined.is_empty());
        assert_eq!(
            receipts.withdrawn,
            vec![crate::refusal::announcement::OrdRange::singleton(Ordinal(
                2
            ))]
        );
        let prompt_state = session.cold_ledger(Surface::Prompt).prompt.clone();
        if let Some(prompt_state) = prompt_state {
            assert!(prompt_state.suppressed.is_empty());
            assert!(prompt_state.settling.is_empty());
        }
    });
    assert!(
        !allowances.answered(&Allowance::parse("tcp://withdraw.example:443").expect("allowance"))
    );
    let mut grant = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(outbound, relay::Outbound::Grant(_)) {
            grant = true;
        }
    }
    assert!(!grant, "withdrawal emits no grant");
    assert_ne!(
        prompt.relay.phase_name(),
        "asking",
        "the withdrawn question is no longer answerable"
    );

    // Desktop-only cut never closes the Prompt question.
    let mut f = draw_projected_question("desktopcut.example", "203.0.113.20");
    let id = f.id.clone();
    let canonical = match Allowance::parse("desktopcut.example").expect("hostname") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    f.refusals.cut(Surface::Desktop, &canonical);
    f.prompt.handle_feed(FeedEvent::Presentation, f.visible_at);
    f.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(
            matches!(
                book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
                Some(AttemptState::Excluded {
                    reason: crate::refusal::announcement::ExcludeReason::Cut
                })
            ),
            "Desktop #2 is cut"
        );
        assert!(
            matches!(
                book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
                Some(AttemptState::Staged {
                    frame: FrameTag::Visible,
                    ..
                })
            ),
            "Prompt question stays staged/visible after a Desktop-only cut"
        );
    });
    assert!(f.prompt.wants_host_input(), "Prompt question remains open");
}

struct ProjectedQuestion {
    prompt: Prompt,
    refusals: Arc<LiveRefusals>,
    allowances: Arc<LiveAllowances>,
    _root: tempfile::TempDir,
    id: String,
    visible_at: Instant,
}

/// Start a Prompt before any event, activate Book, cut floor 1 on both surfaces
/// and admit retry #2 as the exact affected Name[#2,#2] projected question, then
/// make its Enter visible.
fn draw_projected_question(name: &str, retry_ip: &str) -> ProjectedQuestion {
    use crate::egress_policy::Allowance;
    use crate::refusal::announcement::Surface;
    let (feed, root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let allowances = Arc::clone(&feed.allowances);
    let mut prompt =
        Prompt::start_with_routes(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    let canonical = |name: &str| match Allowance::parse(name).expect("hostname") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    refusals.cut(Surface::Hint, &canonical("unrelated.example"));
    let ingest = |revision: u64, ip: &str| {
        let record = crate::refusal::tests::refusal(
            1,
            microsandbox::logs::RefusalSite::TlsSni,
            microsandbox::logs::RefusalLayer::Tenant,
            microsandbox_types::Protocol::Tcp,
            ip,
            Some(443),
            Some(name),
            microsandbox::logs::NameSource::Sni,
            revision,
        );
        let mut dirty = false;
        assert!(refusals.ingest(&record, &mut dirty, 0).is_some());
    };
    ingest(1, "203.0.113.10");
    refusals.cut(Surface::Prompt, &canonical(name));
    refusals.cut(Surface::Desktop, &canonical(name));
    ingest(2, retry_ip);
    let snapshot = refusals.snapshot();
    let entry = snapshot.entries[0].clone();
    let id = entry.id.clone();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    let mut saw_enter = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. },
                ..
            })
        ) {
            saw_enter = true;
        }
    }
    assert!(saw_enter, "projected question queued Enter");
    let g = prompt.generation();
    prompt.written(g, now);
    let visible_at = now + relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(visible_at);
    prompt.input_flushed(1, visible_at);
    assert!(prompt.wants_host_input(), "projected question is visible");
    ProjectedQuestion {
        prompt,
        refusals,
        allowances,
        _root: root,
        id,
        visible_at,
    }
}

/// T7: a valid projected answer commits on the visible handed-off coverage
/// and grants exactly once.
#[tokio::test(start_paused = true)]
async fn valid_projected_answer_commits_on_visible_coverage() {
    use crate::egress_policy::Allowance;
    use crate::refusal::announcement::{AttemptState, Ordinal, Surface};
    let mut f = draw_projected_question("valid.example", "203.0.113.20");
    let id = f.id.clone();
    f.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Staged {
                frame: crate::refusal::announcement::FrameTag::Visible,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Owed { .. })
        ));
    });
    let keyboard_at = f.visible_at + relay::SETTLE_MS + Duration::from_millis(1);
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"p".to_vec(),
            epoch: 2,
        },
        keyboard_at,
    );
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        keyboard_at,
    );
    f.prompt.drain_signals();
    let mut grants = Vec::new();
    let mut frames = Vec::new();
    while let Some(outbound) = f.prompt.take_outbound_if(|_| true) {
        match outbound {
            relay::Outbound::Grant(request) => grants.push(request),
            relay::Outbound::Frame(item) => frames.push(item),
            _ => {}
        }
    }
    assert_eq!(grants.len(), 1, "exactly one grant request: {grants:?}");
    let grant = grants.pop().unwrap();
    assert_eq!(grant.entry_id, id);
    assert_eq!(grant.destination.to_string(), "tcp://valid.example:443");
    // A duplicate host input while granting cannot queue another grant.
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"p".to_vec(),
            epoch: 4,
        },
        keyboard_at,
    );
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 5,
        },
        keyboard_at,
    );
    while let Some(outbound) = f.prompt.take_outbound_if(|_| true) {
        assert!(
            !matches!(outbound, relay::Outbound::Grant(_)),
            "duplicate input cannot queue a second grant"
        );
    }
    // Answer commit settles only visible coverage #2 on Prompt and Desktop.
    f.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Answered { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Answered { .. })
        ));
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("prompt answer receipt");
        assert!(receipts.answered.iter().any(|receipt| {
            receipt.ranges
                == vec![crate::refusal::announcement::OrdRange::singleton(Ordinal(
                    2,
                ))]
        }));
    });
    let done = tokio::time::timeout(Duration::from_secs(2), f.prompt.start_grant(grant))
        .await
        .expect("grant settles")
        .expect("grant joins");
    assert!(matches!(
        done.outcome,
        crate::access_prompt::GrantOutcome::Settled(_)
    ));
    assert!(
        f.allowances
            .answered(&Allowance::parse("tcp://valid.example:443").expect("allowance"))
    );
    let _ = frames;
}

/// T7: a blocked redraw changes `shown.count`/coverage but not the
/// handed-off question; the answer settles only the visible coverage and the
/// pending redraw reservation returns its new attempt to Owed.
#[test]
fn blocked_redraw_answer_uses_visible_handed_off_coverage() {
    use crate::refusal::announcement::{AttemptState, FrameTag, Ordinal, Surface};
    let mut f = draw_projected_question("blocked.example", "203.0.113.20");
    let id = f.id.clone();
    // Retry #3 arrives while the question is visible: recompose queues a redraw
    // and reserves #3, but the writer has not accepted the redraw yet.
    let record3 = crate::refusal::tests::refusal(
        2,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::RefusalLayer::Tenant,
        microsandbox_types::Protocol::Tcp,
        "203.0.113.30",
        Some(443),
        Some("blocked.example"),
        microsandbox::logs::NameSource::Sni,
        2,
    );
    let mut dirty = false;
    assert!(f.refusals.ingest(&record3, &mut dirty, 0).is_some());
    let snapshot = f.refusals.snapshot();
    let entry = snapshot.entries[0].clone();
    f.prompt.handle_feed(
        FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        f.visible_at + Duration::from_millis(500),
    );
    f.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(3))),
            Some(AttemptState::Staged {
                frame: FrameTag::Reserved(_),
                ..
            })
        ));
    });
    // Answer before the redraw is accepted: settles visible #2 only.
    let keyboard_at = f.visible_at + relay::SETTLE_MS + Duration::from_millis(2);
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 2,
        },
        keyboard_at,
    );
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        keyboard_at,
    );
    f.prompt.drain_signals();
    let _ = f.prompt.take_outbound_if(|_| true);
    f.refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Answered { .. })
        ));
        assert!(
            matches!(
                book.states.get(&(Surface::Prompt, id.clone(), Ordinal(3))),
                Some(AttemptState::Owed { .. })
            ),
            "released pending redraw returns #3 to Owed"
        );
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
            Some(AttemptState::Answered { .. })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3))),
            Some(AttemptState::Owed { .. })
        ));
        let receipts = session
            .cold_ledger(Surface::Prompt)
            .receipts(&id)
            .expect("prompt answer receipt");
        let ranges: Vec<_> = receipts
            .answered
            .iter()
            .flat_map(|receipt| receipt.ranges.clone())
            .collect();
        assert!(
            ranges.contains(&crate::refusal::announcement::OrdRange::singleton(Ordinal(
                2
            ))) && !ranges.contains(&crate::refusal::announcement::OrdRange::singleton(Ordinal(
                3
            ))),
            "answer covers only handed-off #2: {ranges:?}"
        );
    });
}

/// T7: releasing a redraw returns only its pending `Reserved(fg)` attempts
/// to Owed; visible attempts and already-visible redraw coverage stay untouched.
#[test]
fn redraw_release_returns_only_pending_reservation() {
    use crate::egress_policy::Allowance;
    use crate::refusal::announcement::{
        AttemptState, FrameGen, FrameTag, LaneCoverage, LaneSet, OpGen, OrdRange, Ordinal, Surface,
    };
    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let owner = Owner::new(&feed);
    let canonical = match Allowance::parse("redraw-release.example").expect("hostname") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    refusals.cut(Surface::Hint, &{
        match Allowance::parse("unrelated.example").unwrap() {
            Allowance::Hostname(host) => host.into_request_parts().0,
            _ => panic!("hostname"),
        }
    });
    for (ip, rev) in [("203.0.113.10", 1u64), ("203.0.113.20", 2)] {
        let record = crate::refusal::tests::refusal(
            1,
            microsandbox::logs::RefusalSite::TlsSni,
            microsandbox::logs::RefusalLayer::Tenant,
            microsandbox_types::Protocol::Tcp,
            ip,
            Some(443),
            Some("redraw-release.example"),
            microsandbox::logs::NameSource::Sni,
            rev,
        );
        let mut dirty = false;
        assert!(refusals.ingest(&record, &mut dirty, 0).is_some());
    }
    let id = refusals.snapshot().entries[0].id.clone();
    let raw = refusals.with_session(|session| session.raw_entry_by_id(&id).cloned().unwrap());
    let allowance = crate::allowances::grantable_destination(&raw).expect("raw allowance");
    let lane1 = LaneSet {
        name: LaneCoverage {
            ranges: vec![OrdRange::singleton(Ordinal(1))],
        },
        other: Default::default(),
    };
    let lane2 = LaneSet {
        name: LaneCoverage {
            ranges: vec![OrdRange::singleton(Ordinal(2))],
        },
        other: Default::default(),
    };
    let op = OpGen(7);
    let fg1 = FrameGen(1);
    assert!(owner.stage_reserved(&id, op, fg1, &lane1));
    assert!(owner.first_frame(&id, op, fg1, Some(&allowance)));
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
    });
    let fg2 = owner
        .stage_pending_redraw(&id, op, &lane2, None)
        .expect("pending redraw reservation");
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
         book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
         Some(AttemptState::Staged {
         frame: FrameTag::Reserved(fg),
        ..
         }) if *fg == fg2
                ));
    });
    owner.release_redraw(op, fg2);
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Owed { .. })
        ));
    });
    // Once the redraw's new coverage is accepted by the writer it is Visible;
    // a later release_frame must not return it to Owed.
    let fg3 = owner
        .stage_pending_redraw(&id, op, &lane2, None)
        .expect("second reservation");
    owner.redraw_written(&id, op, fg3);
    owner.release_redraw(op, fg3);
    refusals.with_session(|session| {
        let book = session.book().unwrap();
        for ordinal in [1u64, 2] {
            assert!(
                matches!(
                    book.states
                        .get(&(Surface::Prompt, id.clone(), Ordinal(ordinal))),
                    Some(AttemptState::Staged {
                        frame: FrameTag::Visible,
                        ..
                    })
                ),
                "#{ordinal} remains visible after releasing another frame"
            );
        }
    });
    let _ = canonical;
}

// ---------------------------------------------------------------------------
// #915 T12: legacy unaffected retry order and per-row buffered intake
// ---------------------------------------------------------------------------

fn t12_sni(name: &str, ip: &str, revision: u64) -> microsandbox::logs::NetworkLogRecord {
    use microsandbox::logs::{
        LogSource, NameSource, NetworkLogEvent, NetworkLogRecord, NetworkRefusal, RefusalLayer,
        RefusalSite,
    };
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(1_760_000_000_000 + revision as i64 * 1000)
            .expect("a timestamp"),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site: RefusalSite::TlsSni,
            layer: RefusalLayer::Tenant,
            protocol: microsandbox_types::Protocol::Tcp,
            dst_ip: Some(ip.parse().unwrap()),
            dst_port: Some(443),
            name: Some(name.to_owned()),
            name_source: NameSource::Sni,
            revision,
            credential: None,
            location: None,
            reason: None,
        }),
    }
}

fn t12_canonical(name: &str) -> crate::egress_hostname::CanonicalHostname {
    use crate::egress_policy::Allowance;
    match Allowance::parse(name).expect("hostname") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    }
}

fn t12_signal_key(signal: &crate::notify::PromptSignal) -> (&'static str, String, u64) {
    match signal {
        crate::notify::PromptSignal::Baselined {
            entry_id, count, ..
        } => ("baselined", entry_id.clone(), *count),
        crate::notify::PromptSignal::Queued {
            entry_id, count, ..
        } => ("queued", entry_id.clone(), *count),
        crate::notify::PromptSignal::Cutting {
            entry_id, count, ..
        } => ("cutting", entry_id.clone(), *count),
        crate::notify::PromptSignal::Shown {
            entry_id, count, ..
        } => ("shown", entry_id.clone(), *count),
        crate::notify::PromptSignal::Declined {
            entry_id, count, ..
        } => ("declined", entry_id.clone(), *count),
        crate::notify::PromptSignal::AlreadyAnswered {
            entry_id, count, ..
        } => ("already-answered", entry_id.clone(), *count),
        crate::notify::PromptSignal::Answered {
            entry_id, count, ..
        } => ("answered", entry_id.clone(), *count),
        crate::notify::PromptSignal::InputEnded { .. } => ("input-ended", String::new(), 0),
    }
}

fn t12_frames(prompt: &mut Prompt) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let crate::access_prompt::relay::Outbound::Frame(
            crate::access_prompt::relay::OutputItem::Data(bytes)
            | crate::access_prompt::relay::OutputItem::Takeover { bytes, .. },
        ) = outbound
        {
            frames.push(bytes);
        }
    }
    frames
}

async fn t12_unaffected_retry_scenario(
    activate: bool,
) -> (Vec<(Vec<Vec<u8>>, Vec<(&'static str, String, u64)>)>, bool) {
    use crate::notify::SignalSink;
    use crate::refusal::announcement::Surface;
    let (mut feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let (sink, mut signal_rx) = SignalSink::for_tests();
    feed.signals = Some(sink);
    // Pre-existing unrelated X row so the activating cut changes a real row.
    let mut dirty = false;
    assert!(
        refusals
            .ingest(&t12_sni("x.example", "203.0.113.30", 9), &mut dirty, 0)
            .is_some()
    );
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    // Drain the initial baseline signal for X (not part of Y's schedule).
    prompt.drain_signals();
    while signal_rx.try_recv().is_ok() {}

    // Y retries arrive while the reader is held (no next_feed_event yet).
    assert!(
        refusals
            .ingest(&t12_sni("y.example", "203.0.113.10", 1), &mut dirty, 0)
            .is_some()
    );
    assert!(
        refusals
            .ingest(&t12_sni("y.example", "203.0.113.20", 2), &mut dirty, 0)
            .is_some()
    );
    if activate {
        refusals.cut(Surface::Hint, &t12_canonical("x.example"));
    }
    let expected_events = if activate { 3 } else { 2 };
    let mut stages = Vec::new();
    for step in 0..expected_events {
        let event = prompt.next_feed_event().await;
        prompt.handle_feed(event, now + Duration::from_millis(step as u64 * 10));
        let frames = t12_frames(&mut prompt);
        prompt.drain_signals();
        let mut signals = Vec::new();
        while let Ok(signal) = signal_rx.try_recv() {
            signals.push(t12_signal_key(&signal));
        }
        stages.push((frames, signals));
    }
    (stages, refusals.projection_active_for_test())
}

#[tokio::test(start_paused = true)]
async fn unaffected_retries_keep_legacy_order_after_unrelated_activation() {
    let (base_stages, base_active) = t12_unaffected_retry_scenario(false).await;
    let (activated_stages, activated) = t12_unaffected_retry_scenario(true).await;
    assert!(!base_active);
    assert!(activated, "unrelated cut X activates projection");
    assert_eq!(base_stages.len(), 2);
    assert_eq!(activated_stages.len(), 3);
    // First folded Y retry before second; exact legacy order/cells/counts/frames
    // are identical between base and activation for both Y updates.
    assert_eq!(activated_stages[0], base_stages[0]);
    assert_eq!(activated_stages[1], base_stages[1]);
    assert_eq!(
        activated_stages[2].0,
        Vec::<Vec<u8>>::new(),
        "unrelated X cut emits no Prompt frame"
    );
    assert!(
        activated_stages[2].1.is_empty(),
        "unrelated X cut emits no Y signal"
    );
    let first_concat = base_stages[0].0.concat();
    let second_concat = base_stages[1].0.concat();
    let first_bytes = String::from_utf8_lossy(&first_concat);
    let second_bytes = String::from_utf8_lossy(&second_concat);
    assert!(
        first_bytes.contains("203.0.113.10") && first_bytes.contains("Refused 1 time(s)"),
        "first frame is Y retry #1 count 1: {first_bytes:?}"
    );
    assert!(
        !first_bytes.contains("203.0.113.20"),
        "first frame does not jump to latest retry #2: {first_bytes:?}"
    );
    assert!(
        second_bytes.contains("203.0.113.10") && second_bytes.contains("Refused 2 time(s)"),
        "second retry keeps the first cell and raises the count to 2: {second_bytes:?}"
    );
    assert!(
        !second_bytes.contains("203.0.113.20"),
        "legacy repeat does not adopt the second cell: {second_bytes:?}"
    );
    assert!(
        base_stages[0]
            .1
            .iter()
            .any(|(kind, _, count)| *kind == "queued" && *count == 1),
        "first retry queued count 1: {:?}",
        base_stages[0].1
    );
    assert!(
        base_stages[1]
            .1
            .iter()
            .all(|(kind, _, _)| *kind != "declined" && *kind != "answered"),
        "second retry is not a decline/answer: {:?}",
        base_stages[1].1
    );
}

#[tokio::test(start_paused = true)]
async fn per_row_lookup_does_not_skip_buffered_other_row() {
    use crate::notify::SignalSink;
    use crate::refusal::announcement::{QuietReason, RowPresentation, Surface};
    let (mut feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let (sink, mut signal_rx) = SignalSink::for_tests();
    feed.signals = Some(sink);
    let mut dirty = false;
    assert!(
        refusals
            .ingest(&t12_sni("x.example", "203.0.113.30", 9), &mut dirty, 0)
            .is_some()
    );
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    prompt.drain_signals();
    while signal_rx.try_recv().is_ok() {}
    let x_id = refusals
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("x.example"))
        .unwrap()
        .id
        .clone();

    // Buffer two Y updates, then cut X; the reader still holds Y1/Y2.
    assert!(
        refusals
            .ingest(&t12_sni("y.example", "203.0.113.10", 1), &mut dirty, 0)
            .is_some()
    );
    assert!(
        refusals
            .ingest(&t12_sni("y.example", "203.0.113.20", 2), &mut dirty, 0)
            .is_some()
    );
    refusals.cut(Surface::Prompt, &t12_canonical("x.example"));
    // Explicit per-row X lookup (map lookup under lock, not a cursor) finds the
    // exact Quiet Cut presentation and does not consume Y's buffered updates.
    let x_presentation = refusals.with_session(|session| {
        session
            .surface_presentation(Surface::Prompt, &x_id)
            .cloned()
    });
    let x_entry = x_presentation.expect("per-row X lookup");
    assert!(matches!(
        x_entry.presentation,
        RowPresentation::Quiet {
            reason: QuietReason::Cut,
            ..
        }
    ));
    // Per-row raw fold of X (using the overlay lookup) also leaves the reader
    // cursor untouched.
    let raw_x = refusals
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.id == x_id)
        .unwrap()
        .clone();
    let snapshot = refusals.snapshot();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(Update {
            rev: snapshot.rev,
            entry: Some(Box::new(raw_x)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    let looked_up = t12_frames(&mut prompt);
    prompt.drain_signals();
    while signal_rx.try_recv().is_ok() {}
    assert!(looked_up.is_empty(), "X lookup does not render Y or X");
    assert!(!prompt.wants_host_input());

    // Buffered Y updates are still delivered in original order, followed by the
    // X cut event; nothing is skipped by the per-row X lookup.
    let mut event_revs = Vec::new();
    let mut stage_frames = Vec::new();
    let mut stage_signals = Vec::new();
    for _ in 0..3 {
        let event = prompt.next_feed_event().await;
        if let FeedEvent::Announcement(published) = &event {
            let rev = match &published.payload {
                crate::refusal::announcement::EventPayload::Update { raw, .. } => raw.rev,
                crate::refusal::announcement::EventPayload::CutBatch { rev, .. } => rev.get(),
                crate::refusal::announcement::EventPayload::Withdraw { rev, .. } => rev.get(),
                crate::refusal::announcement::EventPayload::IgnoreBatch { rev, .. } => rev.get(),
            };
            event_revs.push(rev);
        }
        prompt.handle_feed(event, now);
        stage_frames.push(t12_frames(&mut prompt));
        prompt.drain_signals();
        let mut signals = Vec::new();
        while let Ok(signal) = signal_rx.try_recv() {
            signals.push(t12_signal_key(&signal));
        }
        stage_signals.push(signals);
    }
    assert_eq!(event_revs, vec![2, 3, 3], "Y1, Y2 then same-rev X cut");
    let counts: Vec<u64> = stage_signals
        .iter()
        .flatten()
        .filter(|(kind, _, _)| *kind == "queued")
        .map(|(_, _, count)| *count)
        .collect();
    assert_eq!(counts, vec![1], "Y1 queued; Y2 recomposes the shown item");
    let y1_concat = stage_frames[0].concat();
    let y1 = String::from_utf8_lossy(&y1_concat);
    assert!(
        y1.contains("203.0.113.10") && y1.contains("Refused 1 time(s)"),
        "Y1 rendered first: {y1:?}"
    );
    let y2_concat = stage_frames[1].concat();
    let y2 = String::from_utf8_lossy(&y2_concat);
    assert!(
        y2.contains("203.0.113.10") && y2.contains("Refused 2 time(s)"),
        "Y2 folded after Y1, kept first cell/raised count: {y2:?}"
    );
    assert!(!y2.contains("203.0.113.20"), "legacy first cell kept");
    assert!(
        stage_frames[2].is_empty() && stage_signals[2].is_empty(),
        "X cut event after buffered Y work changes no Y presentation"
    );
}

// ---------------------------------------------------------------------------
// #915 T13: activation imports the full shown+waiting question queue
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn cold_activation_imports_visible_and_queued_questions_in_order() {
    use crate::egress_policy::Allowance;
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{
        AttemptState, ColdQuestionState, FrameTag, OpGen, Ordinal, Surface,
    };

    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    let mut ids = Vec::new();
    for (index, name) in [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "e.example",
        "f.example",
        "g.example",
        "h.example",
        "i.example",
    ]
    .into_iter()
    .enumerate()
    {
        let record = crate::refusal::tests::refusal(
            1 + index as i64,
            microsandbox::logs::RefusalSite::TlsSni,
            microsandbox::logs::RefusalLayer::Tenant,
            microsandbox_types::Protocol::Tcp,
            &format!("203.0.113.{}", 10 + index),
            Some(443),
            Some(name),
            microsandbox::logs::NameSource::Sni,
            2,
        );
        let mut dirty = false;
        assert!(refusals.ingest(&record, &mut dirty, 0).is_some());
        let snapshot = refusals.snapshot();
        let entry = snapshot
            .entries
            .iter()
            .find(|e| e.destination_cell().contains(name))
            .unwrap()
            .clone();
        ids.push(entry.id.clone());
        prompt.handle_feed(
            FeedEvent::Refusal(Ok(crate::refusal::Update {
                rev: snapshot.rev,
                entry: Some(Box::new(entry)),
                suppressed: snapshot.suppressed,
                lost: snapshot.lost,
                gap: snapshot.gap,
            })),
            now,
        );
        if index == 0 {
            let mut saw_enter = false;
            while let Some(outbound) = prompt.take_outbound_if(|_| true) {
                if matches!(
                    outbound,
                    relay::Outbound::Frame(relay::OutputItem::Takeover {
                        step: relay::Step::Enter { .. },
                        ..
                    })
                ) {
                    saw_enter = true;
                }
            }
            assert!(saw_enter, "A queued Enter");
            let g = prompt.generation();
            prompt.written(g, now);
            let visible_at = now + relay::CPR_WAIT + Duration::from_millis(1);
            prompt.handle_deadline(visible_at);
            prompt.input_flushed(1, visible_at);
            assert!(prompt.wants_host_input(), "A is visible/answerable");
        }
    }

    // Cold ledger carries the full queue: shown A first, then B..I in order.
    let questions = refusals.with_session(|session| {
        session
            .cold_ledger(Surface::Prompt)
            .prompt
            .as_ref()
            .expect("prompt ledger")
            .questions
            .clone()
    });
    assert_eq!(questions.len(), 9);
    assert_eq!(questions[0].row, ids[0]);
    assert_eq!(questions[0].state, ColdQuestionState::Visible);
    for (index, question) in questions.iter().enumerate().skip(1) {
        assert_eq!(question.row, ids[index], "shown-first waiting order");
        assert_eq!(question.state, ColdQuestionState::Queued);
    }
    for question in &questions {
        assert_eq!(question.op, OpGen(0));
        assert_eq!(question.view_gen, crate::refusal::announcement::ViewGen(0));
        assert!(
            question.coverage.contains(Ordinal(1)),
            "exact question coverage: {:?}",
            question.coverage
        );
    }
    assert!(
        questions[0].deadline.is_some(),
        "the visible question carries its existing timer"
    );
    let active_before: Vec<String> = prompt.relay.active_ids();
    assert_eq!(active_before, ids, "relay holds shown+waiting in order");

    // First activation imports every question with its exact op/frame/visible
    // state before any affected handoff; the consumer adopts imported ids.
    let canonical = |name: &str| match Allowance::parse(name).expect("hostname") {
        Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    refusals.cut(Surface::Prompt, &canonical("unrelated.example"));
    prompt.reconcile(now);
    refusals.with_session(|session| {
        let book = session.book().expect("activated");
        for (index, id) in ids.iter().enumerate() {
            let expected_frame = if index == 0 {
                FrameTag::Visible
            } else {
                FrameTag::Queued
            };
            assert_eq!(
                book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
                Some(&AttemptState::Staged {
                    op: OpGen(0),
                    frame: expected_frame
                }),
                "question {index} imported its exact op/frame"
            );
        }
    });

    let before_signals = prompt.relay.drain_signals();
    let queued_b_before = before_signals
        .iter()
        .filter(|signal| {
            matches!(
                       signal,
            PromptSignal::Queued { entry_id,.. } if entry_id == &ids[1]
               )
        })
        .count();
    assert_eq!(queued_b_before, 1, "B was queued once before activation");

    // A remains answerable; its answer commits against the imported Book state.
    let answer_at = now + relay::CPR_WAIT + relay::SETTLE_MS + Duration::from_millis(2);
    prompt.host_input(
        relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 2,
        },
        answer_at,
    );
    prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        answer_at,
    );
    refusals.with_session(|session| {
        let book = session.book().expect("activated");
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert_eq!(
                book.states.get(&(surface, ids[0].clone(), Ordinal(1))),
                Some(&AttemptState::Answered {
                    op: Some(OpGen(0)),
                    scope: crate::allowances::AllowanceScope::Session,
                    kind: crate::refusal::announcement::AnswerKind::CountScoped,
                }),
                "{surface:?} A answer committed imported op"
            );
        }
    });
    // Complete A's restore.
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        let _ = outbound;
    }
    let g_a = prompt.generation();
    prompt.written(g_a, answer_at);

    // B later hands off with the imported op and no restage/reoffer.
    let b_at = answer_at + relay::RELEASE_GAP + Duration::from_millis(1);
    prompt.handle_deadline(b_at);
    assert_eq!(
        prompt.relay.active_ids().first().map(String::as_str),
        Some(ids[1].as_str()),
        "B becomes shown in waiting order"
    );
    let mut saw_b_enter = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. },
                ..
            })
        ) {
            saw_b_enter = true;
        }
    }
    assert!(saw_b_enter, "B queues its Enter under the imported op");
    refusals.with_session(|session| {
        let book = session.book().expect("activated");
        assert_eq!(
            book.states
                .get(&(Surface::Prompt, ids[1].clone(), Ordinal(1))),
            Some(&AttemptState::Staged {
                op: OpGen(0),
                frame: FrameTag::Reserved(crate::refusal::announcement::FrameGen(0))
            }),
            "B advanced Queued -> Reserved under imported frame"
        );
    });
    let g_b = prompt.generation();
    prompt.written(g_b, b_at);
    refusals.with_session(|session| {
        let book = session.book().expect("activated");
        assert_eq!(
            book.states
                .get(&(Surface::Prompt, ids[1].clone(), Ordinal(1))),
            Some(&AttemptState::Staged {
                op: OpGen(0),
                frame: FrameTag::Visible
            }),
            "B frame_written under imported op"
        );
    });
    let b_visible = b_at + relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(b_visible);
    prompt.input_flushed(2, b_visible);
    let b_answer = b_visible + relay::SETTLE_MS + Duration::from_millis(1);
    prompt.host_input(
        relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 3,
        },
        b_answer,
    );
    prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 4,
        },
        b_answer,
    );
    refusals.with_session(|session| {
        let book = session.book().expect("activated");
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert_eq!(
                book.states.get(&(surface, ids[1].clone(), Ordinal(1))),
                Some(&AttemptState::Answered {
                    op: Some(OpGen(0)),
                    scope: crate::allowances::AllowanceScope::Session,
                    kind: crate::refusal::announcement::AnswerKind::CountScoped,
                }),
                "{surface:?} B answered with imported op"
            );
        }
    });
    let after_signals = prompt.relay.drain_signals();
    assert_eq!(
        after_signals
            .iter()
            .filter(|signal| matches!(
                       signal,
            PromptSignal::Queued { entry_id,.. } if entry_id == &ids[1]
               ))
            .count(),
        0,
        "B was never restaged/re-offered into the queue: {after_signals:?}"
    );
    assert!(
        !after_signals.iter().any(|signal| matches!(
                   signal,
        PromptSignal::Declined { entry_id,.. } if entry_id == &ids[1]
               )),
        "B was not declined/re-offered: {after_signals:?}"
    );
}

// ---------------------------------------------------------------------------
// #915 T14: offer authority, first-frame gate and post-handoff drift
// ---------------------------------------------------------------------------

use crate::egress_policy::Allowance as T14Allowance;
use crate::refusal::announcement::Surface as T14Surface;

fn t14_canonical(name: &str) -> crate::egress_hostname::CanonicalHostname {
    match T14Allowance::parse(name).expect("hostname") {
        T14Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    }
}

fn t14_ingest(
    refusals: &Arc<crate::refusal::feed::LiveRefusals>,
    offset: i64,
    site: microsandbox::logs::RefusalSite,
    source: microsandbox::logs::NameSource,
    ip: &str,
    name: &str,
    revision: u64,
) {
    let record = crate::refusal::tests::refusal(
        offset,
        site,
        microsandbox::logs::RefusalLayer::Tenant,
        microsandbox_types::Protocol::Tcp,
        ip,
        Some(443),
        Some(name),
        source,
        revision,
    );
    let mut dirty = false;
    assert!(refusals.ingest(&record, &mut dirty, 0).is_some());
}

#[test]
fn offer_agrees_only_with_same_destination_raw_authority() {
    use crate::refusal::announcement::RowPresentation;
    // Authoritative same-destination control offers; mismatched sides do not.
    let (control_feed, _control_root) = feed();
    let destination = crate::allowances::grantable_destination(&refusal()).expect("grantable");
    let same = presented_row(
        Some(destination.clone()),
        Some(destination.clone()),
        Some(destination.clone()),
    );
    assert!(matches!(
        candidate_for_presented(
            &same,
            crate::refusal::announcement::ViewGen(0),
            coverage_one(),
            &control_feed.allowances,
        ),
        CandidateOutcome::Offer(_)
    ));

    // Forward real fixture: HTTP Host #1, SNI #2, cut Prompt Name, unexcluded
    // SNI #3. Witness SNI is grantable; raw row first HTTP rejects.
    let (forward_feed, _forward_root) = feed();
    let refusals = Arc::clone(&forward_feed.refusals);
    t14_ingest(
        &refusals,
        1,
        microsandbox::logs::RefusalSite::HttpAuthority,
        microsandbox::logs::NameSource::HttpHost,
        "203.0.113.10",
        "forward.example",
        1,
    );
    t14_ingest(
        &refusals,
        2,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::NameSource::Sni,
        "203.0.113.11",
        "forward.example",
        2,
    );
    refusals.cut(T14Surface::Prompt, &t14_canonical("forward.example"));
    t14_ingest(
        &refusals,
        3,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::NameSource::Sni,
        "203.0.113.12",
        "forward.example",
        3,
    );
    let id = refusals.snapshot().entries[0].id.clone();
    let typed = refusals.snapshot_typed();
    let entry = typed
        .presentation(T14Surface::Prompt, &id)
        .expect("forward presented row");
    let RowPresentation::Presented(presented) = &entry.presentation else {
        panic!("expected Presented, got {:?}", entry.presentation);
    };
    let sn_dest = T14Allowance::parse("tcp://forward.example:443").unwrap();
    assert_eq!(presented.authority.witness, Some(sn_dest.clone()));
    assert_eq!(presented.authority.raw, None);
    assert_eq!(presented.authority.actionable, None);
    assert!(matches!(
        candidate_for_presented(
            presented,
            entry.view_gen,
            entry.coverage.clone(),
            &forward_feed.allowances,
        ),
        CandidateOutcome::NotGrantable
    ));

    // Reverse real fixture: SNI #1 then HTTP source http-host at site tls-sni,
    // cut Name leaves the HTTP Other attempt; witness not grantable, raw SNI is.
    let (reverse_feed, _reverse_root) = feed();
    let refusals = Arc::clone(&reverse_feed.refusals);
    t14_ingest(
        &refusals,
        1,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::NameSource::Sni,
        "203.0.113.20",
        "reverse.example",
        1,
    );
    t14_ingest(
        &refusals,
        2,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::NameSource::HttpHost,
        "203.0.113.21",
        "reverse.example",
        2,
    );
    refusals.cut(T14Surface::Prompt, &t14_canonical("reverse.example"));
    refusals.cut(T14Surface::Desktop, &t14_canonical("reverse.example"));
    let id = refusals.snapshot().entries[0].id.clone();
    let typed = refusals.snapshot_typed();
    let entry = typed
        .presentation(T14Surface::Prompt, &id)
        .expect("reverse presented row");
    let RowPresentation::Presented(presented) = &entry.presentation else {
        panic!("expected Presented, got {:?}", entry.presentation);
    };
    let reverse_dest = T14Allowance::parse("tcp://reverse.example:443").unwrap();
    assert_eq!(
        presented.witness_ordinal,
        crate::refusal::announcement::Ordinal(2)
    );
    assert_eq!(presented.authority.witness, None);
    assert_eq!(presented.authority.raw, Some(reverse_dest.clone()));
    assert_eq!(presented.authority.actionable, None);
    assert!(matches!(
        candidate_for_presented(
            presented,
            entry.view_gen,
            entry.coverage.clone(),
            &reverse_feed.allowances,
        ),
        CandidateOutcome::NotGrantable
    ));
    // Desktop cut mirror carries the same non-actionable authority.
    let desktop = typed
        .presentation(T14Surface::Desktop, &id)
        .expect("reverse desktop presented row");
    let RowPresentation::Presented(desktop_presented) = &desktop.presentation else {
        panic!("expected desktop Presented");
    };
    assert_eq!(desktop_presented.authority.witness, None);
    assert_eq!(desktop_presented.authority.raw, Some(reverse_dest));
    assert_eq!(desktop_presented.authority.actionable, None);
}

struct T14EnteredQuestion {
    prompt: Prompt,
    refusals: Arc<crate::refusal::feed::LiveRefusals>,
    allowances: Arc<LiveAllowances>,
    _root: tempfile::TempDir,
    id: String,
    now: Instant,
    generation: u64,
}

/// Legitimately offered affected question reaching first frame `Reserved`
/// (Enter queued, writer acceptance not yet run).
fn t14_enter_projected(name: &str, ip1: &str, ip2: &str) -> T14EnteredQuestion {
    let (feed, root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let allowances = Arc::clone(&feed.allowances);
    let mut prompt = Prompt::start(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    refusals.cut(T14Surface::Hint, &t14_canonical("unrelated.example"));
    t14_ingest(
        &refusals,
        1,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::NameSource::Sni,
        ip1,
        name,
        1,
    );
    refusals.cut(T14Surface::Prompt, &t14_canonical(name));
    refusals.cut(T14Surface::Desktop, &t14_canonical(name));
    t14_ingest(
        &refusals,
        2,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::NameSource::Sni,
        ip2,
        name,
        2,
    );
    let snapshot = refusals.snapshot();
    let entry = snapshot.entries[0].clone();
    let id = entry.id.clone();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
    assert_eq!(prompt.relay.phase_name(), "entering");
    let generation = prompt.generation();
    refusals.with_session(|session| {
        let book = session.book().expect("activated");
        assert!(
            matches!(
                book.states.get(&(
                    T14Surface::Prompt,
                    id.clone(),
                    crate::refusal::announcement::Ordinal(2)
                )),
                Some(crate::refusal::announcement::AttemptState::Staged {
                    frame: crate::refusal::announcement::FrameTag::Reserved(_),
                    ..
                })
            ),
            "first frame is Reserved before acceptance"
        );
    });
    T14EnteredQuestion {
        prompt,
        refusals,
        allowances,
        _root: root,
        id,
        now,
        generation,
    }
}

fn t14_make_visible(entered: &mut T14EnteredQuestion) -> Instant {
    let g = entered.generation;
    entered.prompt.written(g, entered.now);
    let visible_at = entered.now + relay::CPR_WAIT + Duration::from_millis(1);
    entered.prompt.handle_deadline(visible_at);
    entered.prompt.input_flushed(1, visible_at);
    assert_eq!(entered.prompt.relay.phase_name(), "asking");
    visible_at
}

#[test]
fn first_frame_handoff_gate_caps_drift_before_write_no_stale_frame() {
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{AttemptState, Ordinal};

    let mut entered = t14_enter_projected("gate-cap.example", "203.0.113.10", "203.0.113.20");
    let id = entered.id.clone();
    // The Enter frame is queued; capture its exact bytes before acceptance.
    let mut queued_enter = 0usize;
    let mut enter_bytes = Vec::new();
    let mut peeked = Vec::new();
    while let Some(outbound) = entered.prompt.take_outbound_if(|_| true) {
        if let relay::Outbound::Frame(relay::OutputItem::Takeover {
            step: relay::Step::Enter { .. },
            bytes,
            ..
        }) = &outbound
        {
            queued_enter += 1;
            enter_bytes.extend_from_slice(bytes);
        }
        peeked.push(outbound);
    }
    assert_eq!(queued_enter, 1, "one first-frame Enter queued");
    assert!(!enter_bytes.is_empty());

    // Drift the raw row before acceptance: same-key HTTP Host retry changes the
    // raw evidence so it can no longer resolve the SNI witness.
    t14_ingest(
        &entered.refusals,
        3,
        microsandbox::logs::RefusalSite::HttpAuthority,
        microsandbox::logs::NameSource::HttpHost,
        "203.0.113.30",
        "gate-cap.example",
        3,
    );
    // First-frame gate rejects: release_frame -> Owed, no frame bytes, Declined.
    entered.prompt.written(entered.generation, entered.now);
    entered.refusals.with_session(|session| {
        let book = session.book().expect("activated");
        assert_eq!(
            book.states
                .get(&(T14Surface::Prompt, id.clone(), Ordinal(2))),
            Some(&AttemptState::Owed {
                wait: crate::refusal::announcement::WaitDisposition::Immediate
            }),
            "Reserved reservation released back to Owed"
        );
        assert!(
            !book.states.iter().any(|((s, r, _), state)| {
                *s == T14Surface::Prompt && r == &id && matches!(state, AttemptState::Staged { .. })
            }),
            "no stale staged frame remains"
        );
    });
    let signals = entered.prompt.relay.drain_signals();
    assert!(
        signals.iter().any(
            |signal| matches!(signal, PromptSignal::Declined { entry_id,.. } if entry_id == &id)
        ),
        "declined on drift: {signals:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|signal| matches!(signal, PromptSignal::Shown { .. })),
        "question never shown: {signals:?}"
    );
    // No stale frame bytes may be sent: no Enter remains in outbound.
    let mut stale_enter = false;
    while let Some(outbound) = entered.prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. },
                ..
            })
        ) {
            stale_enter = true;
        }
    }
    assert!(!stale_enter, "rejected Enter frame must not be written");
    assert_eq!(entered.prompt.relay.phase_name(), "restoring");
    let _ = enter_bytes;
}

#[test]
fn first_frame_handoff_positive_control_writes_once() {
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{AttemptState, FrameTag, Ordinal};

    let mut entered = t14_enter_projected("gate-ok.example", "203.0.113.10", "203.0.113.20");
    let id = entered.id.clone();
    // Capture the exact Enter frame queued for the first handoff.
    let mut enters: Vec<Vec<u8>> = Vec::new();
    let mut other = Vec::new();
    while let Some(outbound) = entered.prompt.take_outbound_if(|_| true) {
        match outbound {
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. },
                bytes,
                ..
            }) => enters.push(bytes),
            other_item => other.push(other_item),
        }
    }
    assert_eq!(enters.len(), 1, "exact one first-frame Enter queued");
    let exact = enters[0].clone();
    assert!(!exact.is_empty());

    // Positive control: no drift commits frame_written (Reserved -> Visible)
    // and writes the exact frame once.
    entered.prompt.written(entered.generation, entered.now);
    entered.refusals.with_session(|session| {
        let book = session.book().expect("activated");
        assert_eq!(
            book.states
                .get(&(T14Surface::Prompt, id.clone(), Ordinal(2))),
            Some(&AttemptState::Staged {
                op: crate::refusal::announcement::OpGen(1),
                frame: FrameTag::Visible
            }),
            "no drift commits frame_written exactly once"
        );
    });
    // No second Enter frame appears after acceptance; the exact bytes stand.
    let mut later_enters = 0;
    while let Some(outbound) = entered.prompt.take_outbound_if(|_| true) {
        if matches!(
            outbound,
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. },
                ..
            })
        ) {
            later_enters += 1;
        }
    }
    assert_eq!(later_enters, 0, "no duplicate Enter frame");
    assert_eq!(exact.len(), enters[0].len());
    // Become visible once; exactly one Shown signal.
    let visible_at = entered.now + relay::CPR_WAIT + Duration::from_millis(1);
    entered.prompt.handle_deadline(visible_at);
    entered.prompt.input_flushed(1, visible_at);
    let signals = entered.prompt.relay.drain_signals();
    assert_eq!(
        signals
            .iter()
            .filter(
                |signal| matches!(signal, PromptSignal::Shown { entry_id,.. } if entry_id == &id)
            )
            .count(),
        1,
        "one shown transition: {signals:?}"
    );
    assert_eq!(entered.prompt.relay.phase_name(), "asking");
}

fn t14_drift_raw_http(entered: &mut T14EnteredQuestion) {
    t14_ingest(
        &entered.refusals,
        3,
        microsandbox::logs::RefusalSite::HttpAuthority,
        microsandbox::logs::NameSource::HttpHost,
        "203.0.113.30",
        "gate-ok.example",
        3,
    );
}

fn t14_answer_session(prompt: &mut Prompt, visible_at: Instant) -> Instant {
    let answer_at = visible_at + relay::SETTLE_MS + Duration::from_millis(2);
    prompt.host_input(
        relay::HostChunk {
            bytes: b"p".to_vec(),
            epoch: 2,
        },
        answer_at,
    );
    prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        answer_at,
    );
    answer_at
}

#[test]
fn answer_commit_does_not_recheck_raw_authority() {
    use crate::allowances::AllowanceScope;
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{AnswerKind, AttemptState, Ordinal};

    let mut entered = t14_enter_projected("gate-ok.example", "203.0.113.10", "203.0.113.20");
    let visible_at = t14_make_visible(&mut entered);
    // Post-handoff raw drift before submit.
    t14_drift_raw_http(&mut entered);
    let id = entered.id.clone();
    let witness_dest = T14Allowance::parse("tcp://gate-ok.example:443").unwrap();
    let _answer_at = t14_answer_session(&mut entered.prompt, visible_at);
    entered.refusals.with_session(|session| {
        let book = session.book().expect("activated");
        let state = book
            .states
            .get(&(T14Surface::Prompt, id.clone(), Ordinal(2)))
            .cloned();
        assert!(
            matches!(
                state,
                Some(AttemptState::Answered {
                    op: Some(_),
                    scope: AllowanceScope::Project,
                    kind: AnswerKind::CountScoped
                })
            ),
            "answer commit commits without any raw authority recheck: {state:?}"
        );
    });
    assert_eq!(
        entered.prompt.relay.phase_name(),
        "granting",
        "answer enters Granting even after raw drift"
    );
    let mut saw_grant = false;
    while let Some(outbound) = entered.prompt.take_outbound_if(|_| true) {
        if matches!(outbound, relay::Outbound::Grant(_)) {
            saw_grant = true;
        }
    }
    assert!(saw_grant, "answer enqueues the grant after commit");
    let signals = entered.prompt.relay.drain_signals();
    assert!(signals.iter().any(|signal| matches!(
                signal,
     PromptSignal::Answered { entry_id,.. } if entry_id == &id
    )));
    assert!(
        !entered.allowances.answered(&witness_dest),
        "no allowance written at answer commit"
    );
}

#[tokio::test(start_paused = true)]
async fn post_handoff_http_host_retry_raw_drift_renders_refusal_result() {
    use crate::allowances::{AllowanceScope, GrantResult, PromptGrant};

    // Drift leg: legitimate first-frame handoff, then same-key HTTP Host retry.
    let mut entered = t14_enter_projected("gate-ok.example", "203.0.113.10", "203.0.113.20");
    let visible_at = t14_make_visible(&mut entered);
    t14_drift_raw_http(&mut entered);
    let witness_dest = T14Allowance::parse("tcp://gate-ok.example:443").unwrap();
    let _answer_at = t14_answer_session(&mut entered.prompt, visible_at);
    assert_eq!(entered.prompt.relay.phase_name(), "granting");
    let mut request = None;
    while let Some(outbound) = entered.prompt.take_outbound_if(|_| true) {
        if let relay::Outbound::Grant(grant_request) = outbound {
            request = Some(grant_request);
        }
    }
    let request = request.expect("Granting enqueued request");
    let done = entered
        .prompt
        .start_grant(request)
        .await
        .expect("grant task completes");
    // The unchanged submit gate resolves raw and refuses; relay renders that
    // existing refusal result in the matching Granting/result phase.
    match &done.outcome {
        crate::access_prompt::GrantOutcome::Settled(PromptGrant::Reached(
            GrantResult::Refused { reason },
        )) => {
            let message = format!("{reason:?}");
            assert!(
                message.contains("PlainHttpHostname") || message.contains("plain HTTP"),
                "raw resolution refusal: {message}"
            );
        }
        _ => panic!("expected raw refusal result"),
    }
    entered.prompt.granted(done, tokio::time::Instant::now());
    assert!(
        !entered.allowances.answered(&witness_dest),
        "refused grant writes no allowance"
    );
    let mut result_bytes = Vec::new();
    while let Some(outbound) = entered.prompt.take_outbound_if(|_| true) {
        if let relay::Outbound::Frame(relay::OutputItem::Takeover {
            step: relay::Step::Redraw,
            bytes,
            ..
        }) = outbound
        {
            result_bytes.extend_from_slice(&bytes);
        }
    }
    let rendered = String::from_utf8_lossy(&result_bytes);
    assert!(
        rendered.contains("refused:") && rendered.contains("plain HTTP"),
        "existing refusal result frame rendered: {rendered:?}"
    );

    // Genuine positive control without drift writes the allowance once.
    let mut ok = t14_enter_projected("positive.example", "203.0.113.40", "203.0.113.41");
    let visible_ok = t14_make_visible(&mut ok);
    let positive_dest = T14Allowance::parse("tcp://positive.example:443").unwrap();
    let _ = t14_answer_session(&mut ok.prompt, visible_ok);
    let mut request = None;
    while let Some(outbound) = ok.prompt.take_outbound_if(|_| true) {
        if let relay::Outbound::Grant(grant_request) = outbound {
            assert!(request.is_none(), "grant enqueued once");
            request = Some(grant_request);
        }
    }
    let done = ok
        .prompt
        .start_grant(request.expect("positive Granting request"))
        .await
        .expect("grant task");
    match &done.outcome {
        crate::access_prompt::GrantOutcome::Settled(PromptGrant::Reached(result)) => {
            assert!(
                result.allowed().is_some(),
                "positive control grants once: {result:?}"
            );
        }
        _ => panic!("expected positive grant"),
    }
    ok.prompt.granted(done, tokio::time::Instant::now());
    assert!(
        ok.allowances.answered(&positive_dest),
        "genuine positive control writes the allowance once"
    );
    let _ = AllowanceScope::Session;
}

// ---------------------------------------------------------------------------
// #915 T15: cut/answer/authorized-grant linearization barriers
// ---------------------------------------------------------------------------

fn t15_answer_thread(
    mut prompt: Prompt,
    visible_at: Instant,
    keys: Vec<u8>,
) -> std::thread::JoinHandle<Prompt> {
    let target = crate::access_prompt::prompt_test_gates::thread_target();
    std::thread::spawn(move || {
        crate::access_prompt::prompt_test_gates::set_thread_target(target);
        let at = visible_at + relay::SETTLE_MS + Duration::from_millis(2);
        let mut epoch = 2u64;
        for key in keys {
            prompt.host_input(
                relay::HostChunk {
                    bytes: vec![key],
                    epoch,
                },
                at,
            );
            epoch += 1;
        }
        prompt.host_input(
            relay::HostChunk {
                bytes: b"\r".to_vec(),
                epoch,
            },
            at,
        );
        prompt
    })
}

fn t15_cut_both(refusals: &Arc<crate::refusal::feed::LiveRefusals>, name: &str) {
    let canonical = match T14Allowance::parse(&format!("tcp://{name}:443")).unwrap() {
        T14Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    refusals.cut(T14Surface::Prompt, &canonical);
    refusals.cut(T14Surface::Desktop, &canonical);
}

#[tokio::test(start_paused = true)]
async fn cut_wins_answer_commit_deny_never_and_authorized_grant() {
    use crate::access_prompt::prompt_test_gates::{self, Point};
    use crate::allowances::handoff_test_gates;
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{ExcludeReason, Ordinal};

    // Deny variants: validation runs first, cut wins before stage/try_begin at
    // the AnswerBeforeCommit barrier. No Answered/signal/grant/suppression,
    // question withdrawn.
    for (label, keys) in [
        ("d", vec![b'd']),
        ("empty", vec![]),
        ("esc", vec![0x1b]),
        ("ctrl-c", vec![0x03]),
    ] {
        let f = draw_projected_question("cut-deny.example", "203.0.113.20");
        let id = f.id.clone();
        let refusals = Arc::clone(&f.refusals);
        let gate = prompt_test_gates::arm(Point::AnswerBeforeCommit);
        let worker = t15_answer_thread(f.prompt, f.visible_at, keys);
        gate.wait_reached();
        t15_cut_both(&refusals, "cut-deny.example");
        gate.release();
        let mut prompt = worker.join().expect("answer thread");
        assert_eq!(
            refusals.with_session(|session| session
                .book()
                .unwrap()
                .states
                .get(&(T14Surface::Prompt, id.clone(), Ordinal(2)))
                .cloned()),
            Some(crate::refusal::announcement::AttemptState::Excluded {
                reason: ExcludeReason::Cut
            }),
            "{label}: cut wins Prompt"
        );
        assert_eq!(
            refusals.with_session(|session| session
                .book()
                .unwrap()
                .states
                .get(&(T14Surface::Desktop, id.clone(), Ordinal(2)))
                .cloned()),
            Some(crate::refusal::announcement::AttemptState::Excluded {
                reason: ExcludeReason::Cut
            }),
            "{label}: cut wins Desktop"
        );
        let signals = prompt.relay.drain_signals();
        assert!(
            !signals.iter().any(|signal| matches!(
                signal,
                PromptSignal::Answered { .. } | PromptSignal::AlreadyAnswered { .. }
            )),
            "{label}: no answer signal after cut wins: {signals:?}"
        );
        let mut grant = false;
        while let Some(outbound) = prompt.take_outbound_if(|_| true) {
            if matches!(outbound, relay::Outbound::Grant(_)) {
                grant = true;
            }
        }
        assert!(!grant, "{label}: no grant after cut wins");
        assert!(
            prompt.relay.phase_name() != "asking",
            "{label}: question withdrawn (phase {})",
            prompt.relay.phase_name()
        );
        refusals.with_session(|session| {
            let receipts = session.cold_ledger(T14Surface::Prompt).receipts(&id);
            assert!(
                receipts.is_none()
                    || receipts
                        .map(|r| r.answered.is_empty() && r.declined.is_empty())
                        .unwrap_or(true),
                "{label}: no answer/decline/suppression receipt after cut"
            );
            assert!(
                session
                    .cold_ledger(T14Surface::Prompt)
                    .destinations
                    .is_empty(),
                "{label}: no never suppression recorded"
            );
        });
    }

    // Never: barrier after the authoritative-answer guard check but before the
    // live commit. Cut removes covered attempts first; no suppression/grant.
    let f = draw_projected_question("cut-never.example", "203.0.113.21");
    let id = f.id.clone();
    let refusals = Arc::clone(&f.refusals);
    let gate = handoff_test_gates::arm(handoff_test_gates::Point::BeforeLiveCommit);
    let worker = t15_answer_thread(f.prompt, f.visible_at, vec![b'n']);
    gate.wait_reached();
    t15_cut_both(&refusals, "cut-never.example");
    gate.release();
    let mut prompt = worker.join().expect("never answer thread");
    assert_eq!(
        refusals.with_session(|session| session
            .book()
            .unwrap()
            .states
            .get(&(T14Surface::Prompt, id.clone(), Ordinal(2)))
            .cloned()),
        Some(crate::refusal::announcement::AttemptState::Excluded {
            reason: ExcludeReason::Cut
        })
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            PromptSignal::Answered { .. } | PromptSignal::AlreadyAnswered { .. }
        )),
        "never answer loses when cut wins before live commit: {signals:?}"
    );
    refusals.with_session(|session| {
        assert!(
            session
                .cold_ledger(T14Surface::Prompt)
                .destinations
                .is_empty()
        );
        assert!(
            session
                .cold_ledger(T14Surface::Prompt)
                .receipts(&id)
                .is_none_or(|r| r.answered.is_empty())
        );
    });
    let mut grant = false;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if matches!(outbound, relay::Outbound::Grant(_)) {
            grant = true;
        }
    }
    assert!(!grant);

    // Previously authorized grant remains; a cut never revokes or duplicates it.
    let (grant_feed, _grant_root) = feed();
    let grant_allowances = Arc::clone(&grant_feed.allowances);
    let preauth = T14Allowance::parse("tcp://preauth.example:443").unwrap();
    let granted = grant_allowances
        .grant(
            Some("tcp://preauth.example:443"),
            crate::allowances::AllowanceScope::Project,
            0,
        )
        .await;
    assert!(
        granted.allowed().is_some(),
        "preauthorized grant: {granted:?}"
    );
    assert!(grant_allowances.answered(&preauth));
    let unrelated = match T14Allowance::parse("tcp://unrelated.example:443").unwrap() {
        T14Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    grant_feed.refusals.cut(T14Surface::Prompt, &unrelated);
    assert!(
        grant_allowances.answered(&preauth),
        "cut never revokes a previously authorized grant"
    );
}

#[tokio::test(start_paused = true)]
async fn answer_commit_wins_cut_grants_and_never_survive() {
    use crate::access_prompt::prompt_test_gates::{self, Point};
    use crate::allowances::{GrantResult, PromptGrant};
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{AnswerKind, AttemptState, Ordinal};

    // Grant leg: commit wins from the AnswerAfterCommit barrier; the cut during
    // the barrier cannot revoke it and toggles no grant/signal duplication.
    let f = draw_projected_question("win-grant.example", "203.0.113.22");
    let id = f.id.clone();
    let refusals = Arc::clone(&f.refusals);
    let allowances = Arc::clone(&f.allowances);
    let gate = prompt_test_gates::arm(Point::AnswerAfterCommit);
    let worker = t15_answer_thread(f.prompt, f.visible_at, vec![b'p']);
    gate.wait_reached();
    // Commit already won: cut now cannot revoke the Answered state.
    t15_cut_both(&refusals, "win-grant.example");
    refusals.with_session(|session| {
        let state = session
            .book()
            .unwrap()
            .states
            .get(&(T14Surface::Prompt, id.clone(), Ordinal(2)))
            .cloned();
        assert!(
            matches!(state, Some(AttemptState::Answered { .. })),
            "committed answer survives later cut: {state:?}"
        );
    });
    gate.release();
    let mut prompt = worker.join().expect("grant answer thread");
    refusals.with_session(|session| {
        let prompt_state = session
            .book()
            .unwrap()
            .states
            .get(&(T14Surface::Prompt, id.clone(), Ordinal(2)))
            .cloned();
        let desk_state = session
            .book()
            .unwrap()
            .states
            .get(&(T14Surface::Desktop, id.clone(), Ordinal(2)))
            .cloned();
        assert!(
            matches!(
                prompt_state,
                Some(AttemptState::Answered { op: Some(_), .. })
            ),
            "answer committed once: {prompt_state:?}"
        );
        assert!(
            matches!(desk_state, Some(AttemptState::Answered { op: Some(_), .. })),
            "cross-surface answer committed once: {desk_state:?}"
        );
    });
    let signals = prompt.relay.drain_signals();
    assert_eq!(
        signals
            .iter()
            .filter(|signal| matches!(signal, PromptSignal::Answered { .. }))
            .count(),
        1,
        "answer signaled exactly once: {signals:?}"
    );
    let mut request = None;
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let relay::Outbound::Grant(grant_request) = outbound {
            assert!(request.is_none(), "grant enqueued once");
            request = Some(grant_request);
        }
    }
    let done = prompt
        .start_grant(request.expect("grant request"))
        .await
        .expect("grant task");
    match &done.outcome {
        crate::access_prompt::GrantOutcome::Settled(PromptGrant::Reached(result)) => {
            assert!(result.allowed().is_some(), "result normal: {result:?}");
        }
        _ => panic!("expected normal grant result"),
    }
    prompt.granted(done, tokio::time::Instant::now());
    let destination = T14Allowance::parse("tcp://win-grant.example:443").unwrap();
    assert!(allowances.answered(&destination), "grant applied once");
    let mut result_frames = Vec::new();
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        if let relay::Outbound::Frame(relay::OutputItem::Takeover {
            step: relay::Step::Redraw,
            bytes,
            ..
        }) = outbound
        {
            result_frames.extend_from_slice(&bytes);
        }
    }
    let rendered = String::from_utf8_lossy(&result_frames);
    assert!(
        rendered.contains("allowed") || rendered.contains("recorded"),
        "normal result frame: {rendered:?}"
    );

    // Never leg: commit wins, suppression persists after the cut and a future
    // matching attempt is not offered again.
    let f = draw_projected_question("win-never.example", "203.0.113.23");
    let id = f.id.clone();
    let refusals = Arc::clone(&f.refusals);
    let gate = prompt_test_gates::arm(Point::AnswerAfterCommit);
    let worker = t15_answer_thread(f.prompt, f.visible_at, vec![b'n']);
    gate.wait_reached();
    t15_cut_both(&refusals, "win-never.example");
    gate.release();
    let mut prompt = worker.join().expect("never win thread");
    let signals = prompt.relay.drain_signals();
    assert_eq!(
        signals
            .iter()
            .filter(|signal| matches!(
                signal,
                PromptSignal::Answered {
                    suppress_destination: true,
                    ..
                }
            ))
            .count(),
        1,
        "never signaled once: {signals:?}"
    );
    let never_dest = T14Allowance::parse("tcp://win-never.example:443").unwrap();
    refusals.with_session(|session| {
        assert!(
            session
                .cold_ledger(T14Surface::Prompt)
                .destinations
                .iter()
                .any(|receipt| {
                    receipt.kind
                        == crate::refusal::announcement::DestinationReceiptKind::NeverSuppressed
                        && receipt.destination == never_dest
                }),
            "never destination receipt persists across cut"
        );
        let book = session.book().unwrap();
        assert!(matches!(
            book.states
                .get(&(T14Surface::Prompt, id.clone(), Ordinal(2))),
            Some(AttemptState::Answered {
                kind: AnswerKind::StopAskingNever,
                ..
            })
        ));
    });
    // Complete restore, then a future matching retry must not be offered.
    while let Some(outbound) = prompt.take_outbound_if(|_| true) {
        let _ = outbound;
    }
    let g = prompt.generation();
    prompt.written(g, f.visible_at);
    t14_ingest(
        &refusals,
        5,
        microsandbox::logs::RefusalSite::TlsSni,
        microsandbox::logs::NameSource::Sni,
        "203.0.113.24",
        "win-never.example",
        3,
    );
    let snapshot = refusals.snapshot();
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap()
        .clone();
    let later = f.visible_at + Duration::from_secs(5);
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        later,
    );
    prompt.drain_signals();
    let after = prompt.relay.drain_signals();
    assert!(
        !after.iter().any(|signal| matches!(
            signal,
            PromptSignal::Queued { .. } | PromptSignal::Cutting { .. } | PromptSignal::Shown { .. }
        )),
        "future attempt on never-suppressed destination not offered: {after:?}"
    );
    assert!(!prompt.wants_host_input());
    let _ = GrantResult::Refused {
        reason: crate::allowances::GrantRefusalReason::SessionEnding,
    };

    // Unrelated cut before a normal answer is not Stale (coverage continuity,
    // not global epoch equality).
    let f = draw_projected_question("normal-retry.example", "203.0.113.25");
    let id = f.id.clone();
    let unrelated = match T14Allowance::parse("tcp://unrelated.example:443").unwrap() {
        T14Allowance::Hostname(host) => host.into_request_parts().0,
        _ => panic!("hostname"),
    };
    f.refusals.cut(T14Surface::Prompt, &unrelated);
    let mut prompt = f.prompt;
    let answer_at = f.visible_at + relay::SETTLE_MS + Duration::from_millis(2);
    prompt.host_input(
        relay::HostChunk {
            bytes: b"d".to_vec(),
            epoch: 2,
        },
        answer_at,
    );
    prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        answer_at,
    );
    f.refusals.with_session(|session| {
        assert!(
            matches!(
                session
                    .book()
                    .unwrap()
                    .states
                    .get(&(T14Surface::Prompt, id.clone(), Ordinal(2))),
                Some(AttemptState::Answered { .. })
            ),
            "unrelated cut does not invalidate staged retry"
        );
    });
}

#[tokio::test(start_paused = true)]
async fn affected_handoff_fences_authoritative_answer_before_commit() {
    use crate::allowances::{GrantResult, PromptGrant};
    use crate::notify::PromptSignal;
    use crate::refusal::announcement::{AnswerKind, AttemptState, Ordinal};

    let mut f = draw_projected_question("auth-answer.example", "203.0.113.26");
    let id = f.id.clone();
    let destination = T14Allowance::parse("tcp://auth-answer.example:443").unwrap();
    // Suspend the prompt while the grant completes for the covered destination.
    let grant = f
        .allowances
        .grant_unless_answered(
            &f.refusals,
            &id,
            crate::allowances::AllowanceScope::Project,
            0,
        )
        .await;
    match grant {
        PromptGrant::Reached(result) => assert!(
            !matches!(result, GrantResult::Refused { .. }),
            "grant completes before affected handoff: {result:?}"
        ),
        other => panic!("expected completed grant, got {other:?}"),
    }
    assert!(f.allowances.answered(&destination));

    // Release: the answer commit fence observes the authoritative answer and
    // marks AlreadyAnswered; it never stages/posts/grants again.
    let answer_at = f.visible_at + relay::SETTLE_MS + Duration::from_millis(2);
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"p".to_vec(),
            epoch: 2,
        },
        answer_at,
    );
    f.prompt.host_input(
        relay::HostChunk {
            bytes: b"\r".to_vec(),
            epoch: 3,
        },
        answer_at,
    );
    let signals = f.prompt.relay.drain_signals();
    assert!(
        signals
            .iter()
            .any(|signal| matches!(signal, PromptSignal::AlreadyAnswered { .. })),
        "authoritative answer closes as AlreadyAnswered: {signals:?}"
    );
    assert!(
        !signals
            .iter()
            .any(|signal| matches!(signal, PromptSignal::Answered { .. })),
        "no new answer granted after authoritative answer: {signals:?}"
    );
    let mut grant_queued = false;
    let mut frames = Vec::new();
    while let Some(outbound) = f.prompt.take_outbound_if(|_| true) {
        match outbound {
            relay::Outbound::Grant(_) => grant_queued = true,
            relay::Outbound::Frame(relay::OutputItem::Takeover { bytes, .. }) => {
                frames.extend_from_slice(&bytes)
            }
            _ => {}
        }
    }
    assert!(!grant_queued, "no second grant enqueued");
    assert!(
        !String::from_utf8_lossy(&frames).contains("allowed"),
        "no granted result frame"
    );
    f.refusals.with_session(|session| {
        let book = session.book().expect("activated");
        for surface in [T14Surface::Prompt, T14Surface::Desktop] {
            let state = book.states.get(&(surface, id.clone(), Ordinal(2))).cloned();
            assert!(
                matches!(
                    state,
                    Some(AttemptState::Answered {
                        kind: AnswerKind::AlreadyAnswered,
                        ..
                    })
                ),
                "{surface:?} marked AlreadyAnswered by the fence: {state:?}"
            );
        }
        let receipts = session
            .cold_ledger(T14Surface::Prompt)
            .receipts(&id)
            .expect("prompt AlreadyAnswered receipt");
        assert!(receipts.answered.iter().any(|receipt| matches!(
            receipt.kind,
            crate::refusal::announcement::ColdReceiptKind::Answer {
                answer: AnswerKind::AlreadyAnswered,
                ..
            }
        )));
        assert!(
            session
                .cold_ledger(T14Surface::Prompt)
                .destinations
                .iter()
                .any(|receipt| {
                    receipt.kind
                        == crate::refusal::announcement::DestinationReceiptKind::AlreadyAnswered
                        && receipt.destination == destination
                })
        );
    });
    assert_ne!(
        f.prompt.relay.phase_name(),
        "asking",
        "authoritative answer withdrew the affected question"
    );
}

// ---------------------------------------------------------------------------
// #916: session ignore on the in-terminal prompt (pre-Enter vs visible)
// ---------------------------------------------------------------------------

fn p_ign(name: &str) -> crate::ignores::IgnoredName {
    crate::ignores::IgnoredName::parse(name).unwrap()
}

fn p_record_id(seed: u8) -> crate::ignores::RecordId {
    crate::ignores::RecordId::parse(&format!("{seed:02x}").repeat(16)).unwrap()
}

fn p_deliver_latest(
    prompt: &mut Prompt,
    refusals: &Arc<crate::refusal::feed::LiveRefusals>,
    now: Instant,
) {
    let snapshot = refusals.snapshot();
    let entry = snapshot.entries[0].clone();
    prompt.handle_feed(
        FeedEvent::Refusal(Ok(crate::refusal::Update {
            rev: snapshot.rev,
            entry: Some(Box::new(entry)),
            suppressed: snapshot.suppressed,
            lost: snapshot.lost,
            gap: snapshot.gap,
        })),
        now,
    );
}

fn p_drain_frames(prompt: &mut Prompt) -> Vec<relay::Outbound> {
    let mut out = Vec::new();
    while let Some(item) = prompt.take_outbound_if(|_| true) {
        out.push(item);
    }
    out
}

#[tokio::test(start_paused = true)]
async fn p_ignore_after_frame_accepted_before_ack_keeps_question_visible() {
    use crate::refusal::announcement::{AttemptState, FrameTag, Ordinal, Surface};
    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let mut prompt =
        Prompt::start_with_routes(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    let mut dirty = false;
    assert!(
        refusals
            .ingest(
                &crate::refusal::tests::sni(1, "p-accept.example", 443),
                &mut dirty,
                0,
            )
            .is_some()
    );
    let id = refusals.snapshot().entries[0].id.clone();
    p_deliver_latest(&mut prompt, &refusals, now);
    let _ = p_drain_frames(&mut prompt);
    let g = prompt.generation();
    prompt.frame_accepted(
        g,
        relay::Step::Enter {
            screen: crate::access_prompt::vt::Screen::Main,
        },
    );
    let result = refusals.apply_session_ignore(&p_ign("p-accept.example"), &p_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    prompt.reconcile(now + Duration::from_millis(2));
    assert_eq!(
        prompt.relay.active_ids(),
        vec![id.clone()],
        "an accepted Enter frame is past the pre-Enter cancel boundary"
    );
    refusals.with_session(|session| {
        let book = session.book().expect("active");
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(AttemptState::Staged {
                frame: FrameTag::Reserved(_),
                ..
            })
        ));
        assert!(
            book.ignore_pending
                .contains(&(Surface::Prompt, id.clone(), Ordinal(1)))
        );
    });
    prompt.written(g, now + Duration::from_millis(3));
    assert!(
        !matches!(prompt.relay.phase_name(), "restoring" | "idle"),
        "writer ack keeps the accepted question, phase {}",
        prompt.relay.phase_name()
    );
    assert_eq!(prompt.relay.active_ids(), vec![id.clone()]);
    refusals.with_session(|session| {
        let book = session.book().expect("active");
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
    });
    let signals = prompt.relay.drain_signals();
    assert!(
        !signals
            .iter()
            .any(|signal| matches!(signal, crate::notify::PromptSignal::Declined { .. })),
        "ignore after writer acceptance never emits Declined: {signals:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn p1_ignore_before_enter_cancels_unsent_question_and_releases_held_bytes() {
    use crate::refusal::announcement::{AttemptState, ExcludeReason, FrameTag, Ordinal, Surface};
    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let mut prompt =
        Prompt::start_with_routes(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    let mut dirty = false;
    assert!(
        refusals
            .ingest(
                &crate::refusal::tests::sni(1, "p1.example", 443),
                &mut dirty,
                0,
            )
            .is_some()
    );
    let id = refusals.snapshot().entries[0].id.clone();
    p_deliver_latest(&mut prompt, &refusals, now);
    let frames = p_drain_frames(&mut prompt);
    assert!(
        frames.iter().any(|item| matches!(
            item,
            relay::Outbound::Frame(relay::OutputItem::Takeover {
                step: relay::Step::Enter { .. },
                ..
            })
        )),
        "Enter frame is queued but not accepted: {frames:?}"
    );
    let _ = prompt.relay.drain_signals();
    let result = refusals.apply_session_ignore(&p_ign("p1.example"), &p_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    prompt.reconcile(now + Duration::from_millis(2));
    assert!(
        prompt.relay.active_ids().is_empty(),
        "solely named pre-Enter question is cancelled"
    );
    let book_state = refusals.with_session(|session| {
        let book = session.book().expect("projection active");
        assert!(
            !book
                .states
                .values()
                .any(|state| matches!(state, AttemptState::Staged { .. })),
            "Book holds no Staged attempt after the pre-Enter cancel"
        );
        book.states
            .get(&(Surface::Prompt, id.clone(), Ordinal(1)))
            .cloned()
    });
    assert_eq!(
        book_state,
        Some(AttemptState::Excluded {
            reason: ExcludeReason::Ignore
        })
    );
    let signals = prompt.relay.drain_signals();
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            crate::notify::PromptSignal::Declined { .. }
                | crate::notify::PromptSignal::Shown { .. }
        )),
        "ignore cancel emits no Declined/Shown: {signals:?}"
    );
    assert!(
        !matches!(
            refusals.hint_gate().lock().phase,
            crate::refusal::announcement::HintPhase::Claimed
        ),
        "ignore cancel does not claim the hint"
    );
    let _ = FrameTag::Queued;
}

#[tokio::test(start_paused = true)]
async fn p2_p8_ignore_after_enter_acceptance_keeps_visible_question_and_close_is_excluded_ignore() {
    use crate::refusal::announcement::{AttemptState, ExcludeReason, FrameTag, Ordinal, Surface};
    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let mut prompt =
        Prompt::start_with_routes(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let now = Instant::now();
    let mut dirty = false;
    assert!(
        refusals
            .ingest(
                &crate::refusal::tests::sni(1, "p2.example", 443),
                &mut dirty,
                0,
            )
            .is_some()
    );
    let id = refusals.snapshot().entries[0].id.clone();
    p_deliver_latest(&mut prompt, &refusals, now);
    let _ = p_drain_frames(&mut prompt);
    let enter_at = now + Duration::from_millis(2);
    let g = prompt.generation();
    prompt.written(g, enter_at);
    let visible_at = enter_at + relay::CPR_WAIT + Duration::from_millis(1);
    prompt.handle_deadline(visible_at);
    prompt.input_flushed(1, visible_at);
    assert!(
        prompt.wants_host_input(),
        "question is visible and answerable"
    );
    let _ = prompt.relay.drain_signals();
    let result = refusals.apply_session_ignore(&p_ign("p2.example"), &p_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    prompt.reconcile(visible_at + Duration::from_millis(1));
    assert_eq!(
        prompt.relay.active_ids(),
        vec![id.clone()],
        "a question past the Enter acceptance boundary stays visible"
    );
    assert!(prompt.wants_host_input(), "still answerable");
    refusals.with_session(|session| {
        let book = session.book().expect("active");
        assert!(matches!(
            book.states.get(&(Surface::Prompt, id.clone(), Ordinal(1))),
            Some(AttemptState::Staged {
                frame: FrameTag::Visible,
                ..
            })
        ));
        assert!(
            book.ignore_pending
                .contains(&(Surface::Prompt, id.clone(), Ordinal(1)))
        );
    });
    let signals = prompt.relay.drain_signals();
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            crate::notify::PromptSignal::Declined { .. }
                | crate::notify::PromptSignal::Answered { .. }
        )),
        "visible ignore emits no fake decline/answer: {signals:?}"
    );
    // Closing without an answer (timeout) releases named attempts as Excluded
    // Ignore, never Owed or Withdrawn.
    prompt.handle_deadline(visible_at + relay::PROMPT_TIMEOUT + Duration::from_millis(2));
    let _ = p_drain_frames(&mut prompt);
    refusals.with_session(|session| {
        let book = session.book().expect("active");
        assert_eq!(
            book.states
                .get(&(Surface::Prompt, id.clone(), Ordinal(1)))
                .cloned(),
            Some(AttemptState::Excluded {
                reason: ExcludeReason::Ignore
            }),
            "close without answer maps ignore-pending to Excluded Ignore"
        );
    });
}

#[tokio::test(start_paused = true)]
async fn p_ac5_slow_subscriber_replay_after_unignore_cannot_reannounce_cancelled_attempt() {
    let (feed, _root) = feed();
    let refusals = Arc::clone(&feed.refusals);
    let mut prompt =
        Prompt::start_with_routes(feed, Size { rows: 30, cols: 80 }, relay::Timings::default());
    let (_read, mut slow) = refusals.subscribe_announcements(
        crate::refusal::announcement::Surface::Prompt,
        crate::refusal::announcement::Start::First,
    );
    let now = Instant::now();
    let mut dirty = false;
    assert!(
        refusals
            .ingest(
                &crate::refusal::tests::sni(1, "replay.example", 443),
                &mut dirty,
                0,
            )
            .is_some()
    );
    let id = refusals.snapshot().entries[0].id.clone();
    let old_event = slow.try_next().expect("the first update is buffered");
    prompt.handle_feed(FeedEvent::Announcement(old_event.clone()), now);
    assert_eq!(prompt.relay.active_ids(), vec![id.clone()]);
    let ignored = refusals.apply_session_ignore(&p_ign("replay.example"), &p_record_id(1), None);
    assert!(matches!(
        ignored,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    let ignore_event = slow.try_next().expect("the cancel event is buffered");
    prompt.handle_feed(
        FeedEvent::Announcement(ignore_event),
        now + Duration::from_millis(2),
    );
    assert!(
        prompt.relay.active_ids().is_empty(),
        "cancel hides the question"
    );
    let _ = prompt.relay.drain_signals();
    let removed = refusals.remove_session_ignore(&p_ign("replay.example"), &p_record_id(2));
    assert!(matches!(
        removed,
        crate::ignores::SessionUnignoreResult::Removed { .. }
    ));
    // The slow subscriber replays its old update after unignore: version and
    // live exclusion keep the cancelled attempt from reappearing.
    prompt.handle_feed(
        FeedEvent::Announcement(old_event),
        now + Duration::from_millis(4),
    );
    assert!(
        prompt.relay.active_ids().is_empty(),
        "replayed old update cannot re-announce the cancelled attempt"
    );
    let replay_signals = prompt.relay.drain_signals();
    assert!(
        !replay_signals.iter().any(|signal| matches!(
            signal,
            crate::notify::PromptSignal::Queued { .. } | crate::notify::PromptSignal::Shown { .. }
        )),
        "replay emits no offer signal: {replay_signals:?}"
    );
    // A genuinely new attempt after unignore is offered once with count 1.
    assert!(
        refusals
            .ingest(
                &crate::refusal::tests::sni(2, "replay.example", 443),
                &mut dirty,
                0,
            )
            .is_some()
    );
    let new_event = slow.try_next().expect("the new attempt event");
    prompt.handle_feed(
        FeedEvent::Announcement(new_event),
        now + relay::RELEASE_GAP + Duration::from_millis(10),
    );
    assert_eq!(prompt.relay.active_ids(), vec![id.clone()]);
    let frames = p_drain_frames(&mut prompt);
    let bytes: Vec<u8> = frames
        .into_iter()
        .flat_map(|outbound| match outbound {
            relay::Outbound::Frame(relay::OutputItem::Takeover { bytes, .. }) => bytes,
            _ => Vec::new(),
        })
        .collect();
    let rendered = String::from_utf8_lossy(&bytes);
    assert!(rendered.contains("Refused 1 time(s)"), "{rendered:?}");
    assert!(
        !rendered.contains("Refused 2 time(s)"),
        "lifetime totals never resurrect the excluded attempt: {rendered:?}"
    );
}
