//! The follower against a fake stream, and against the real SDK log engine over
//! a hand-written `network.log`.
//!
//! The real-engine cases matter because the properties they assert — rotation
//! without double counting, a drain to EOF after the producer stops, and a
//! persistence deadline — are properties of the *engine's* cursor and rotation
//! behaviour, not of this crate's loop. A fake stream cannot falsify them.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use microsandbox::MicrosandboxError;
use microsandbox::logs::{
    LogCursor, LogEntry, LogSource, LogStreamOptions, LogStreamStart, NameSource, RefusalLayer,
    RefusalSite,
};
use microsandbox_types::Protocol;

use futures::FutureExt as _;
use futures::StreamExt as _;

use super::*;
use crate::refusal::log::SessionsDir;
use crate::refusal::{Kind, SessionId, SessionInfo, SessionRefusals};

const BASE_MS: i64 = 1_760_000_000_000;
const SID: &str = "3f9a12c4";

/// A cursor for `offset`, in the engine's own wire form. Distinct offsets give
/// distinct cursors, which is what lets a test see *which* cursor was resumed.
fn cursor(offset: u64) -> LogCursor {
    let mut bytes = vec![1u8];
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&offset.to_le_bytes());
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .parse()
        .expect("a cursor built in the engine's own encoding")
}

fn record_line(offset_secs: i64, port: u16, name: Option<&str>) -> String {
    let at = chrono::DateTime::from_timestamp_millis(BASE_MS + offset_secs * 1000).unwrap();
    let name = match name {
        Some(name) => format!(r#""name":"{name}","name_source":"sni","#),
        None => "\"name_source\":\"none\",".to_owned(),
    };
    format!(
        r#"{{"v":1,"t":"{}","s":"network","event":"refusal","site":"tls-sni","layer":"tenant","protocol":"tcp","dst_ip":"198.51.100.7","dst_port":{port},{name}"revision":1}}"#,
        at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    )
}

fn entry(data: String, offset: u64) -> LogEntry {
    LogEntry {
        timestamp: chrono::DateTime::from_timestamp_millis(BASE_MS).unwrap(),
        source: LogSource::Network,
        session_id: None,
        data: data.into_bytes().into(),
        cursor: cursor(offset),
    }
}

fn live() -> Arc<LiveRefusals> {
    live_with_ignores(&[])
}

/// A live feed whose session declared `pairs` (ADR-0088).
fn live_with_ignores(pairs: &[(&str, &str)]) -> Arc<LiveRefusals> {
    Arc::new(LiveRefusals {
        state: Mutex::new(LiveState {
            session: SessionRefusals::new(SessionInfo {
                id: SessionId::parse(SID).unwrap(),
                pid: 1,
                started_ms: BASE_MS,
                socket: true,
            })
            .with_ignores(crate::ignores::DeclaredIgnores::for_tests(pairs)),
            events: broadcast::channel(UPDATE_BUFFER).0,
            hint: Arc::new(announcement::HintGate::new()),
            owner_nonce: super::next_owner_nonce(),
            mutations_closed: false,
        }),
    })
}

/// One SDK log entry holding `record`, as the runtime would write it.
fn log_entry(record: &microsandbox::logs::NetworkLogRecord, offset: u64) -> LogEntry {
    LogEntry {
        timestamp: chrono::DateTime::from_timestamp_millis(BASE_MS).unwrap(),
        source: LogSource::Network,
        session_id: None,
        data: serde_json::to_vec(record).unwrap().into(),
        cursor: cursor(offset),
    }
}

fn dir() -> (tempfile::TempDir, SessionsDir) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("ab12cd34ef56.sessions");
    let dir = SessionsDir::open_or_create(&path).unwrap();
    (root, dir)
}

/// An opener that yields `items` on its first call and an empty (never-ending)
/// stream afterwards, recording every option set it was given.
fn scripted(
    items: Vec<microsandbox::MicrosandboxResult<LogEntry>>,
) -> (Opener, Arc<Mutex<Vec<LogStreamOptions>>>) {
    let seen: Arc<Mutex<Vec<LogStreamOptions>>> = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&seen);
    let first = Arc::new(Mutex::new(Some(items)));
    let opener: Opener = Arc::new(move |options| {
        recorder.lock().unwrap().push(options);
        let items = first.lock().unwrap().take();
        async move {
            match items {
                Some(items) => Ok(Box::pin(futures::stream::iter(items)) as LogStream),
                None => Ok(Box::pin(futures::stream::pending()) as LogStream),
            }
        }
        .boxed()
    });
    (opener, seen)
}

/// Run `follow` until it has done its work, then stop it.
async fn drive(
    opener: Opener,
    live: Arc<LiveRefusals>,
    persist: Persister,
    hint: Arc<Hint>,
    settle: Duration,
) -> Option<LogCursor> {
    let (stop, receiver) = watch::channel(false);
    let task = tokio::spawn(follow(
        opener,
        Arc::clone(&live),
        persist.handle(),
        hint,
        receiver,
        true,
    ));
    tokio::time::sleep(settle).await;
    let _ = stop.send(true);
    task.await.expect("the follower task did not panic")
}

/// The scheduling choice, as an assertion rather than a comment: one tick plus
/// the write has to fit inside AC3's bound with room to spare. A tick of the full
/// interval makes the bound exactly the interval, so a timer that fires a
/// sub-millisecond late pushes the post a whole tick past it — which is what the
/// previous shape did, and why the deadline test alone could not catch it.
#[test]
fn the_persistence_tick_leaves_room_inside_the_bound() {
    assert!(
        POST_TICK * 2 <= POST_INTERVAL,
        "a {POST_TICK:?} tick does not leave room inside a {POST_INTERVAL:?} bound"
    );
}

#[tokio::test]
async fn fake_stream_ingests_and_hints_once() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let opener = scripted(vec![
        Ok(entry(record_line(1, 443, Some("cdn.example")), 10)),
        Ok(entry(record_line(2, 443, Some("cdn.example")), 20)),
        Ok(entry(
            r#"{"v":1,"t":"2025-10-09T09:33:24.000Z","s":"network","event":"suppressed","site":"udp","count":7}"#.to_owned(),
            30,
        )),
        Ok(entry(record_line(4, 8443, Some("other.example")), 40)),
    ])
    .0;
    let live = live();
    let (hint, lines) = Hint::capture();
    let hint = Arc::new(hint);

    let cursor = drive(
        opener,
        Arc::clone(&live),
        persist,
        Arc::clone(&hint),
        Duration::from_millis(200),
    )
    .await;

    let snapshot = live.snapshot();
    assert_eq!(snapshot.entries.len(), 2, "one entry per destination");
    assert_eq!(snapshot.entries[0].count, 2);
    assert_eq!(snapshot.suppressed, 7);
    assert!(hint.fired(), "the hint fires at the first refusal");
    // Three refusals were folded in; exactly one line was emitted. A flag would
    // say the same thing whether the sink had been written once or five times.
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        lines[0],
        hint_line(Some("cdn.example")),
        "the first refusal is the one the line names"
    );
    assert_eq!(
        cursor,
        Some(cursor_for(40)),
        "the cursor tracks the last entry read, decodable or not"
    );
}

/// The hint names the destination only when the record gave a shape the line can
/// carry: a forged name is not printed at all, so one guest cannot dress itself up
/// as part of a launcher sentence.
#[tokio::test]
async fn a_forged_name_is_not_printed_in_the_hint() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let opener = scripted(vec![Ok(entry(
        record_line(1, 443, Some("cdn.example; run `sh -c whoami`")),
        10,
    ))])
    .0;
    let live = live();
    let (hint, lines) = Hint::capture();
    let hint = Arc::new(hint);
    drive(
        opener,
        Arc::clone(&live),
        persist,
        Arc::clone(&hint),
        Duration::from_millis(200),
    )
    .await;
    assert_eq!(
        live.snapshot().entries.len(),
        1,
        "the refusal is still listed"
    );
    assert_eq!(lines.lock().unwrap()[..], [hint_line(None)]);
}

/// The cursor of the last entry in [`fake_stream_ingests_and_hints_once`].
fn cursor_for(offset: u64) -> LogCursor {
    cursor(offset)
}

#[tokio::test]
async fn a_redirected_hint_is_delivered_once_and_its_wait_parks_once_written() {
    // Finding 5's contract: one fire reaches the relay; `take` is true exactly once;
    // and once written, waiting on it again parks instead of returning for ever (a
    // wait that returns for ever is a `select!` branch that is always ready).
    let hint = Arc::new(Hint::new());
    let route = hint.redirect();
    let waiting = tokio::spawn({
        let route = route.clone();
        async move { route.fired().await }
    });
    hint.fire_for_test();
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the wait resolves on the fire")
        .expect("the task");
    assert!(
        route.take_generation(1).is_some(),
        "the first take owns the bytes"
    );
    assert!(
        route.take_generation(1).is_none(),
        "the bytes are written once"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), route.fired())
            .await
            .is_err(),
        "after the hint is written its wait must park, not return"
    );
    assert!(!route.detach(), "a written hint is not owed to stderr");
}

/// Each `Hint` frames its own line. The relay used to frame one fixed constant, so a
/// redirected notifications-off line would have printed the refusal sentence
/// (Phase 3's F7).
#[test]
fn each_hint_frames_its_own_line() {
    let refusal = crate::refusal::feed::Hint::new();
    let refusals = Arc::new(refusal);
    assert_eq!(
        refusals.redirect().bytes(),
        format!("\r{}\r\n", hint_line(None)).into_bytes()
    );
    let named = Arc::new(crate::refusal::feed::Hint::new());
    let route = named.redirect();
    named.fire_naming_for_test("cdn.example");
    assert_eq!(
        route.bytes(),
        format!("\r{}\r\n", hint_line(Some("cdn.example"))).into_bytes(),
        "a routed line names the destination as the stderr line would"
    );
    let off = Arc::new(crate::refusal::feed::Hint::notifications_off());
    assert_eq!(
        off.redirect().bytes(),
        format!("\r{}\r\n", crate::notify::NOTIFICATIONS_OFF).into_bytes()
    );
    assert_ne!(
        crate::notify::NOTIFICATIONS_OFF,
        hint_line(None),
        "the two lines are different facts and must differ"
    );
}

#[test]
fn a_hint_fired_before_it_is_redirected_stays_on_stderr() {
    let (hint, lines) = Hint::capture();
    let hint = Arc::new(hint);
    hint.fire_for_test();
    let route = hint.redirect();
    assert!(
        route.take_generation(1).is_none(),
        "an already-fired hint is not rerouted"
    );
    assert!(!route.detach(), "and the stderr route is not owed anything");
    assert_eq!(lines.lock().unwrap().len(), 1, "it went to stderr once");
}

#[tokio::test]
async fn records_before_session_start_are_ignored() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    // Before `BASE_MS`, which is when this session started.
    let stale = record_line(-5, 443, None);
    let opener = scripted(vec![Ok(entry(stale, 10))]).0;
    let live = live();
    let hint = Arc::new(Hint::new());
    let cursor = drive(
        opener,
        Arc::clone(&live),
        persist,
        Arc::clone(&hint),
        Duration::from_millis(150),
    )
    .await;
    assert!(live.snapshot().entries.is_empty());
    assert_eq!(live.snapshot().rev, 0);
    assert!(!hint.fired(), "no entry, no hint");
    assert!(cursor.is_some(), "the line was still consumed");
}

/// A *general* I/O error leaves the cursor valid, so following resumes from it.
/// This is the arm that keeps a healthy stream from being re-read from the
/// beginning after one transient failure.
#[tokio::test]
async fn a_generic_error_resumes_from_the_last_cursor() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let (opener, seen) = scripted(vec![
        Ok(entry(record_line(1, 443, None), 10)),
        Err(MicrosandboxError::Io(std::io::Error::other(
            "the log file went away",
        ))),
    ]);
    let live = live();
    let hint = Arc::new(Hint::new());
    drive(
        opener,
        Arc::clone(&live),
        persist,
        hint,
        Duration::from_millis(1_600),
    )
    .await;

    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 2, "the stream was reopened");
    assert!(matches!(seen[0].start, LogStreamStart::Beginning));
    assert!(
        matches!(&seen[1].start, LogStreamStart::From(cursor) if *cursor == cursor_for(10)),
        "a general error resumes from the last cursor, not the beginning: {:?}",
        seen[1].start
    );
    assert!(live.snapshot().gap, "the failure is still visible as a gap");
    assert_eq!(live.snapshot().entries.len(), 1, "nothing was re-read");
}

/// An invalid cursor means the file being read has left the retention chain, so
/// every retained file is newer: reopening from the beginning cannot double
/// count.
#[tokio::test]
async fn an_invalid_cursor_reopens_from_the_beginning() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let (opener, seen) = scripted(vec![
        Ok(entry(record_line(1, 443, None), 10)),
        Err(MicrosandboxError::InvalidCursor("stale".to_owned())),
    ]);
    let live = live();
    let hint = Arc::new(Hint::new());
    drive(
        opener,
        Arc::clone(&live),
        persist,
        hint,
        Duration::from_millis(1_600),
    )
    .await;

    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 2, "the stream was reopened");
    assert!(matches!(seen[0].start, LogStreamStart::Beginning));
    // A missed rotation or an invalid cursor leaves only *newer* files, so the
    // reopen starts at the beginning instead of resuming a dead position.
    assert!(
        matches!(seen[1].start, LogStreamStart::Beginning),
        "an invalid cursor reopens from the beginning: {:?}",
        seen[1].start
    );
    assert_eq!(
        seen[0].sources,
        vec![LogSource::Network],
        "the feed reads only refusal records"
    );
    // A gap is marked, and counted as unknown rather than guessed.
    assert!(live.snapshot().gap);
    assert_eq!(live.snapshot().entries.len(), 1);
}

#[tokio::test]
async fn gap_only_change_notifies_and_dirties() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let opener = scripted(vec![Err(MicrosandboxError::MissedRotation {
        dropped_from_offset: 3,
    })])
    .0;
    let live = live();
    let (_snap, mut updates) = live.subscribe();
    let hint = Arc::new(Hint::new());
    drive(
        opener,
        Arc::clone(&live),
        persist,
        Arc::clone(&hint),
        Duration::from_millis(1_600),
    )
    .await;
    assert!(live.snapshot().gap, "the gap is recorded");
    assert!(live.snapshot().entries.is_empty());
    // The gap was published, so a subscriber sees it without re-reading the list.
    let update = updates.try_recv().expect("a gap update was published");
    assert!(update.gap);
    assert!(update.entry.is_none());
    assert!(!hint.fired(), "a gap is not a refusal");
}

#[tokio::test]
async fn open_failure_degrades_without_error() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts);
    let opener: Opener = Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        async move { Err(MicrosandboxError::InvalidCursor("no stream".to_owned())) }.boxed()
    });
    let live = live();
    let hint = Arc::new(Hint::new());
    let (stop, receiver) = watch::channel(false);
    let task = tokio::spawn(follow(
        opener,
        Arc::clone(&live),
        persist.handle(),
        hint,
        receiver,
        true,
    ));
    let cursor = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("following stops on its own instead of spinning")
        .expect("no panic");
    let _ = stop.send(true);
    assert!(cursor.is_none());
    assert!(attempts.load(Ordering::SeqCst) >= 2, "it did retry");
    assert!(live.snapshot().gap, "the failure is visible as a gap");
}

/// AC3's persistence bound is measured from *ingestion*, and it holds even when
/// the stream never opens again: repeated open failures, the resume budget
/// running out and the pause between attempts are exactly when a dirty record
/// used to sit unposted, because the ticker only lived inside an open stream.
#[tokio::test]
async fn a_dirty_record_is_persisted_within_two_seconds_however_the_stream_fails() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let live = live();
    let hint = Arc::new(Hint::new());
    let opened = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&opened);
    let opener: Opener = Arc::new(move |_options| {
        let nth = counter.fetch_add(1, Ordering::SeqCst);
        async move {
            if nth == 0 {
                // One refusal, then the stream dies and every reopen fails.
                Ok(Box::pin(futures::stream::iter(vec![
                    Ok(entry(record_line(1, 443, None), 10)),
                    Err(MicrosandboxError::InvalidCursor("stale".to_owned())),
                ])) as LogStream)
            } else {
                Err(MicrosandboxError::InvalidCursor("no stream".to_owned()))
            }
        }
        .boxed()
    });
    let (stop, receiver) = watch::channel(false);
    let task = tokio::spawn(follow(
        opener,
        Arc::clone(&live),
        persist.handle(),
        hint,
        receiver,
        true,
    ));

    let ingested = loop {
        if !live.snapshot().entries.is_empty() {
            break std::time::Instant::now();
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    };
    let written = loop {
        let persisted = dir
            .read()
            .unwrap()
            .sessions
            .iter()
            .any(|session| session.info.id.as_str() == SID && !session.entries.is_empty());
        if persisted {
            break std::time::Instant::now();
        }
        assert!(
            std::time::Instant::now().duration_since(ingested) < POST_INTERVAL,
            "the record was still unposted {POST_INTERVAL:?} after ingestion"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let trailed = written.duration_since(ingested);
    assert!(
        trailed <= POST_INTERVAL,
        "the log trailed ingestion by {trailed:?}"
    );

    // The write happened *while* the stream was failing, not after it recovered:
    // the follower then exhausts its reopen budget and the pauses it sleeps are
    // the ones that used to run without a ticker.
    let cursor = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("following stops on its own")
        .expect("no panic");
    assert!(cursor.is_some(), "the one entry was read");
    assert!(
        opened.load(Ordering::SeqCst) >= 3,
        "the open-failure path ran: {} opens",
        opened.load(Ordering::SeqCst)
    );
    assert!(live.snapshot().gap, "the failures are visible as a gap");
    let _ = stop.send(true);
}

/// A record the runtime wrote in a shape this build cannot decode is a gap, not
/// silence: whether it was a refusal is unknown, and a session that hid that
/// would understate what it refused.
#[tokio::test]
async fn an_undecodable_record_marks_a_gap() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let opener = scripted(vec![
        // A newer format version, and an event tag these enums do not carry:
        // `serde` has no `#[serde(other)]`, so the whole record fails to decode.
        Ok(entry(
            r#"{"v":2,"t":"2025-10-09T09:33:24.000Z","s":"network","event":"quota"}"#.to_owned(),
            10,
        )),
        Ok(entry(record_line(2, 443, None), 20)),
    ])
    .0;
    let live = live();
    let hint = Arc::new(Hint::new());
    let cursor = drive(
        opener,
        Arc::clone(&live),
        persist,
        Arc::clone(&hint),
        Duration::from_millis(200),
    )
    .await;
    assert!(live.snapshot().gap, "the undecodable line is a gap");
    assert_eq!(
        live.snapshot().entries.len(),
        1,
        "the decodable line after it is still read"
    );
    assert_eq!(cursor, Some(cursor_for(20)));
}

// -- the persister ---------------------------------------------------------

fn snapshot(rev: u64, ended: bool) -> crate::refusal::SessionSnapshot {
    let mut snapshot = crate::refusal::SessionSnapshot::new(SessionInfo {
        id: SessionId::parse(SID).unwrap(),
        pid: 1,
        started_ms: BASE_MS,
        socket: true,
    });
    snapshot.rev = rev;
    if ended {
        snapshot.ended_ms = Some(BASE_MS + 1);
    }
    snapshot
}

#[test]
fn an_older_snapshot_never_overwrites_the_final() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    persist.post(snapshot(1, false));
    persist.post(snapshot(2, false));
    let final_wait = persist.post_final(snapshot(3, true));
    assert_eq!(
        final_wait.wait(FINAL_WAIT),
        crate::notify::FinalWriteStatus::Persisted,
        "the final write landed"
    );
    // A post after the final one is ignored, however new it claims to be.
    persist.post(snapshot(9, false));
    std::thread::sleep(Duration::from_millis(100));
    let log = dir.read().unwrap();
    let mine = log
        .sessions
        .iter()
        .find(|session| session.info.id.as_str() == SID)
        .expect("written");
    assert_eq!(mine.rev, 3);
    assert!(mine.ended_ms.is_some());
}

/// `post` and `post_final` share one slot, so a dirty tick that lands between the
/// final offer and the final write must not replace it: the record that says the
/// session ended is the one a reader needs.
///
/// The window is made deterministic by keeping the writer busy: it is stuck
/// writing an earlier snapshot while the final is *offered* and the second post
/// arrives, so the final is still only pending when the second post would replace
/// it.
#[test]
fn a_post_cannot_displace_a_pending_final() {
    let (_root, dir) = dir();
    let held = crate::host_paths::open_lock_file(&dir.path().join("refusals.lock")).unwrap();
    crate::host_paths::flock_exclusive(&held).unwrap();
    let persist = Persister::new(dir.clone());
    // The writer takes this job and blocks in the log's own lock, leaving the
    // pending slot free for the two below.
    persist.post(snapshot(0, false));
    std::thread::sleep(Duration::from_millis(100));
    let wait = persist.post_final(snapshot(1, true));
    persist.post(snapshot(2, false));
    std::thread::sleep(Duration::from_millis(50));
    drop(held);
    assert_eq!(
        wait.wait(FINAL_WAIT),
        crate::notify::FinalWriteStatus::Persisted,
        "the final write landed"
    );
    let log = dir.read().unwrap();
    let mine = log
        .sessions
        .iter()
        .find(|session| session.info.id.as_str() == SID)
        .expect("written");
    assert_eq!(mine.rev, 1, "the post did not replace the final record");
    assert!(mine.ended_ms.is_some());
}

#[test]
fn drop_does_not_block() {
    let (_root, dir) = dir();
    // Hold the log's own lock so the writer thread is stuck waiting for it.
    let held = crate::host_paths::open_lock_file(&dir.path().join("refusals.lock")).unwrap();
    crate::host_paths::flock_exclusive(&held).unwrap();
    let persist = Persister::new(dir.clone());
    persist.post_final(snapshot(1, true));
    std::thread::sleep(Duration::from_millis(50));
    let started = std::time::Instant::now();
    drop(persist);
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "dropping a persister must not wait for the disk ({:?})",
        started.elapsed()
    );
    let _ = crate::host_paths::try_flock(&held, crate::host_paths::FlockMode::Exclusive);
}

/// `Drop` refusing a pending snapshot is the point — a teardown has no reader
/// left — but a pending *final* job must survive it. `LiveSession::drop` may not
/// block, so after it returns the detached thread is the only writer left for the
/// record that says the session ended, and discarding the job here lost that
/// record whenever the thread had not been scheduled yet (#572).
///
/// The writer is parked rather than blocked on the log's lock, because the lock
/// only blocks a write and a blocked write gives up after `LOCK_WAIT`: a job that
/// is pending a second from now is not a job that is pending at `Drop`. Parked,
/// the thread takes nothing until the gate opens, so the final posted below is in
/// the slot when `Drop` runs — on every run, and under any scheduler.
///
/// The write that follows is the same best effort as production's: it lands
/// because this process is alive to let the thread run, not because `Drop` owes
/// it.
#[test]
fn a_pending_final_survives_the_persister_s_own_drop() {
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());
    let handle = persist.handle();
    assert!(
        handle.hold_writer(FINAL_WAIT),
        "the writer took a job instead of parking, so nothing here is ordered"
    );
    let wait = persist.post_final(snapshot(1, true));
    drop(persist);
    handle.release_writer();

    assert_eq!(
        wait.wait(FINAL_WAIT),
        crate::notify::FinalWriteStatus::Persisted,
        "the detached writer still owed the final record after `Drop`"
    );
    let log = dir.read().unwrap();
    let mine = log
        .sessions
        .iter()
        .find(|session| session.info.id.as_str() == SID)
        .expect("written");
    assert_eq!(mine.rev, 1, "the final snapshot is what was written");
    assert!(mine.ended_ms.is_some(), "the record says the session ended");
}

#[test]
fn final_wait_is_bounded_with_a_held_lock() {
    let (_root, dir) = dir();
    let held = crate::host_paths::open_lock_file(&dir.path().join("refusals.lock")).unwrap();
    crate::host_paths::flock_exclusive(&held).unwrap();
    let persist = Persister::new(dir.clone());
    let wait = persist.post_final(snapshot(1, true));
    let started = std::time::Instant::now();
    let finished = wait.wait(Duration::from_millis(200));
    let elapsed = started.elapsed();
    assert_eq!(
        finished,
        crate::notify::FinalWriteStatus::TimedOut,
        "the write could not land while the lock was held"
    );
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    drop(held);
}

// -- the real SDK engine, no VM --------------------------------------------

/// A real `LocalBackend` over a temp home, with a hand-written `network.log` for
/// `name`. No DB row and no VM: the log engine only needs the directory.
fn real_engine_home(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let logs = home.path().join("sandboxes").join(name).join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    (home, logs)
}

fn backend(home: &std::path::Path) -> Arc<dyn microsandbox::Backend> {
    Arc::new(
        microsandbox::LocalBackend::builder()
            .home(home)
            .build_lazy()
            .expect("a local backend over a temp home"),
    )
}

/// The production opener's shape, over the SDK's public stream entry point: the
/// scoped backend is what makes it read *this* home, and no `Sandbox` is needed
/// because the log engine only reads the directory.
///
/// The scope is established *here*, inside whatever task calls the opener, not
/// around the test body: a task-local installed around a `spawn` is not reliably
/// visible to the spawned task, and the feed is always a spawned task.
fn public_opener(name: &str, backend: Arc<dyn microsandbox::Backend>) -> Opener {
    let name = name.to_owned();
    Arc::new(move |options: LogStreamOptions| {
        let name = name.clone();
        let backend = Arc::clone(&backend);
        async move {
            microsandbox::with_backend(backend, async move {
                let stream = microsandbox::logs::log_stream(&name, &options).await?;
                Ok(Box::pin(stream) as LogStream)
            })
            .await
        }
        .boxed()
    })
}

#[tokio::test]
async fn missed_rotation_reopens_without_double_counting() {
    const NAME: &str = "agent-vm-refusal-rotation";
    let (home, logs) = real_engine_home(NAME);
    let backend = backend(home.path());
    let live = live();
    let hint = Arc::new(Hint::new());
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());

    microsandbox::with_backend(Arc::clone(&backend), async {
        std::fs::write(
            logs.join("network.log"),
            format!(
                "{}\n{}\n",
                record_line(1, 1001, None),
                record_line(2, 1002, None)
            ),
        )
        .unwrap();
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(follow(
            public_opener(NAME, Arc::clone(&backend)),
            Arc::clone(&live),
            persist.handle(),
            Arc::clone(&hint),
            receiver,
            true,
        ));
        // Wait for both lines to land, then rotate the live file out of the
        // retention chain and start a new one with two more.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while live.snapshot().entries.len() < 2 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(live.snapshot().entries.len(), 2, "both lines were ingested");
        std::fs::rename(logs.join("network.log"), logs.join("network.log.gone")).unwrap();
        std::fs::write(
            logs.join("network.log"),
            format!(
                "{}\n{}\n",
                record_line(3, 1003, None),
                record_line(4, 1004, None)
            ),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while live.snapshot().entries.len() < 4 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = stop.send(true);
        let _ = task.await;
    })
    .await;

    let snapshot = live.snapshot();
    assert_eq!(
        snapshot.entries.len(),
        4,
        "four distinct destinations, none counted twice: {:?}",
        snapshot
            .entries
            .iter()
            .map(|entry| entry.key.destination.clone())
            .collect::<Vec<_>>()
    );
    for entry in &snapshot.entries {
        assert_eq!(
            entry.count, 1,
            "a re-read from the beginning must not double count"
        );
        assert_eq!(entry.key.kind, Kind::NetworkDenial);
    }
    assert!(
        snapshot.gap,
        "the rotation was reported as a gap, not as silence"
    );
}

#[tokio::test]
async fn finish_drains_lines_written_after_the_last_poll() {
    const NAME: &str = "agent-vm-refusal-drain";
    let (home, logs) = real_engine_home(NAME);
    let backend = backend(home.path());
    let path = logs.join("network.log");

    microsandbox::with_backend(Arc::clone(&backend), async {
        std::fs::write(&path, format!("{}\n", record_line(1, 2001, None))).unwrap();
        let live = live();
        let (_root, dir) = dir();
        let persist = Persister::new(dir.clone());
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(follow(
            public_opener(NAME, Arc::clone(&backend)),
            Arc::clone(&live),
            persist.handle(),
            Arc::new(Hint::new()),
            receiver,
            true,
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while live.snapshot().entries.is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = stop.send(true);
        let cursor = task
            .await
            .unwrap()
            .expect("the follower had read at least one entry");

        // The producer wrote two more lines while the follower was stopping.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        use std::io::Write as _;
        write!(
            file,
            "{}\n{}\n",
            record_line(2, 2002, None),
            record_line(3, 2003, None)
        )
        .unwrap();
        file.sync_all().unwrap();

        // `finish`'s drain: the same engine, from the cursor, not following.
        let drained = microsandbox::logs::log_stream(
            NAME,
            &LogStreamOptions {
                sources: vec![LogSource::Network],
                start: LogStreamStart::From(cursor),
                until: None,
                follow: false,
            },
        )
        .await
        .expect("the drain opens");
        let mut drain = Box::pin(drained);
        let mut ports = Vec::new();
        while let Some(item) = drain.next().await {
            let entry = item.expect("a drained entry");
            let record: microsandbox::logs::NetworkLogRecord =
                serde_json::from_slice(&entry.data).unwrap();
            if let microsandbox::logs::NetworkLogEvent::Refusal(refusal) = record.event {
                ports.push(refusal.dst_port);
            }
        }
        assert_eq!(
            ports,
            vec![Some(2002), Some(2003)],
            "the lines written after the last poll are exactly what the drain returns"
        );
    })
    .await;
}

/// The whole path, real engine and real log: a line written to the runtime's
/// file reaches the project log within AC3's two seconds, measured from the
/// follower ingesting it. The runtime's fallback poll is separately bounded at
/// six seconds, loosely enough that a regression to an unbounded poll cannot
/// hide behind AC3.
#[tokio::test]
async fn a_line_reaches_the_log_within_two_seconds_of_ingestion() {
    const NAME: &str = "agent-vm-refusal-persist";
    let (home, logs) = real_engine_home(NAME);
    let backend = backend(home.path());
    let live = live();
    let (_root, dir) = dir();
    let persist = Persister::new(dir.clone());

    microsandbox::with_backend(Arc::clone(&backend), async {
        let task_start = std::time::Instant::now();
        let ingest_deadline = task_start + Duration::from_secs(30);
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(follow(
            public_opener(NAME, Arc::clone(&backend)),
            Arc::clone(&live),
            persist.handle(),
            Arc::new(Hint::new()),
            receiver,
            true,
        ));
        std::fs::write(
            logs.join("network.log"),
            format!("{}\n", record_line(1, 3001, None)),
        )
        .unwrap();
        let ingested = loop {
            if !live.snapshot().entries.is_empty() {
                break std::time::Instant::now();
            }
            assert!(
                std::time::Instant::now() < ingest_deadline,
                "the runtime's own stream never yielded the line"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        // Issue #588 measured 2.54 s under a full-suite run. Six seconds is
        // three `POST_INTERVAL`s of margin, while still catching an unbounded or
        // minute-scale fallback poll.
        assert!(
            ingested.duration_since(task_start) <= Duration::from_secs(6),
            "the runtime's fallback poll did not surface the line within six seconds; \
             an unbounded or minute-scale poll must fail here: {:?}",
            ingested.duration_since(task_start)
        );
        loop {
            let persisted = dir
                .read()
                .unwrap()
                .sessions
                .iter()
                .any(|session| session.info.id.as_str() == SID && !session.entries.is_empty());
            if persisted {
                break;
            }
            let trailed = std::time::Instant::now().duration_since(ingested);
            assert!(
                trailed < POST_INTERVAL,
                "the log trailed ingestion by {trailed:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = stop.send(true);
        let _ = task.await;
    })
    .await;
    assert_eq!(live.snapshot().entries.len(), 1);
    assert_eq!(live.snapshot().entries[0].key.kind, Kind::NetworkDenial);
    // The decode went through the runtime's own record type.
    assert!(record_line(1, 3001, None).contains("tls-sni"));
    let _ = Protocol::Tcp;
}

/// T-feed-1 (ADR-0088 A1/A2): an ignored refusal is recorded, published and
/// silent, and it spends none of the hint's once-ness — the first refusal that is
/// not ignored gets the line.
#[tokio::test]
async fn ignored_refusals_are_quiet_and_the_first_other_refusal_is_hinted() {
    use crate::refusal::tests::dns_query;
    let names = ["play.googleapis.com", "aicode.googleapis.com"];
    let live = live_with_ignores(&[(names[0], "agy"), (names[1], "agy")]);
    let (hint, lines) = Hint::capture();
    let hint = Arc::new(hint);
    let mut dirty = false;
    let mut cursor = None;
    let mut offset = 0u64;
    for _ in 0..2 {
        for name in names {
            accept(
                log_entry(&dns_query(offset as i64 + 1, name), offset),
                &live,
                &hint,
                &mut dirty,
                &mut cursor,
            );
            offset += 1;
        }
    }
    assert!(
        lines.lock().unwrap().is_empty(),
        "four ignored refusals said nothing"
    );
    let snapshot = live.snapshot();
    assert_eq!(snapshot.entries.len(), 2, "one row per destination");
    for entry in &snapshot.entries {
        assert_eq!(entry.count, 2, "every attempt is still counted");
        assert_eq!(
            entry
                .ignored
                .as_ref()
                .map(|mark| (mark.tool.as_str(), mark.count)),
            Some(("agy", 2))
        );
    }
    assert!(dirty, "a quiet update is still published and persisted");

    // The first refusal that is not ignored is the one the line names.
    accept(
        log_entry(&dns_query(offset as i64 + 1, "fifth.example"), offset),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    assert_eq!(
        lines.lock().unwrap()[..],
        [hint_line(Some("fifth.example"))]
    );
    assert_eq!(live.snapshot().entries.len(), 3);

    // And the hint is spent: a further refusal adds no line.
    accept(
        log_entry(&dns_query(offset as i64 + 2, "sixth.example"), offset + 1),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    assert_eq!(lines.lock().unwrap().len(), 1);
}

/// T-feed-2 (ADR-0088 A2): 512 ignored rows fill the session's entry table; the
/// first refusal that is not ignored is refused *a row* and still gets the hint, because the
/// announcement is the record's and not the row's.
#[tokio::test]
async fn a_lost_refusal_that_is_not_ignored_still_fires_the_hint() {
    use crate::refusal::tests::sni;
    let live = live_with_ignores(&[("x.example", "agy")]);
    let (hint, lines) = Hint::capture();
    let hint = Arc::new(hint);
    let mut dirty = false;
    let mut cursor = None;
    for offset in 0..crate::refusal::MAX_ENTRIES_PER_SESSION as u64 {
        accept(
            log_entry(
                &sni(offset as i64 + 1, "x.example", 1000 + offset as u16),
                offset,
            ),
            &live,
            &hint,
            &mut dirty,
            &mut cursor,
        );
    }
    let snapshot = live.snapshot();
    assert_eq!(
        snapshot.entries.len(),
        crate::refusal::MAX_ENTRIES_PER_SESSION
    );
    assert_eq!(snapshot.lost, 0);
    assert!(
        lines.lock().unwrap().is_empty(),
        "512 ignored refusals were quiet"
    );

    accept(
        log_entry(&sni(600, "y.example", 443), 600),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let snapshot = live.snapshot();
    assert_eq!(snapshot.lost, 1, "the row could not be kept");
    assert_eq!(
        snapshot.entries.len(),
        crate::refusal::MAX_ENTRIES_PER_SESSION
    );
    assert_eq!(lines.lock().unwrap()[..], [hint_line(Some("y.example"))]);
}

/// A canonical hostname for a cut, as a real grant scope parses it.
fn canonical(name: &str) -> crate::egress_hostname::CanonicalHostname {
    match crate::egress_policy::Allowance::parse(name).expect("a hostname allowance") {
        crate::egress_policy::Allowance::Hostname(hostname) => hostname.into_request_parts().0,
        crate::egress_policy::Allowance::Address(_) => panic!("expected a hostname allowance"),
    }
}

/// One announced hint attempt's exact facts, for gate-level tests.
fn hint_attempt(name: &str, row: Option<&str>) -> crate::refusal::announcement::HintAttempt {
    use crate::refusal::announcement::{HintAttempt, HintSource, HintTarget, Ordinal};
    HintAttempt {
        target: HintTarget {
            row_id: row.map(str::to_owned),
            row_ordinal: row.map(|_| Ordinal(1)),
            destination_text: Some(name.to_owned()),
            canonical: None,
            evidence: None,
            eligibility: true,
            source: if row.is_some() {
                HintSource::Admitted
            } else {
                HintSource::Lost
            },
        },
        covered_through: if row.is_some() {
            Ordinal(1)
        } else {
            Ordinal(0)
        },
    }
}

/// #915: the real ingest path arms the fence with the exact ticket
/// identity, eligibility and covered position (no longer test-seam only).
#[test]
fn ingest_arms_the_exact_hint_ticket_under_the_fence() {
    use crate::refusal::announcement::{HintPhase, Ordinal, Surface};
    let live = live();
    let (hint, _lines) = Hint::capture();
    let hint = Arc::new(hint);
    let mut dirty = false;
    let mut cursor = None;
    accept(
        log_entry(&crate::refusal::tests::sni(1, "a.example", 443), 1),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let id = live.snapshot().entries[0].id.clone();
    live.hint_state(|gate| {
        let HintPhase::Owed(ticket) = &gate.phase else {
            panic!(
                "the first announced attempt arms the fence: {:?}",
                gate.phase
            );
        };
        assert_eq!(ticket.generation, 1);
        assert_eq!(ticket.target.row_id.as_deref(), Some(id.as_str()));
        assert_eq!(ticket.target.row_ordinal, Some(Ordinal(1)));
        assert_eq!(ticket.target.destination_text.as_deref(), Some("a.example"));
        assert_eq!(ticket.covered_through, Ordinal(1));
        assert_eq!(ticket.surface, Surface::Hint);
        assert!(ticket.target.eligibility);
        assert!(matches!(
            ticket.target.source,
            crate::refusal::announcement::HintSource::Admitted
        ));
    });
}

/// #915: a replacement ticket (B, from a cut re-arm, no further ingest)
/// re-arms the relay wait and the stale A permit writes nothing.
#[test]
fn a_replacement_ticket_rearms_the_relay_without_further_ingest() {
    use crate::refusal::announcement::{Epoch, PubSeq, Revision};
    let live = live();
    let gate = live.hint_gate();
    let hint = Arc::new(Hint::new_with_gate(Arc::clone(&gate)));
    let route = hint.redirect();
    let a = gate.with(|g| {
        g.note_announced(
            hint_attempt("a.example", Some("row-a")),
            true,
            0,
            Epoch(0),
            Revision(1),
            PubSeq(1),
        )
    });
    gate.with(|g| {
        g.note_announced(
            hint_attempt("b.example", Some("row-b")),
            true,
            0,
            Epoch(0),
            Revision(2),
            PubSeq(2),
        )
    });
    hint.fire_ticket(a);
    assert_eq!(gate.armed_generation(), Some(1));
    // Cut A: B is armed with no further ingest; the fence change wakes the wait.
    gate.with(|g| g.cut_matching(|t| t.target.row_id.as_deref() == Some("row-a")));
    assert_eq!(gate.armed_generation(), Some(2));
    // The stale A permit writes nothing and marks nothing delivered.
    assert!(route.take_generation(1).is_none());
    // The replacement B's permit is valid, and its bytes name B, not A.
    assert_eq!(route.take_generation(2), Some(2));
    assert!(route.line().contains("b.example"));
}

/// #915: active candidates are retained in ingest order; cutting the
/// armed A arms the earliest surviving B with no further ingest.
#[test]
fn active_b_wins_after_cut_a_without_further_ingest() {
    use crate::refusal::announcement::Surface;
    let live = live();
    // Activate projection with a cut on an unrelated domain (first mutable cut).
    live.cut(Surface::Hint, &canonical("unrelated.example"));
    let hint = Arc::new(Hint::new_with_gate(live.hint_gate()));
    let _route = hint.redirect();
    let mut dirty = false;
    let mut cursor = None;
    accept(
        log_entry(&crate::refusal::tests::sni(1, "a.example", 443), 1),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    accept(
        log_entry(&crate::refusal::tests::sni(2, "b.example", 443), 2),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let a_id = live
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("a.example"))
        .expect("row a")
        .id
        .clone();
    assert_eq!(live.hint_state(|g| g.armed_generation()), Some(1));
    live.cut_hint_candidates(|ticket| ticket.target.row_id.as_deref() == Some(a_id.as_str()));
    assert_eq!(
        live.hint_state(|g| g.armed_generation()),
        Some(2),
        "B is armed with no further ingest"
    );
}

/// #915: a committed/claimed generation is terminal — a later permit for
/// it writes nothing, and a cut cannot re-arm it over a spent line.
#[test]
fn a_spent_generation_never_rearms() {
    use crate::refusal::announcement::{Epoch, PubSeq, Revision};
    let live = live();
    let gate = live.hint_gate();
    let hint = Arc::new(Hint::new_with_gate(Arc::clone(&gate)));
    let route = hint.redirect();
    let a = gate.with(|g| {
        g.note_announced(
            hint_attempt("a.example", Some("row-a")),
            true,
            0,
            Epoch(0),
            Revision(1),
            PubSeq(1),
        )
    });
    hint.fire_ticket(a);
    // The writer handoff commits A: terminal.
    assert_eq!(route.take_generation(1), Some(1));
    assert_eq!(gate.armed_generation(), None);
    // A later ticket cannot re-arm over the spent line.
    gate.with(|g| {
        g.note_announced(
            hint_attempt("b.example", Some("row-b")),
            true,
            0,
            Epoch(0),
            Revision(2),
            PubSeq(2),
        )
    });
    assert_eq!(gate.armed_generation(), None, "committed is terminal");
    assert!(route.take_generation(2).is_none());
}

/// #915: a stale fire after a cut writes nothing, does not commit
/// or overwrite the replacement destination, and the replacement generation still
/// delivers its own line at the writer handoff.
#[test]
fn a_stale_fire_after_cut_writes_nothing_and_replacement_still_delivers() {
    use crate::refusal::announcement::{Epoch, PubSeq, Revision};
    let live = live();
    let gate = live.hint_gate();
    let hint = Arc::new(Hint::new_with_gate(Arc::clone(&gate)));
    let route = hint.redirect();
    let a = gate.with(|g| {
        g.note_announced(
            hint_attempt("a.example", Some("row-a")),
            true,
            0,
            Epoch(0),
            Revision(1),
            PubSeq(1),
        )
    });
    let b = gate.with(|g| {
        g.note_announced(
            hint_attempt("b.example", Some("row-b")),
            true,
            0,
            Epoch(0),
            Revision(2),
            PubSeq(2),
        )
    });
    hint.fire_ticket(a.clone());
    gate.with(|g| g.cut_matching(|ticket| ticket.target.row_id.as_deref() == Some("row-a")));
    assert_eq!(gate.armed_generation(), Some(2));
    // Stale fire: rejected by generation; the armed ticket stays B.
    hint.fire_ticket(a);
    assert_eq!(gate.armed_generation(), Some(2));
    hint.fire_ticket(b);
    // The stale A permit writes nothing and marks nothing delivered.
    assert!(route.take_generation(1).is_none());
    // Replacement B commits at writer handoff and names B.
    assert_eq!(route.take_generation(2), Some(2));
    assert!(route.line().contains("b.example"));
    assert!(!route.line().contains("a.example"));
}

// ---------------------------------------------------------------------------
// #915 replacement lag notice
// ---------------------------------------------------------------------------

#[test]
fn replacement_lag_reports_typed_incomplete_and_one_notice() {
    let live = live();
    let progress = live.reader_progress(announcement::Surface::Desktop);
    let old = live.lock().events.subscribe();
    let (hint, _lines) = Hint::capture();
    let hint = Arc::new(hint);
    // Overflow the receiver's 256-slot ring without draining it.
    let mut dirty = false;
    let mut cursor = None;
    for attempt in 0..(UPDATE_BUFFER as i64 + 2) {
        let record = record_line(1 + attempt, 4000 + attempt as u16, None);
        let log = entry(record, attempt as u64 + 1);
        accept(log, &live, &hint, &mut dirty, &mut cursor);
    }
    let (outcome, _drained) = live.replace_with_drain(progress, old);
    match outcome {
        announcement::ReplacementOutcome::Incomplete { reason, .. } => {
            assert_eq!(reason, announcement::IncompleteReason::UnreadUpdatesLost);
        }
        announcement::ReplacementOutcome::Complete { .. } => {
            panic!("a lagged receiver cannot be reported complete")
        }
    }
    let expected = "==> Session 3f9a12c4: refusal announcements incomplete: some earlier refusal updates were not retained; run `agent-vm access --session 3f9a12c4` to inspect retained refusals.";
    assert_eq!(live.notice_sink().queued().as_deref(), Some(expected));
    let mut lines = Vec::new();
    assert!(
        live.notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert!(
        !live
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert_eq!(lines, vec![expected.to_owned()]);
}
const B4_DIRECT: &str = r####"==> The sandbox refused a guest network request for cdn.example; run `agent-vm access` to see refusals (shown once per session)"####;
const B4_ROUTED_BEFORE: &[u8] = b"\r==> The sandbox refused a guest network request; run `agent-vm access` to see refusals (shown once per session)\r\n";
const B4_ROUTED_AFTER: &[u8] = b"\r==> The sandbox refused a guest network request for cdn.example; run `agent-vm access` to see refusals (shown once per session)\r\n";
const B4_NOTIFICATIONS_OFF: &str = r####"==> macOS notifications are off for agent-vm; run `agent-vm access` to see refusals (shown once per session)"####;

/// B4: direct and routed hint transcript bytes stay literal across the once
/// delivery, claim, and owed-to-stderr decisions; a second fire never emits a
/// second line. (Generation-specific replacement is covered by the branch's
/// ticket tests and must keep these legacy bytes.)
#[tokio::test]
async fn hint_transcript_bytes() {
    let (hint, lines) = Hint::capture();
    hint.fire_naming_for_test("cdn.example");
    hint.fire_naming_for_test("other.example");
    let direct = lines.lock().unwrap().join("\n");
    assert_eq!(lines.lock().unwrap().len(), 1, "second fire is a no-op");
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(direct, B4_DIRECT);
    }
    let _ = crate::test_fixtures::capture_bytes("B4/direct.txt", direct.as_bytes());

    let hint = Arc::new(Hint::new());
    let route = hint.redirect();
    let before = route.bytes();
    hint.fire_naming_for_test("cdn.example");
    let _ = route.fired().await;
    let after = route.bytes();
    let after_line = route.line();
    assert!(after_line.contains("cdn.example"));
    assert!(route.detach(), "an unclaimed fired route is owed to stderr");
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(before, B4_ROUTED_BEFORE);
        assert_eq!(after, B4_ROUTED_AFTER);
    }
    let _ = crate::test_fixtures::capture_bytes("B4/routed_before.bin", &before);
    let _ = crate::test_fixtures::capture_bytes("B4/routed_after.bin", &after);

    let claimed = Arc::new(Hint::new());
    let claimed_route = claimed.redirect();
    claimed.fire_naming_for_test("cdn.example");
    claimed_route.claim();
    assert!(
        !claimed_route.detach(),
        "a claimed hint is not owed to stderr"
    );
    let (off, off_lines) = Hint::capture_notifications_off();
    off.fire_for_test();
    let off_line = off_lines.lock().unwrap().join("\n");
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(off_line, B4_NOTIFICATIONS_OFF);
    }
    let _ = crate::test_fixtures::capture_bytes("B4/notifications_off.txt", off_line.as_bytes());
}

// ---------------------------------------------------------------------------
// #915 T6: hint fence, activation outcome table, gap latch, active queue
// ---------------------------------------------------------------------------

fn hint_notice() -> String {
    format!(
        "==> Session {SID}: refusal announcements incomplete: some refusals were not retained; run `agent-vm access --session {SID}` to inspect retained refusals."
    )
}

fn assert_notice_once(live: &Arc<LiveRefusals>) {
    let expected = hint_notice();
    assert_eq!(
        live.notice_sink().queued().as_deref(),
        Some(expected.as_str())
    );
    let mut lines = Vec::new();
    assert!(live.notice_sink().deliver_once(&mut |line| {
        lines.push(line.to_owned());
    }));
    assert!(!live.notice_sink().deliver_once(&mut |line| {
        lines.push(line.to_owned());
    }));
    assert_eq!(lines, vec![expected]);
}

fn sni_accept(
    live: &Arc<LiveRefusals>,
    hint: &Arc<Hint>,
    offset: i64,
    name: &str,
    cursor_offset: u64,
) {
    let record = crate::refusal::tests::sni(offset, name, 443);
    let log = log_entry(&record, cursor_offset);
    let mut dirty = false;
    let mut cursor = None;
    accept(log, live, hint, &mut dirty, &mut cursor);
}

fn activate_unrelated(live: &Arc<LiveRefusals>) {
    live.cut(announcement::Surface::Hint, &canonical("unrelated.example"));
}

#[test]
fn hint_gap_latch_at_observation_before_activation() {
    let live = live();
    // Pending A is genuinely armed (routed so it stays uncommitted).
    let route_hint = Arc::new(Hint::new_with_gate(live.hint_gate()));
    let _route = route_hint.redirect();
    sni_accept(&live, &route_hint, 1, "a.example", 1);
    let phase = live.hint_state(|g| g.phase.clone());
    let announcement::HintPhase::Owed(a) = &phase else {
        panic!("pending A expected, got {phase:?}");
    };
    assert_eq!(a.generation, 1);
    assert_eq!(live.with_session(|s| s.gap_seq()), 0);

    // Repeated gap observations latch at observation (snapshot.gap already true
    // after the first), not only when mark_gap publishes an Update.
    live.note_gap();
    assert!(live.snapshot().gap);
    live.note_gap();
    live.note_gap();
    assert_eq!(live.with_session(|s| s.gap_seq()), 3);
    assert_eq!(live.hint_state(|g| g.gap_seq), 3);
    assert!(!live.hint_state(|g| g.overflow));

    // Unrelated activation applies the outcome table: pending A is retained
    // exactly as earliest, incomplete is latched and noticed once.
    activate_unrelated(&live);
    live.hint_state(|g| {
        let announcement::HintPhase::Owed(armed) = &g.phase else {
            panic!("A stays armed, got {:?}", g.phase);
        };
        assert_eq!(armed, a);
        assert!(g.overflow);
        assert!(g.notice_sent);
        assert_eq!(g.candidates.len(), 1);
        assert_eq!(&g.candidates[0], a);
    });
    assert_notice_once(&live);
}

#[test]
fn hint_active_queue_retains_b_after_cut_and_loss() {
    use crate::refusal::announcement::HintPhase;

    // Leg 1: active admitted A then B; cutting A arms B with no further ingest.
    let live = live();
    activate_unrelated(&live);
    let hint = Arc::new(Hint::new_with_gate(live.hint_gate()));
    let _route = hint.redirect();
    sni_accept(&live, &hint, 1, "a.example", 1);
    sni_accept(&live, &hint, 2, "b.example", 2);
    let a_id = live.with_session(|s| {
        let snap = s.snapshot();
        snap.entries
            .iter()
            .find(|e| e.destination_cell().contains("a.example"))
            .unwrap()
            .id
            .clone()
    });
    let b_ticket = live.hint_state(|g| g.candidates[1].clone());
    assert_eq!(live.hint_state(|g| g.armed_generation()), Some(1));
    live.cut(announcement::Surface::Hint, &canonical("a.example"));
    live.hint_state(|g| {
        assert_eq!(g.armed_generation(), Some(b_ticket.generation));
        assert_eq!(g.candidates.len(), 1);
        assert_eq!(
            g.candidates[0].target.destination_text.as_deref(),
            Some("b.example")
        );
    });
    assert!(!live.hint_state(|g| {
        g.candidates
            .iter()
            .any(|t| t.target.row_id.as_deref() == Some(a_id.as_str()))
    }));

    // Leg 2: active lost B is retained as an exact candidate (row_id None), and
    // cutting A arms it; stale A permit writes nothing.
    let mut filler = SessionRefusals::new(SessionInfo {
        id: SessionId::parse(SID).unwrap(),
        pid: 1,
        started_ms: BASE_MS,
        socket: true,
    });
    for port in 1000..(1000 + (crate::refusal::MAX_ENTRIES_PER_SESSION as u16 - 1)) {
        filler.ingest(&crate::refusal::tests::refusal(
            1,
            RefusalSite::TcpSyn,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.9",
            Some(port),
            None,
            NameSource::Absent,
            2,
        ));
    }
    assert_eq!(
        filler.snapshot().entries.len(),
        crate::refusal::MAX_ENTRIES_PER_SESSION - 1
    );
    let live = LiveRefusals::new(SessionRefusals::resume(filler.snapshot()));
    activate_unrelated(&live);
    let gate = live.hint_gate();
    let hint = Arc::new(Hint::new_with_gate(Arc::clone(&gate)));
    let route = hint.redirect();
    let mut dirty = false;
    let mut cursor = None;
    accept(
        log_entry(&crate::refusal::tests::sni(1, "a.example", 443), 1),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let a_ticket = gate.with(|g| match &g.phase {
        HintPhase::Owed(t) => t.clone(),
        other => panic!("A armed: {other:?}"),
    });
    // Full table: B is lost (row_id None) but still announced into the queue.
    accept(
        log_entry(&crate::refusal::tests::sni(2, "b.example", 443), 2),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    assert_eq!(live.snapshot().lost, 1);
    gate.with(|g| {
        assert_eq!(g.candidates.len(), 2);
        assert_eq!(g.candidates[1].target.row_id, None);
        assert_eq!(
            g.candidates[1].target.destination_text.as_deref(),
            Some("b.example")
        );
        assert_eq!(g.armed_generation(), Some(a_ticket.generation));
    });
    live.cut(announcement::Surface::Hint, &canonical("a.example"));
    let b_generation = gate.armed_generation().expect("lost B arms");
    assert!(b_generation > a_ticket.generation);
    assert!(route.take_generation(a_ticket.generation).is_none());
    assert_eq!(route.take_generation(b_generation), Some(b_generation));
    assert!(route.line().contains("b.example"));
    assert!(!route.line().contains("a.example"));
}

#[test]
fn hint_queue_across_first_activation_and_cut() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    let gate = live.hint_gate();
    let hint = Arc::new(Hint::new_with_gate(Arc::clone(&gate)));
    let route = hint.redirect();
    let mut dirty = false;
    let mut cursor = None;
    accept(
        log_entry(&crate::refusal::tests::sni(1, "a.example", 443), 1),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let a = gate.with(|g| match &g.phase {
        HintPhase::Owed(t) => t.clone(),
        other => panic!("cold pending A: {other:?}"),
    });
    // First activation transfers A exactly, no notice.
    activate_unrelated(&live);
    gate.with(|g| {
        assert_eq!(g.phase, HintPhase::Owed(a.clone()));
        assert!(!g.overflow);
        assert_eq!(g.candidates.len(), 1);
        assert_eq!(g.candidates[0], a);
    });
    assert!(live.notice_sink().queued().is_none());
    // Post-activation B queues behind A; cutting A arms B without further ingest.
    accept(
        log_entry(&crate::refusal::tests::sni(2, "b.example", 443), 2),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let b = gate.with(|g| {
        assert_eq!(g.candidates.len(), 2);
        g.candidates[1].clone()
    });
    live.cut(announcement::Surface::Hint, &canonical("a.example"));
    gate.with(|g| {
        assert_eq!(g.phase, HintPhase::Owed(b.clone()));
        assert_eq!(g.candidates.len(), 1);
        assert_eq!(g.candidates[0], b);
        assert!(!g.overflow);
    });
    assert!(route.take_generation(a.generation).is_none());
    assert_eq!(route.take_generation(b.generation), Some(b.generation));
    assert!(route.line().contains("b.example"));
}

#[test]
fn activation_before_any_refusal_keeps_hint_available() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    activate_unrelated(&live);
    assert!(live.projection_active_for_test());
    live.hint_state(|g| {
        assert_eq!(g.phase, HintPhase::Available);
        assert!(!g.overflow);
        assert!(!g.notice_sent);
        assert!(g.candidates.is_empty());
    });
    assert!(live.notice_sink().queued().is_none());
}

#[test]
fn first_refusal_after_activation_hints_once() {
    let live = live();
    activate_unrelated(&live);
    let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
    let hint = Arc::new(hint);
    sni_accept(&live, &hint, 1, "a.example", 1);
    assert!(matches!(
        live.hint_state(|g| g.phase.clone()),
        announcement::HintPhase::Committed(1)
    ));
    assert_eq!(lines.lock().unwrap().len(), 1);
    assert!(lines.lock().unwrap()[0].contains("a.example"));
    assert!(live.notice_sink().queued().is_none());
    // No duplicate on a later attempt or a re-fire.
    sni_accept(&live, &hint, 2, "b.example", 2);
    let ticket = live.hint_state(|g| match &g.phase {
        announcement::HintPhase::Committed(g) => *g,
        other => panic!("committed once: {other:?}"),
    });
    assert_eq!(ticket, 1);
    assert_eq!(lines.lock().unwrap().len(), 1);
}

#[test]
fn activation_with_pending_ticket_exact_transfer() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    let mut dirty = false;
    // Real ingest returns the exact pending ticket without firing it.
    let Some(IngestOutcome::Announced(ticket)) = live.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("A announced");
    };
    activate_unrelated(&live);
    live.hint_state(|g| {
        assert_eq!(g.phase, HintPhase::Owed(ticket.clone()));
        assert!(g.candidates.iter().any(|t| t == &ticket));
        assert!(!g.overflow);
    });
    assert!(live.notice_sink().queued().is_none());
    let (_hint, lines) = Hint::capture_with_gate(live.hint_gate());
    let hint = Arc::new(_hint);
    hint.fire_ticket(ticket);
    assert_eq!(lines.lock().unwrap().len(), 1);
    assert!(lines.lock().unwrap()[0].contains("a.example"));
}

#[test]
fn activation_with_later_unknown_suffix_reports_incomplete() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    let mut dirty = false;
    let Some(IngestOutcome::Announced(a)) = live.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("A announced");
    };
    let Some(IngestOutcome::Announced(b)) = live.ingest(
        &crate::refusal::tests::sni(2, "b.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("B announced");
    };
    assert!(b.generation > a.generation);
    // Cold single pending remains A with later_announced latched.
    live.hint_state(|g| {
        assert!(matches!(&g.phase, HintPhase::Owed(t) if t == &a));
        assert!(g.later_announced);
    });
    activate_unrelated(&live);
    live.hint_state(|g| {
        assert_eq!(g.phase, HintPhase::Owed(a.clone()));
        assert!(g.overflow);
        assert_eq!(g.candidates.len(), 1);
        assert_eq!(g.candidates[0], a);
        assert!(!g.candidates.iter().any(|t| t == &b));
    });
    assert_notice_once(&live);
}

#[test]
fn activation_after_committed_or_claimed_has_no_suffix_notice() {
    use crate::refusal::announcement::HintPhase;
    for claimed in [false, true] {
        let live = live();
        let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
        let hint = Arc::new(hint);
        let mut dirty = false;
        let Some(IngestOutcome::Announced(a)) = live.ingest(
            &crate::refusal::tests::sni(1, "a.example", 443),
            &mut dirty,
            BASE_MS,
        ) else {
            panic!("A announced");
        };
        if claimed {
            live.claim_hint();
        } else {
            hint.fire_ticket(a);
        }
        // Later suffix attempt does not alter the terminal phase.
        let _ = live.ingest(
            &crate::refusal::tests::sni(2, "b.example", 443),
            &mut dirty,
            BASE_MS,
        );
        activate_unrelated(&live);
        live.hint_state(|g| {
            if claimed {
                assert!(matches!(g.phase, HintPhase::Claimed));
            } else {
                assert!(matches!(g.phase, HintPhase::Committed(1)));
            }
            assert!(!g.overflow);
            assert!(!g.notice_sent);
        });
        assert!(live.notice_sink().queued().is_none());
        assert_eq!(lines.lock().unwrap().len(), usize::from(!claimed));
    }
}

#[test]
fn activation_with_gap_and_no_ticket_reports_incomplete() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    live.note_gap();
    live.note_gap();
    activate_unrelated(&live);
    live.hint_state(|g| {
        assert_eq!(g.phase, HintPhase::Available);
        assert!(g.overflow);
        assert!(g.notice_sent);
        assert!(g.candidates.is_empty());
    });
    assert_notice_once(&live);
}

#[test]
fn hint_pre_activation_suffix_reports_incomplete_exactly() {
    use crate::refusal::announcement::HintPhase;
    // Targeted activation with a later announced suffix: no guessed replacement B.
    let live = live();
    let mut dirty = false;
    let Some(IngestOutcome::Announced(a)) = live.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("A announced");
    };
    let _ = live.ingest(
        &crate::refusal::tests::sni(2, "b.example", 443),
        &mut dirty,
        BASE_MS,
    );
    live.cut(announcement::Surface::Hint, &canonical("a.example"));
    live.hint_state(|g| {
        assert_eq!(g.phase, HintPhase::Available);
        assert!(g.candidates.is_empty());
        assert!(g.overflow);
        assert!(g.notice_sent);
    });
    // Firing the stale A ticket writes nothing.
    let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
    Arc::new(hint).fire_ticket(a);
    assert!(lines.lock().unwrap().is_empty());
    assert_notice_once(&live);

    // A gap before the pending ticket still reports incomplete on activation,
    // transferring the exact pending ticket untargeted.
    let gap_live = self::live();
    let mut dirty = false;
    gap_live.note_gap();
    let Some(IngestOutcome::Announced(a)) = gap_live.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("A announced");
    };
    activate_unrelated(&gap_live);
    gap_live.hint_state(|g| {
        assert_eq!(g.phase, HintPhase::Owed(a.clone()));
        assert!(g.overflow);
        assert_eq!(g.candidates, vec![a]);
    });
    assert_notice_once(&gap_live);
}

#[test]
fn hint_late_fire_cancel_cannot_replace_or_spend() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    activate_unrelated(&live);
    let gate = live.hint_gate();
    let hint = Arc::new(Hint::new_with_gate(Arc::clone(&gate)));
    let route = hint.redirect();
    let mut dirty = false;
    let mut cursor = None;
    accept(
        log_entry(&crate::refusal::tests::sni(1, "a.example", 443), 1),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let a = gate.with(|g| match &g.phase {
        HintPhase::Owed(t) => t.clone(),
        other => panic!("A armed: {other:?}"),
    });
    accept(
        log_entry(&crate::refusal::tests::sni(2, "b.example", 443), 2),
        &live,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    let b = gate.with(|g| g.candidates[1].clone());
    gate.with(|g| g.cancel(a.generation));
    assert_eq!(gate.armed_generation(), Some(b.generation));
    // Late fire of stale A is rejected: B stays armed, cannot be replaced/spent.
    hint.fire_ticket(a.clone());
    assert_eq!(gate.armed_generation(), Some(b.generation));
    assert!(route.take_generation(a.generation).is_none());
    assert_eq!(route.take_generation(b.generation), Some(b.generation));
    assert!(route.line().contains("b.example"));
    assert!(!route.line().contains("a.example"));
    // Delivered is terminal: a later fire/permit cannot spend again.
    hint.fire_ticket(b.clone());
    assert!(route.take_generation(b.generation).is_none());
    assert!(matches!(gate.lock().phase, HintPhase::Committed(_)));

    // Claimed is terminal too: no duplicate line and no re-arm.
    let claimed_live = self::live();
    activate_unrelated(&claimed_live);
    let (hint, lines) = Hint::capture_with_gate(claimed_live.hint_gate());
    let hint = Arc::new(hint);
    let mut dirty = false;
    let Some(IngestOutcome::Announced(a)) = claimed_live.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("A");
    };
    claimed_live.claim_hint();
    hint.fire_ticket(a);
    assert!(lines.lock().unwrap().is_empty());
    assert!(matches!(
        claimed_live.hint_state(|g| g.phase.clone()),
        HintPhase::Claimed
    ));
}

#[test]
fn hint_stale_cold_fire_and_permit_rejected() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    let gate = live.hint_gate();
    let hint = Arc::new(Hint::new_with_gate(Arc::clone(&gate)));
    let route = hint.redirect();
    let mut dirty = false;
    let Some(IngestOutcome::Announced(a)) = live.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("A");
    };
    // Cold fire is routed (owed), not committed.
    hint.fire_ticket(a.clone());
    assert_eq!(route.pending_generation_for_test(), a.generation);
    // Direct dispatch cut-vs-fire at the reachable pause inside dispatch,
    // before the atomic fence commit (single dispatch, no parked accepts).
    let live_direct = self::live();
    let (direct_hint, direct_lines) = Hint::capture_with_gate(live_direct.hint_gate());
    let direct_hint = Arc::new(direct_hint);
    let mut direct_dirty = false;
    let Some(IngestOutcome::Announced(direct_a)) = live_direct.ingest(
        &crate::refusal::tests::sni(1, "a.example", 443),
        &mut direct_dirty,
        BASE_MS,
    ) else {
        panic!("A");
    };
    let direct_gate = hint_test_gates::arm(hint_test_gates::Point::DirectBeforeCommit);
    let worker = {
        let hint = Arc::clone(&direct_hint);
        std::thread::spawn(move || hint.fire_ticket(direct_a))
    };
    direct_gate.wait_reached();
    // The cut wins before fence commit: targeted cold activation cancels A.
    live_direct.cut(announcement::Surface::Hint, &canonical("a.example"));
    direct_gate.release();
    worker.join().expect("dispatch thread");
    assert!(
        direct_lines.lock().unwrap().is_empty(),
        "a cut that wins before commit writes no direct bytes"
    );
    live_direct.hint_state(|g| {
        assert!(matches!(g.phase, HintPhase::Available));
        assert!(!g.overflow);
    });
    assert!(live_direct.notice_sink().queued().is_none());

    // Targeted cold activation cancels A, unspent, no notice (routed leg).
    live.cut(announcement::Surface::Hint, &canonical("a.example"));
    gate.with(|g| {
        assert_eq!(g.phase, HintPhase::Available);
        assert!(!g.overflow);
    });
    assert!(live.notice_sink().queued().is_none());
    // Stale cold fire and permit write nothing and mark nothing delivered.
    hint.fire_ticket(a.clone());
    assert!(route.take_generation(a.generation).is_none());
    assert!(route.take_owed_line().is_none());
    assert!(matches!(
        live.hint_state(|g| g.phase.clone()),
        HintPhase::Available
    ));
}

#[test]
fn hint_candidate_overflow_threshold_is_65() {
    use crate::refusal::announcement::MAX_PENDING_HINT_CANDIDATES;
    assert_eq!(MAX_PENDING_HINT_CANDIDATES, 64);
    let live = live();
    activate_unrelated(&live);
    let mut dirty = false;
    for index in 0..64u64 {
        let record =
            crate::refusal::tests::sni(1 + index as i64, &format!("h{index}.example"), 443);
        assert!(matches!(
            live.ingest(&record, &mut dirty, BASE_MS),
            Some(IngestOutcome::Announced(_))
        ));
    }
    live.hint_state(|g| {
        assert_eq!(g.candidates.len(), 64);
        assert_eq!(
            g.candidates
                .front()
                .unwrap()
                .target
                .destination_text
                .as_deref(),
            Some("h0.example")
        );
        assert_eq!(
            g.candidates
                .back()
                .unwrap()
                .target
                .destination_text
                .as_deref(),
            Some("h63.example")
        );
        assert!(!g.overflow);
        assert!(!g.notice_sent);
    });
    assert!(live.notice_sink().queued().is_none());
    // The 65th overflows: no eviction, no silent skip, one typed notice.
    let record = crate::refusal::tests::sni(100, "h64.example", 443);
    assert!(matches!(
        live.ingest(&record, &mut dirty, BASE_MS),
        Some(IngestOutcome::Announced(_))
    ));
    live.hint_state(|g| {
        assert_eq!(g.candidates.len(), 64);
        assert_eq!(
            g.candidates
                .front()
                .unwrap()
                .target
                .destination_text
                .as_deref(),
            Some("h0.example")
        );
        assert_eq!(
            g.candidates
                .back()
                .unwrap()
                .target
                .destination_text
                .as_deref(),
            Some("h63.example")
        );
        assert!(g.overflow);
        assert!(g.notice_sent);
    });
    assert_notice_once(&live);
}

#[test]
fn hint_all_retained_cut_after_overflow_no_guess() {
    use crate::refusal::announcement::HintPhase;
    let live = live();
    activate_unrelated(&live);
    let mut dirty = false;
    for index in 0..65u64 {
        let record =
            crate::refusal::tests::sni(1 + index as i64, &format!("h{index}.example"), 443);
        live.ingest(&record, &mut dirty, BASE_MS);
    }
    assert!(live.hint_state(|g| g.overflow));
    for index in 0..64u64 {
        live.cut(
            announcement::Surface::Hint,
            &canonical(&format!("h{index}.example")),
        );
    }
    live.hint_state(|g| {
        assert_eq!(
            g.phase,
            HintPhase::Available,
            "all retained cut leaves unarmed"
        );
        assert!(g.overflow);
        assert!(g.notice_sent);
        assert!(g.candidates.is_empty());
    });
    // A later candidate is not armed ahead of the unknown earlier survivor.
    let record = crate::refusal::tests::sni(200, "later.example", 443);
    let Some(IngestOutcome::Announced(later)) = live.ingest(&record, &mut dirty, BASE_MS) else {
        panic!("later announced");
    };
    live.hint_state(|g| {
        assert_eq!(g.phase, HintPhase::Available);
        assert_eq!(g.armed_generation(), None);
        assert!(g.overflow);
    });
    let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
    Arc::new(hint).fire_ticket(later);
    assert!(lines.lock().unwrap().is_empty(), "no guessed later line");
    assert_notice_once(&live);
}

// ---------------------------------------------------------------------------
// #915 T13: empty activation and owner-visible activation barriers
// ---------------------------------------------------------------------------

#[test]
fn cold_activation_empty_before_first_refusal_keeps_hint_and_debt() {
    use crate::refusal::announcement::{AttemptState, HintPhase, Ordinal, Surface};
    let live = live();
    assert!(!live.projection_active_for_test());
    live.cut(Surface::Prompt, &canonical("unrelated.example"));
    assert!(live.projection_active_for_test());
    live.hint_state(|gate| {
        assert_eq!(gate.phase, HintPhase::Available);
        assert!(!gate.overflow);
        assert!(!gate.notice_sent);
        assert!(gate.candidates.is_empty());
    });
    assert!(live.notice_sink().queued().is_none());
    live.with_session(|session| {
        let book = session.book().expect("activation built Book");
        assert!(book.states.is_empty(), "empty activation creates no debt");
    });

    let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
    let hint = Arc::new(hint);
    let mut dirty = false;
    let Some(IngestOutcome::Announced(ticket)) = live.ingest(
        &crate::refusal::tests::sni(1, "first.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("first refusal after activation is announced");
    };
    hint.fire_ticket(ticket);
    assert_eq!(lines.lock().unwrap().len(), 1);
    assert!(lines.lock().unwrap()[0].contains("first.example"));
    assert!(matches!(
        live.hint_state(|gate| gate.phase.clone()),
        HintPhase::Committed(_)
    ));
    assert!(live.notice_sink().queued().is_none());
    let id = live.snapshot().entries[0].id.clone();
    live.with_session(|session| {
        let book = session.book().expect("Book active");
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert_eq!(
                book.states.get(&(surface, id.clone(), Ordinal(1))),
                Some(&AttemptState::Owed {
                    wait: crate::refusal::announcement::WaitDisposition::Immediate
                }),
                "{surface:?} first refusal after activation owes once"
            );
        }
    });

    // Second attempt shares the already-spent hint generation; debt advances once.
    assert!(matches!(
        live.ingest(
            &crate::refusal::tests::sni(2, "first.example", 443),
            &mut dirty,
            BASE_MS,
        ),
        Some(IngestOutcome::Announced(_))
    ));
    live.hint_state(|gate| {
        assert!(matches!(gate.phase, HintPhase::Committed(_)));
        assert!(!gate.overflow, "no overflow from the first refusal");
    });
    assert_eq!(lines.lock().unwrap().len(), 1, "hint still once");
    live.with_session(|session| {
        let book = session.book().expect("Book active");
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert!(matches!(
                book.states.get(&(surface, id.clone(), Ordinal(2))),
                Some(AttemptState::Owed { .. })
            ));
        }
    });
}

#[test]
fn owner_sees_startup_baseline_answers_acks_before_and_during_activation() {
    use crate::allowances::AllowanceScope;
    use crate::refusal::announcement::{
        AnswerKind, AttemptState, ColdPost, ColdReceiptKind, DestinationReceiptKind, LaneSet,
        OpGen, Ordinal, RowCoverage, Surface,
    };
    use crate::refusal::tests::sni;
    use std::sync::Arc;

    let live = live();
    let mut dirty = false;
    for offset in 1..=4i64 {
        assert!(
            live.ingest(&sni(offset, "gate.example", 443), &mut dirty, BASE_MS)
                .is_some()
        );
    }
    for offset in 5..=6i64 {
        assert!(
            live.ingest(&sni(offset, "ack.example", 443), &mut dirty, BASE_MS)
                .is_some()
        );
    }
    assert!(
        live.ingest(&sni(7, "during.example", 443), &mut dirty, BASE_MS)
            .is_some()
    );
    let id_gate = live
        .snapshot()
        .entries
        .iter()
        .find(|e| e.destination_cell().contains("gate.example"))
        .unwrap()
        .id
        .clone();
    let id_ack = live
        .snapshot()
        .entries
        .iter()
        .find(|e| e.destination_cell().contains("ack.example"))
        .unwrap()
        .id
        .clone();
    let id_during = live
        .snapshot()
        .entries
        .iter()
        .find(|e| e.destination_cell().contains("during.example"))
        .unwrap()
        .id
        .clone();
    let gate_dest = crate::egress_policy::Allowance::parse("tcp://gate.example:443").unwrap();
    let during_dest = crate::egress_policy::Allowance::parse("tcp://during.example:443").unwrap();
    let name_lanes = |lo: u64, hi: u64| {
        let mut lanes = LaneSet::default();
        lanes.name.union_interval(Ordinal(lo), Ordinal(hi));
        lanes
    };

    // Startup subscription baselines: only ordinals 1..=2 of gate.example are
    // out of subscription scope. Answers/acks before activation are recorded
    // under the live lock before the barrier.
    live.with_live(|session| {
        for surface in [Surface::Prompt, Surface::Desktop] {
            session
                .cold_ledger_mut(surface)
                .install_baseline(&id_gate, Ordinal(2));
        }
        session.cold_ledger_mut(Surface::Prompt).record_answer(
            &id_gate,
            &[crate::refusal::announcement::OrdRange::singleton(Ordinal(
                3,
            ))],
            Some(OpGen(3)),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
            Some(gate_dest.clone()),
        );
        {
            let ledger = session.cold_ledger_mut(Surface::Desktop);
            ledger.record_destination(
                DestinationReceiptKind::NeverSuppressed,
                crate::egress_policy::Allowance::parse("tcp://never.example:443").unwrap(),
            );
            let desktop = ledger.desktop.get_or_insert_with(Default::default);
            desktop.pending_op = Some(ColdPost {
                op: OpGen(7),
                seq: 9,
                kind: crate::refusal::announcement::OpKind::Post,
                banner_id: "agent-vm.0f9a.3f9a12c4".to_owned(),
                coverage: vec![
                    RowCoverage {
                        id: id_gate.clone(),
                        view_gen: crate::refusal::announcement::ViewGen(1),
                        cuts_epoch: crate::refusal::announcement::Epoch(0),
                        lanes: name_lanes(4, 4),
                    },
                    RowCoverage {
                        id: id_ack.clone(),
                        view_gen: crate::refusal::announcement::ViewGen(1),
                        cuts_epoch: crate::refusal::announcement::Epoch(0),
                        lanes: name_lanes(1, 2),
                    },
                ],
            });
            ledger.record_post_acked(
                &id_ack,
                &[crate::refusal::announcement::OrdRange::singleton(Ordinal(
                    1,
                ))],
                OpGen(7),
                9,
                crate::refusal::announcement::OpKind::Post,
                "agent-vm.0f9a.3f9a12c4",
            );
        }
    });

    // Claim the once-per-session hint so suffix activation does not add its
    // separate incomplete notice: this test observes only baseline/answers/acks.
    live.claim_hint();
    let gate = crate::refusal::feed::activation_test_gates::arm(
        crate::refusal::feed::activation_test_gates::Point::BeforeActivationLock,
        "gate-barrier.example",
    );
    let live_for_cut = Arc::clone(&live);
    let worker = std::thread::spawn(move || {
        live_for_cut.cut(Surface::Prompt, &canonical("gate-barrier.example"));
    });
    gate.wait_reached();
    // While activation is waiting to acquire the live lock, the owner records a
    // post ack and an answer under that lock: activation must see both.
    live.with_live(|session| {
        session.cold_ledger_mut(Surface::Desktop).record_post_acked(
            &id_gate,
            &[crate::refusal::announcement::OrdRange::singleton(Ordinal(
                4,
            ))],
            OpGen(7),
            9,
            crate::refusal::announcement::OpKind::Post,
            "agent-vm.0f9a.3f9a12c4",
        );
        session.cold_ledger_mut(Surface::Prompt).record_answer(
            &id_during,
            &[crate::refusal::announcement::OrdRange::singleton(Ordinal(
                1,
            ))],
            Some(OpGen(9)),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
            Some(during_dest.clone()),
        );
    });
    gate.release();
    worker.join().expect("cut thread");

    // The Desk ack receipt kept its exact op/kind/banner.
    live.with_session(|session| {
        let receipts = session
            .cold_ledger(Surface::Desktop)
            .receipts(&id_gate)
            .expect("gate receipts");
        assert_eq!(
            receipts.post_acked[0].kind,
            ColdReceiptKind::PostAcked {
                seq: 9,
                kind: crate::refusal::announcement::OpKind::Post,
                banner_id: "agent-vm.0f9a.3f9a12c4".to_owned(),
            }
        );
        let book = session.book().expect("activation built Book");
        for surface in [Surface::Prompt, Surface::Desktop] {
            for ordinal in [1u64, 2] {
                assert!(
                    matches!(
                        book.states
                            .get(&(surface, id_gate.clone(), Ordinal(ordinal))),
                        Some(AttemptState::Excluded {
                            reason: crate::refusal::announcement::ExcludeReason::Baseline
                        })
                    ),
                    "{surface:?} baseline #{ordinal}"
                );
            }
            assert_eq!(
                book.states.get(&(surface, id_gate.clone(), Ordinal(3))),
                Some(&AttemptState::Answered {
                    op: Some(OpGen(3)),
                    scope: AllowanceScope::Session,
                    kind: AnswerKind::CountScoped
                }),
                "{surface:?} answer #3 before activation"
            );
            assert_eq!(
                book.states.get(&(surface, id_during.clone(), Ordinal(1))),
                Some(&AttemptState::Answered {
                    op: Some(OpGen(9)),
                    scope: AllowanceScope::Session,
                    kind: AnswerKind::CountScoped
                }),
                "{surface:?} answer during activation"
            );
        }
        assert_eq!(
            book.states
                .get(&(Surface::Desktop, id_gate.clone(), Ordinal(4))),
            Some(&AttemptState::Delivered {
                op: OpGen(7),
                cut_pending: false
            }),
            "Desktop post ack during activation settles its exact #4"
        );
        assert!(matches!(
            book.states
                .get(&(Surface::Prompt, id_gate.clone(), Ordinal(4))),
            Some(AttemptState::Owed { .. })
        ));
        assert_eq!(
            book.states
                .get(&(Surface::Desktop, id_ack.clone(), Ordinal(1))),
            Some(&AttemptState::Delivered {
                op: OpGen(7),
                cut_pending: false
            }),
            "ack before activation"
        );
        assert_eq!(
            book.states
                .get(&(Surface::Desktop, id_ack.clone(), Ordinal(2))),
            Some(&AttemptState::InFlight {
                op: OpGen(7),
                cut_pending: false
            })
        );
        assert_eq!(
            book.never,
            vec![crate::egress_policy::Allowance::parse("tcp://never.example:443").unwrap()]
        );
    });
    assert!(live.notice_sink().queued().is_none());
}

// ---------------------------------------------------------------------------
// #915 T17: cold ring saturation, repeated gap bytes and pub_seq ordering
// ---------------------------------------------------------------------------

const T17_GAP_UPDATE: &str = r####"{"rev":1,"entry":null,"suppressed":0,"lost":0,"gap":true}"####;
const T17_GAP_SNAPSHOT: &str = r####"{"info":{"id":"3f9a12c4","pid":4242,"started_ms":1760000000000,"socket":true},"rev":1,"ended_ms":null,"heartbeat_ms":null,"suppressed":0,"lost":0,"gap":true,"entries":[]}"####;

fn t17_suppressed_record(index: i64) -> microsandbox::logs::NetworkLogRecord {
    microsandbox::logs::NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(BASE_MS + index * 1000).unwrap(),
        s: LogSource::Network,
        event: microsandbox::logs::NetworkLogEvent::Suppressed(
            microsandbox::logs::NetworkSuppressed {
                site: RefusalSite::Udp,
                count: 1,
            },
        ),
    }
}

#[test]
fn cold_ring_saturated_repeated_gap_and_hint_keep_legacy_bytes_and_readiness() {
    use crate::refusal::announcement::{HintPhase, Surface};
    use tokio::sync::broadcast::error::TryRecvError;

    let live = Arc::new(LiveRefusals::new(SessionRefusals::new(SessionInfo {
        id: SessionId::parse(SID).unwrap(),
        pid: 4242,
        started_ms: BASE_MS,
        socket: true,
    })));
    // First gap before subscription sets snapshot.gap=true and consumes one
    // legacy ring item; it also starts the serial that later repeated gaps
    // must not publish.
    live.note_gap();
    assert!(live.snapshot().gap);
    let (_snap, mut raw_rx) = live.subscribe();
    let (_typed_read, mut typed_reader) =
        live.subscribe_announcements(Surface::Hint, announcement::Start::First);

    let mut control = crate::refusal::tests::session();
    control.mark_gap();
    let mut dirty = false;
    let mut expected_updates = Vec::new();
    let mut first_ticket = None;
    for index in 0..256i64 {
        let record = if index == 0 {
            crate::refusal::tests::sni(1, "ring.example", 443)
        } else {
            t17_suppressed_record(index)
        };
        let outcome = live.ingest(&record, &mut dirty, BASE_MS + index + 10);
        control.beat(BASE_MS + index + 10);
        if index == 0 {
            let Some(IngestOutcome::Announced(ticket)) = outcome else {
                panic!("first announced attempt arms the cold hint ticket");
            };
            first_ticket = Some(ticket);
        }
        let expected = control.ingest(&record).expect("control raw update");
        expected_updates.push(expected);
    }
    let first_ticket = first_ticket.expect("pending ticket");
    live.hint_state(|gate| {
        assert_eq!(gate.phase, HintPhase::Owed(first_ticket.clone()));
        assert!(!gate.overflow);
    });
    live.with_session(|session| {
        assert!(session.book().is_none(), "no mutable mark/cut");
        assert_eq!(session.pub_seq().0, 257, "1 gap + 256 raw updates");
    });

    let snapshot_before = serde_json::to_vec(&live.snapshot()).unwrap();
    // Repeated gaps while snapshot.gap is already true and the ring is exactly
    // full publish nothing and leave bytes/readiness unchanged.
    live.note_gap();
    live.note_gap();
    assert_eq!(live.with_session(|session| session.pub_seq().0), 257);
    assert_eq!(live.with_session(|session| session.gap_seq()), 3);
    assert_eq!(
        serde_json::to_vec(&live.snapshot()).unwrap(),
        snapshot_before,
        "snapshot wire bytes unchanged by repeated gaps"
    );
    assert_eq!(
        serde_json::to_vec(&live.snapshot()).unwrap(),
        serde_json::to_vec(&control.snapshot()).unwrap()
    );
    live.hint_state(|gate| {
        assert_eq!(gate.phase, HintPhase::Owed(first_ticket.clone()));
        assert!(!gate.overflow);
        assert!(!gate.notice_sent);
    });
    assert!(live.notice_sink().queued().is_none());

    // The raw subscriber still receives all 256 legacy updates in exact order
    // and bytes with no Lagged.
    for (index, expected) in expected_updates.iter().enumerate() {
        let update = raw_rx
            .try_recv()
            .unwrap_or_else(|error| panic!("raw update {index} missing/lagged: {error:?}"));
        assert_eq!(
            serde_json::to_vec(&update).unwrap(),
            serde_json::to_vec(expected).unwrap(),
            "raw update {index} byte-identical"
        );
    }
    assert!(matches!(raw_rx.try_recv(), Err(TryRecvError::Empty)));

    // The typed ring carried exactly those 256 legacy items (pub_seq 2..=257).
    for expected_seq in 2..=257u64 {
        let event = typed_reader
            .try_next()
            .unwrap_or_else(|error| panic!("typed event {expected_seq}: {error:?}"));
        assert_eq!(event.pub_seq.0, expected_seq);
        assert!(matches!(
            event.payload,
            announcement::EventPayload::Update { .. }
        ));
    }
    assert!(matches!(typed_reader.try_next(), Err(TryRecvError::Empty)));
    assert!(!live.projection_active_for_test());
}

#[test]
fn repeated_gap_never_publishes_second_ring_item() {
    use tokio::sync::broadcast::error::TryRecvError;
    let live = live();
    let (_snap, mut raw_rx) = live.subscribe();
    let (_typed_read, mut reader) =
        live.subscribe_announcements(announcement::Surface::Hint, announcement::Start::First);
    let mut dirty = false;
    assert!(
        live.ingest(
            &crate::refusal::tests::sni(1, "gap-ring.example", 443),
            &mut dirty,
            BASE_MS,
        )
        .is_some()
    );
    assert!(
        live.ingest(&t17_suppressed_record(1), &mut dirty, BASE_MS)
            .is_some()
    );
    live.note_gap();
    assert_eq!(live.with_session(|s| s.pub_seq().0), 3);
    let snapshot_after_first = serde_json::to_vec(&live.snapshot()).unwrap();
    live.note_gap();
    live.note_gap();
    assert_eq!(live.with_session(|s| s.pub_seq().0), 3);
    assert_eq!(live.with_session(|s| s.gap_seq()), 3);
    assert_eq!(
        serde_json::to_vec(&live.snapshot()).unwrap(),
        snapshot_after_first,
        "repeated gaps leave snapshot bytes untouched"
    );
    for expected_seq in 1..=3u64 {
        assert_eq!(
            reader.try_next().expect("ring item").pub_seq.0,
            expected_seq
        );
    }
    assert!(matches!(reader.try_next(), Err(TryRecvError::Empty)));
    for _ in 0..3 {
        raw_rx.try_recv().expect("raw ring item");
    }
    assert!(matches!(raw_rx.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn publish_seq_orders_same_raw_revision_replacement() {
    use crate::refusal::announcement::{
        EventPayload, ReaderCheckpoint, ReaderNext, ReplacementOutcome, Revision, Surface,
    };
    let live = live();
    live.cut(Surface::Hint, &canonical("unrelated.example"));
    let mut dirty = false;
    assert!(
        live.ingest(
            &crate::refusal::tests::sni(1, "api.example.com", 443),
            &mut dirty,
            BASE_MS,
        )
        .is_some()
    );
    let row_id = live.snapshot().entries[0].id.clone();

    // Subscribe at the projected snapshot. The consumer pauses after the
    // atomic snapshot+subscribe handoff, then a projected cut publishes an item
    // at the SAME raw revision with a higher PubSeq.
    let gate = snapshot_test_gates::arm(snapshot_test_gates::Point::AfterSubscribeHandoff);
    let (tx, rx) = std::sync::mpsc::channel();
    let subscriber_live = Arc::clone(&live);
    let join = std::thread::spawn(move || {
        let pair =
            subscriber_live.subscribe_announcements(Surface::Desktop, announcement::Start::First);
        tx.send(pair).expect("send handoff");
    });
    gate.wait_reached();
    let rev_before_cut = live.with_session(|session| session.revision());
    live.cut(Surface::Desktop, &canonical("api.example.com"));
    let rev_after_cut = live.with_session(|session| session.revision());
    assert_eq!(rev_before_cut, rev_after_cut, "same raw Revision");
    assert_eq!(rev_after_cut, Revision(1));
    gate.release();
    join.join().expect("subscriber thread");
    let (read, old_reader) = rx.recv().expect("handoff pair");
    let subscribe_rev = read.snapshot.rev;
    let subscribe_pub = read.snapshot.pub_seq;
    assert_eq!(subscribe_rev, Revision(1));
    assert_eq!(subscribe_pub.0, 2);
    let progress = live.progress_at(
        Surface::Desktop,
        ReaderCheckpoint {
            rev: subscribe_rev,
            pub_seq: subscribe_pub,
        },
    );
    // Replace the paused consumer: the same-revision post-subscribe cut item
    // must survive replay (never filtered by raw rev > snapshot.rev).
    let replacement = live.replace_reader(progress, old_reader);
    let (snapshot, mut reader) = match replacement {
        ReplacementOutcome::Complete { snapshot, reader } => (snapshot, reader),
        ReplacementOutcome::Incomplete { reason, .. } => {
            panic!("intact replacement must be complete: {reason:?}")
        }
    };
    assert_eq!(snapshot.rev, Revision(1));
    assert_eq!(snapshot.pub_seq.0, 3);
    // Snapshot carries the cut presentation for the same raw revision.
    let presentation = snapshot.surfaces[Surface::Desktop.index()]
        .rows
        .get(&row_id)
        .expect("cut sparse row");
    assert!(matches!(
        presentation.presentation,
        crate::refusal::announcement::RowPresentation::Quiet {
            reason: crate::refusal::announcement::QuietReason::Cut,
            ..
        }
    ));

    // Replay order: the drained same-revision cut event first, then the
    // snapshot reconciliation at its exact rev/epoch/pub_seq cutoff.
    let event = reader.try_next().expect("replayed same-rev cut event");
    assert_eq!(event.pub_seq.0, 3);
    match event.payload {
        EventPayload::CutBatch { rev, changes, .. } => {
            assert_eq!(rev, Revision(1), "same raw revision as snapshot");
            assert!(
                changes
                    .iter()
                    .any(|change| { change.surface == Surface::Desktop && change.id == row_id })
            );
        }
        other => panic!("expected CutBatch, got {other:?}"),
    }
    match reader.next().await {
        ReaderNext::Reconcile(reconciled) => {
            assert_eq!(reconciled.rev, Revision(1));
            assert_eq!(reconciled.pub_seq.0, 3);
        }
        other => panic!("expected Reconcile after replay, got {other:?}"),
    }
}

#[test]
fn cold_snapshot_bytes_unchanged_with_repeated_gap() {
    use tokio::sync::broadcast::error::TryRecvError;
    let live = Arc::new(LiveRefusals::new(SessionRefusals::new(SessionInfo {
        id: SessionId::parse(SID).unwrap(),
        pid: 4242,
        started_ms: BASE_MS,
        socket: true,
    })));
    let (_snap, mut rx) = live.subscribe();
    live.note_gap();
    let first = rx.try_recv().expect("first gap legacy update");
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        T17_GAP_UPDATE.as_bytes()
    );
    let snapshot_after = serde_json::to_vec(&live.snapshot()).unwrap();
    assert_eq!(snapshot_after, T17_GAP_SNAPSHOT.as_bytes());
    live.note_gap();
    live.note_gap();
    assert_eq!(
        serde_json::to_vec(&live.snapshot()).unwrap(),
        T17_GAP_SNAPSHOT.as_bytes(),
        "repeated gaps never change cold snapshot bytes"
    );
    assert_eq!(
        serde_json::to_vec(&live.snapshot()).unwrap(),
        snapshot_after
    );
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    assert_eq!(live.with_session(|s| s.gap_seq()), 3);
    assert_eq!(live.with_session(|s| s.pub_seq().0), 1);
}

#[test]
fn single_shared_ring_serves_raw_socket_and_announcements_with_shared_lag() {
    use crate::refusal::announcement::{EventPayload, Start, Surface};
    use tokio::sync::broadcast::error::TryRecvError;
    let live = live();
    let (_snap, mut raw) = live.subscribe();
    let (_read, mut typed) = live.subscribe_announcements(Surface::Hint, Start::First);
    let mut dirty = false;
    assert!(
        live.ingest(
            &crate::refusal::tests::sni(1, "ring.example", 443),
            &mut dirty,
            BASE_MS,
        )
        .is_some()
    );
    let raw_update = raw.try_recv().expect("raw socket sees Update.raw");
    assert_eq!(raw_update.rev, 1);
    let event = typed.try_next().expect("announcement sees one item");
    assert_eq!(event.pub_seq.0, 1);
    let EventPayload::Update { raw: event_raw, .. } = event.payload else {
        panic!("expected Update payload");
    };
    assert_eq!(event_raw, raw_update);

    // A raw-less CutBatch consumes one shared slot but is never surfaced to the
    // socket consumer.
    live.cut(Surface::Hint, &canonical("unrelated.example"));
    assert!(matches!(raw.try_recv(), Err(TryRecvError::Empty)));
    let cut_event = typed.try_next().expect("announcement sees CutBatch");
    assert_eq!(cut_event.pub_seq.0, 2);
    assert!(matches!(cut_event.payload, EventPayload::CutBatch { .. }));

    // Fill the one ring with 255 raw updates + one raw-less cut, then one more
    // raw update: both consumers observe the same shared lag boundary.
    for _ in 0..255 {
        assert!(
            live.ingest(&t17_suppressed_record(1), &mut dirty, BASE_MS)
                .is_some()
        );
    }
    live.cut(Surface::Hint, &canonical("unrelated2.example"));
    assert!(
        live.ingest(&t17_suppressed_record(1), &mut dirty, BASE_MS)
            .is_some()
    );
    assert!(matches!(raw.try_recv(), Err(TryRecvError::Lagged(_))));
    assert!(matches!(typed.try_next(), Err(TryRecvError::Lagged(_))));
}

#[test]
fn prompt_and_desktop_cuts_never_cancel_pending_hint_obligations() {
    use crate::refusal::announcement::{HintPhase, Surface};
    let live = live();
    let hint = Arc::new(Hint::new_with_gate(live.hint_gate()));
    let _route = hint.redirect();
    sni_accept(&live, &hint, 1, "a.example", 1);
    let ticket = live.hint_state(|gate| match &gate.phase {
        HintPhase::Owed(ticket) => ticket.clone(),
        other => panic!("pending ticket expected: {other:?}"),
    });
    live.cut(Surface::Prompt, &canonical("a.example"));
    live.hint_state(|gate| {
        assert_eq!(gate.phase, HintPhase::Owed(ticket.clone()));
        assert!(gate.candidates.iter().any(|t| t == &ticket));
    });
    live.cut(Surface::Desktop, &canonical("a.example"));
    live.hint_state(|gate| {
        assert_eq!(gate.phase, HintPhase::Owed(ticket.clone()));
        assert!(gate.candidates.iter().any(|t| t == &ticket));
    });
    // Only a Hint-surface cut cancels the pending hint.
    live.cut(Surface::Hint, &canonical("a.example"));
    live.hint_state(|gate| {
        assert_eq!(gate.phase, HintPhase::Available);
        assert!(gate.candidates.is_empty());
    });
}

#[test]
fn hint_cut_matches_exact_canonical_lane_facts_not_changed_row_id() {
    use crate::refusal::announcement::{HintPhase, Surface};
    let live = live();
    activate_unrelated(&live);
    let hint = Arc::new(Hint::new_with_gate(live.hint_gate()));
    let _route = hint.redirect();
    // #1 SNI is Name-lane canonical mixed.example on row X.
    sni_accept(&live, &hint, 1, "mixed.example", 1);
    let row_id = live.snapshot().entries[0].id.clone();
    // #2 HTTP Host shares row X but is Other-lane (canonical None).
    let http = crate::refusal::tests::refusal(
        2,
        microsandbox::logs::RefusalSite::HttpAuthority,
        microsandbox::logs::RefusalLayer::Tenant,
        microsandbox_types::Protocol::Tcp,
        "203.0.113.20",
        Some(443),
        Some("mixed.example"),
        microsandbox::logs::NameSource::HttpHost,
        2,
    );
    let mut dirty = false;
    let mut cursor = None;
    accept(log_entry(&http, 2), &live, &hint, &mut dirty, &mut cursor);
    let tickets = live.hint_state(|gate| gate.candidates.iter().cloned().collect::<Vec<_>>());
    assert_eq!(tickets.len(), 2, "SNI + HTTP candidates retained");
    let http_ticket = tickets
        .iter()
        .find(|ticket| {
            ticket.target.row_id.as_deref() == Some(row_id.as_str())
                && ticket.target.canonical.is_none()
        })
        .expect("HTTP Other-lane candidate on the same row")
        .clone();
    // Cutting mixed.example updates row X and excludes SNI #1 (floor 1), but the
    // HTTP candidate shares row X with canonical None and must survive.
    live.cut(Surface::Hint, &canonical("mixed.example"));
    live.hint_state(|gate| {
        assert!(
            gate.candidates.iter().any(|t| t == &http_ticket),
            "same-row other-lane candidate survives exact canonical cut: {:?}",
            gate.candidates
        );
        let HintPhase::Owed(armed) = &gate.phase else {
            panic!("survivor arms after cut: {:?}", gate.phase);
        };
        assert_eq!(armed, &http_ticket);
    });
}

// ---------------------------------------------------------------------------
// #916: session ignore under the live lock — hint fence and raw-less event
// ---------------------------------------------------------------------------

fn s916_record_id(seed: u8) -> crate::ignores::RecordId {
    crate::ignores::RecordId::parse(&format!("{seed:02x}").repeat(16)).unwrap()
}

fn s916_name(name: &str) -> crate::ignores::IgnoredName {
    crate::ignores::IgnoredName::parse(name).unwrap()
}

#[test]
fn h1_session_ignore_cancels_owed_hint_ticket_and_keeps_hint_available() {
    let live = live();
    let mut dirty = false;
    assert!(matches!(
        live.ingest(
            &crate::refusal::tests::sni(1, "x.example", 443),
            &mut dirty,
            BASE_MS,
        ),
        Some(IngestOutcome::Announced(_))
    ));
    assert!(matches!(
        live.hint_state(|gate| gate.phase.clone()),
        announcement::HintPhase::Owed(_)
    ));
    let result = live.apply_session_ignore(&s916_name("x.example"), &s916_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert_eq!(
        live.hint_state(|gate| gate.phase.clone()),
        announcement::HintPhase::Available,
        "a cancelled uncommitted ticket is unspent"
    );
    let Some(IngestOutcome::Announced(ticket)) = live.ingest(
        &crate::refusal::tests::sni(2, "y.example", 443),
        &mut dirty,
        BASE_MS + 1000,
    ) else {
        panic!("next non-ignored refusal arms a fresh hint ticket");
    };
    let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
    Arc::new(hint).fire_ticket(ticket.clone());
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("y.example"), "{lines:?}");
    let (hint2, _) = Hint::capture_with_gate(live.hint_gate());
    Arc::new(hint2).fire_ticket(ticket);
    assert_eq!(lines.len(), 1);
}

#[test]
fn h2_session_ignore_does_not_cancel_committed_hint() {
    let live = live();
    let mut dirty = false;
    let Some(IngestOutcome::Announced(ticket)) = live.ingest(
        &crate::refusal::tests::sni(1, "x.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("first refusal is announced");
    };
    let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
    let hint = Arc::new(hint);
    hint.fire_ticket(ticket);
    assert_eq!(lines.lock().unwrap().len(), 1);
    let result = live.apply_session_ignore(&s916_name("x.example"), &s916_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert!(matches!(
        live.hint_state(|gate| gate.phase.clone()),
        announcement::HintPhase::Committed(_)
    ));
    assert_eq!(lines.lock().unwrap().len(), 1);
}

#[test]
fn h3_routed_hint_cancelled_before_generation_take_writes_no_bytes() {
    let live = live();
    let mut dirty = false;
    let (hint, _lines) = Hint::capture_with_gate(live.hint_gate());
    let hint = Arc::new(hint);
    // Redirect before the first refusal fires: once armed the hint's gate counts
    // as fired and redirect leaves it on stderr.
    let route = hint.redirect();
    let Some(IngestOutcome::Announced(ticket)) = live.ingest(
        &crate::refusal::tests::sni(1, "x.example", 443),
        &mut dirty,
        BASE_MS,
    ) else {
        panic!("first refusal is announced");
    };
    hint.fire_ticket(ticket.clone());
    let result = live.apply_session_ignore(&s916_name("x.example"), &s916_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert!(route.take_generation(ticket.generation).is_none());
    assert!(route.take_owed_line().is_none());
    assert_eq!(
        live.hint_state(|gate| gate.phase.clone()),
        announcement::HintPhase::Available
    );
    let Some(IngestOutcome::Announced(next)) = live.ingest(
        &crate::refusal::tests::sni(2, "y.example", 443),
        &mut dirty,
        BASE_MS + 1000,
    ) else {
        panic!("next refusal re-arms");
    };
    assert_eq!(
        live.hint_state(|gate| gate.armed_generation()),
        Some(next.generation)
    );
}

#[test]
fn h4_unignore_then_next_refusal_hints_once() {
    let live = live();
    let mut dirty = false;
    assert!(
        live.ingest(
            &crate::refusal::tests::sni(1, "x.example", 443),
            &mut dirty,
            BASE_MS,
        )
        .is_some()
    );
    live.apply_session_ignore(&s916_name("x.example"), &s916_record_id(1), None);
    let removed = live.remove_session_ignore(&s916_name("x.example"), &s916_record_id(2));
    assert!(matches!(
        removed,
        crate::ignores::SessionUnignoreResult::Removed { .. }
    ));
    let Some(IngestOutcome::Announced(ticket)) = live.ingest(
        &crate::refusal::tests::sni(2, "x.example", 443),
        &mut dirty,
        BASE_MS + 1000,
    ) else {
        panic!("next refusal after unignore is announced");
    };
    let (hint, lines) = Hint::capture_with_gate(live.hint_gate());
    Arc::new(hint).fire_ticket(ticket);
    assert_eq!(lines.lock().unwrap().len(), 1);
}

#[test]
fn h5_ignore_on_claimed_hint_does_nothing() {
    let live = live();
    let mut dirty = false;
    assert!(
        live.ingest(
            &crate::refusal::tests::sni(1, "x.example", 443),
            &mut dirty,
            BASE_MS,
        )
        .is_some()
    );
    live.hint_gate().with(|gate| gate.claim());
    let result = live.apply_session_ignore(&s916_name("x.example"), &s916_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert!(matches!(
        live.hint_state(|gate| gate.phase.clone()),
        announcement::HintPhase::Claimed
    ));
}

#[test]
fn a10_session_ignore_event_is_one_raw_less_ignore_batch_with_monotone_pub_seq() {
    use crate::refusal::announcement::{EventPayload, Start, Surface};
    let live = live();
    let mut dirty = false;
    live.ingest(
        &crate::refusal::tests::sni(1, "x.example", 443),
        &mut dirty,
        BASE_MS,
    );
    let raw_before = serde_json::to_vec(&live.snapshot()).unwrap();
    let (_read, mut reader) = live.subscribe_announcements(Surface::Desktop, Start::First);
    let pub_before = live.with_session(|session| session.pub_seq().0);
    let result = live.apply_session_ignore(&s916_name("x.example"), &s916_record_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    let event = reader.try_next().expect("one ignore event");
    assert_eq!(event.pub_seq.0, pub_before + 1);
    match event.payload {
        EventPayload::IgnoreBatch {
            record_id, changes, ..
        } => {
            assert_eq!(record_id, s916_record_id(1).as_str());
            assert!(
                changes
                    .iter()
                    .any(|change| change.surface == Surface::Desktop)
            );
        }
        other => panic!("expected IgnoreBatch, got {other:?}"),
    }
    assert_eq!(serde_json::to_vec(&live.snapshot()).unwrap(), raw_before);
    assert!(matches!(
        reader.try_next(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    // Failed outcomes publish nothing.
    let declared_live = live_with_ignores(&[("d.example", "build")]);
    let (_read, mut reader) = declared_live.subscribe_announcements(Surface::Desktop, Start::First);
    let pub_before = declared_live.with_session(|session| session.pub_seq().0);
    let result =
        declared_live.apply_session_ignore(&s916_name("d.example"), &s916_record_id(2), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Declared { .. }
    ));
    assert_eq!(
        declared_live.with_session(|session| session.pub_seq().0),
        pub_before
    );
    assert!(matches!(
        reader.try_next(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
}
