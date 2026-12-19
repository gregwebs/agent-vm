//! The store's own rules: serialization, eviction, damage and reservation.
//!
//! `flock` is per open file description, so two threads that open the lock file
//! separately contend exactly as two processes do — which is what makes the
//! concurrency row here evidence about the production shape.

use super::*;
use crate::refusal::{Destination, EntryKey, Kind, RefusalEntry, SessionInfo};

const HASH: &str = "ab12cd34ef56";
const NOW: i64 = 1_790_000_000_000;

fn sid(text: &str) -> SessionId {
    SessionId::parse(text).expect("an 8-hex session ID")
}

fn session(text: &str, socket: bool) -> SessionSnapshot {
    SessionSnapshot::new(SessionInfo {
        id: sid(text),
        pid: text.parse::<u32>().unwrap_or(1),
        started_ms: NOW - 1_000,
        socket,
    })
}

fn entry(id: &str, key: &str, last_ms: i64) -> RefusalEntry {
    RefusalEntry {
        id: id.to_owned(),
        key: EntryKey {
            kind: Kind::NetworkDenial,
            destination: Destination::Address {
                protocol: "tcp".into(),
                ip: Some("203.0.113.10".parse().unwrap()),
                port: Some(443),
            },
            credential: None,
        },
        layer: "tenant".into(),
        last_site: key.to_owned(),
        last_ip: Some("203.0.113.10".parse().unwrap()),
        name: None,
        last_location: None,
        last_reason: None,
        last_revision: 1,
        count: 1,
        ignored: None,
        first_ms: last_ms,
        last_ms,

        ..Default::default()
    }
}

fn filled(mut snapshot: SessionSnapshot, count: usize, last_ms: i64) -> SessionSnapshot {
    for index in 0..count {
        snapshot
            .entries
            .push(entry(&format!("{index:08x}"), "tcp-syn", last_ms));
    }
    snapshot
}

/// A `0700` directory this euid owns. These tests never boot a guest, so the
/// system temp dir is only a location — nothing here asserts on its spelling.
fn dir() -> (tempfile::TempDir, SessionsDir) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(format!("{HASH}.sessions"));
    let dir = SessionsDir::open_or_create(&path).unwrap();
    (root, dir)
}

fn file_mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn log_is_0600_in_a_0700_dir() {
    let (_root, dir) = dir();
    assert_eq!(file_mode(dir.path()), 0o700);
    let own = filled(session("00000001", true), 1, NOW);
    dir.write(&own, NOW).unwrap();
    assert_eq!(file_mode(&dir.record()), 0o600);
    assert_eq!(file_mode(&dir.lock_path()), 0o600);
}

#[test]
fn merge_replaces_only_the_writers_session() {
    let (_root, dir) = dir();
    let mine = filled(session("00000001", true), 1, NOW);
    let theirs = filled(session("00000002", true), 2, NOW);
    dir.write(&theirs, NOW).unwrap();
    dir.write(&mine, NOW).unwrap();
    let log = dir.read().unwrap();
    assert_eq!(log.sessions.len(), 2);
    let reloaded = |id: &str| {
        log.sessions
            .iter()
            .find(|session| session.info.id.as_str() == id)
            .unwrap()
            .clone()
    };
    assert_eq!(reloaded("00000001").entries.len(), 1);
    assert_eq!(reloaded("00000002").entries.len(), 2);

    // The writer's second write replaces its own record, never the other's.
    let mine = filled(session("00000001", true), 3, NOW);
    dir.write(&mine, NOW).unwrap();
    let log = dir.read().unwrap();
    assert_eq!(log.sessions.len(), 2);
    assert_eq!(
        log.sessions
            .iter()
            .find(|s| s.info.id.as_str() == "00000001")
            .unwrap()
            .entries
            .len(),
        3
    );
    assert_eq!(
        log.sessions
            .iter()
            .find(|s| s.info.id.as_str() == "00000002")
            .unwrap()
            .entries
            .len(),
        2
    );
}

#[test]
fn two_writers_on_independent_descriptors_serialize() {
    let (_root, dir) = dir();
    // Both threads open the lock file themselves, so they contend as two
    // processes would. Each writes 20 times; every write must land.
    let mut handles = Vec::new();
    for writer in 0..2u8 {
        let dir = dir.clone();
        handles.push(std::thread::spawn(move || {
            let own = filled(session(&format!("0000000{writer}",), true), 1, NOW);
            for round in 0..20 {
                let mut own = own.clone();
                own.rev = round;
                dir.write(&own, NOW).unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let log = dir.read().unwrap();
    assert_eq!(log.sessions.len(), 2, "no writer lost the other's record");
    // Both records are the last write of their thread.
    for session in &log.sessions {
        assert_eq!(session.rev, 19);
    }
}

#[test]
fn eviction_is_deterministic_and_counted() {
    // The ordering rule, over a log built in memory: no file I/O, so the
    // evidence is about the rule rather than about the disk.
    let build = || {
        let mut log = Log::new(0, Vec::new());
        let mut ended = filled(session("00000001", true), 600, NOW - 30_000);
        ended.info.started_ms = NOW - 30_000;
        ended.ended_ms = Some(NOW - 25_000);
        let mut ended_later = filled(session("00000002", true), 600, NOW - 20_000);
        ended_later.info.started_ms = NOW - 20_000;
        ended_later.ended_ms = Some(NOW - 15_000);
        for index in 0..4u8 {
            let mut live = filled(session(&format!("0000009{index}"), true), 300, NOW - 1_000);
            live.info.started_ms = NOW - 1_000;
            log.sessions.push(live);
        }
        log.sessions.push(ended);
        log.sessions.push(ended_later);
        log
    };
    let mut first = build();
    let evicted = first.evict("00000090");
    let mut second = build();
    assert_eq!(evicted, second.evict("00000090"));
    assert_eq!(evicted, 1, "an ended session goes before any live one");
    assert!(first.total_entries() <= MAX_LOG_ENTRIES);
    let ids = |log: &Log| -> Vec<String> {
        log.sessions
            .iter()
            .map(|session| session.info.id.as_str().to_owned())
            .collect()
    };
    assert_eq!(ids(&first), ids(&second), "one ordering, computed once");
    let survivors = ids(&first);
    // The older ended session is the first to go; the newer ended one still
    // fits, and no live session is touched while an ended one remains.
    assert!(!survivors.contains(&"00000001".to_owned()), "{survivors:?}");
    assert!(survivors.contains(&"00000002".to_owned()), "{survivors:?}");
    for index in 0..4 {
        assert!(survivors.contains(&format!("0000009{index}")));
    }
    assert!(
        survivors.contains(&"00000090".to_owned()),
        "the writer's own session is never evicted: {survivors:?}"
    );

    // Oldest activity first among equals: with the ended sessions gone, the
    // older live session is the next to go — and a live one is not counted,
    // because its owner writes it back.
    let mut log = Log::new(0, Vec::new());
    for (text, at) in [("0000000a", NOW - 9_000), ("0000000b", NOW - 2_000)] {
        let mut live = filled(session(text, true), 1_100, at);
        live.info.started_ms = at;
        log.sessions.push(live);
    }
    assert_eq!(log.evict("0000000b"), 0, "a live eviction is not a loss");
    assert_eq!(log.sessions.len(), 1);
    assert_eq!(log.sessions[0].info.id.as_str(), "0000000b");
}

/// A session whose own record is large enough that two of them exceed the byte
/// bound: 512 entries with maximal guest names.
fn bulky(text: &str, last_ms: i64) -> SessionSnapshot {
    let mut snapshot = session(text, true);
    snapshot.info.started_ms = last_ms;
    for index in 0..crate::refusal::MAX_ENTRIES_PER_SESSION {
        let mut entry = entry(&format!("{index:08x}"), "tls-sni", last_ms);
        entry.key.destination = Destination::Host {
            protocol: "tcp".into(),
            name: "x".repeat(crate::refusal::MAX_NAME_BYTES),
            port: Some(443),
        };
        entry.name = Some(crate::refusal::GuestName {
            name: "x".repeat(crate::refusal::MAX_NAME_BYTES),
            source: "sni".into(),
            truncated: false,
        });
        snapshot.entries.push(entry);
    }
    snapshot
}

#[test]
fn an_evicted_live_session_is_restored_by_its_owner() {
    let (_root, dir) = dir();
    // Five maximal sessions: 2,560 entries against a 2,048 cap, all of them
    // live, so the ordering has to fall back to activity. Ours is the oldest,
    // which makes "restored by its owner" a real property rather than a hope.
    let ours = bulky("0000000a", NOW - 100_000);
    dir.write(&ours, NOW - 100_000).unwrap();
    for index in 0..4u8 {
        let other = bulky(&format!("0000000{index}"), NOW - 1_000 + i64::from(index));
        dir.write(&other, NOW).unwrap();
    }
    let log = dir.read().unwrap();
    assert!(
        !log.sessions
            .iter()
            .any(|s| s.info.id.as_str() == "0000000a"),
        "the older live session was evicted to make room"
    );
    // Not counted: it comes back on its owner's next write, and counting a
    // restoration as a loss made the counter climb on every single write while
    // five full live sessions shared a project.
    assert_eq!(
        log.evicted_sessions, 0,
        "a restorable eviction is not a lost record"
    );

    // Its owner's next write puts it back whole, and the list is not truncated.
    dir.write(&ours, NOW).unwrap();
    let restored = dir
        .read()
        .unwrap()
        .sessions
        .into_iter()
        .find(|s| s.info.id.as_str() == "0000000a")
        .expect("restored");
    assert_eq!(
        restored.entries.len(),
        crate::refusal::MAX_ENTRIES_PER_SESSION
    );
}

#[test]
fn serialized_size_never_exceeds_2_mib() {
    let (_root, dir) = dir();
    // The writer's own session is the worst case: 512 entries with maximum-size
    // names. It has to fit, because a session that cannot be persisted would
    // have no log at all.
    let mut own = session("00000001", true);
    for index in 0..crate::refusal::MAX_ENTRIES_PER_SESSION {
        let mut entry = entry(&format!("{index:08x}"), "tls-sni", NOW);
        entry.key.destination = Destination::Host {
            protocol: "tcp".into(),
            name: "x".repeat(crate::refusal::MAX_NAME_BYTES),
            port: Some(443),
        };
        entry.name = Some(crate::refusal::GuestName {
            name: "x".repeat(crate::refusal::MAX_NAME_BYTES),
            source: "sni".into(),
            truncated: false,
        });
        own.entries.push(entry);
    }
    dir.write(&own, NOW).unwrap();
    let bytes = std::fs::read(dir.record()).unwrap();
    assert!(bytes.len() as u64 <= MAX_LOG_BYTES, "{} bytes", bytes.len());
    // And the eviction loop holds the same bound with other sessions present.
    for index in 0..6u8 {
        let mut other = filled(session(&format!("0000001{index}"), true), 512, NOW - 100);
        other.ended_ms = Some(NOW - 50);
        dir.write(&other, NOW).unwrap();
    }
    let bytes = std::fs::read(dir.record()).unwrap();
    assert!(bytes.len() as u64 <= MAX_LOG_BYTES, "{} bytes", bytes.len());

    // #895 (ADR-0088 B4): the same bound for the two snapshots this change can
    // now write — 512 maximal marked rows, and the near-cap mixed one — and for
    // every row, count and mark they hold. Each owns a fresh store, so "alone"
    // means alone.
    let (_marked_root, marked_dir) = self::dir();
    let marked = crate::refusal::tests::maximal_marked_snapshot();
    marked_dir.write(&marked, NOW).unwrap();
    let bytes = std::fs::read(marked_dir.record()).unwrap();
    assert!(bytes.len() <= 560_462, "{} bytes", bytes.len());
    let loaded = match marked_dir.load().unwrap() {
        Loaded::Current(log) => log,
        _ => panic!("the maximal marked log must read"),
    };
    let own = loaded
        .sessions
        .iter()
        .find(|session| session.info.id == marked.info.id)
        .expect("the writer's own session");
    assert_eq!(own.entries.len(), crate::refusal::MAX_ENTRIES_PER_SESSION);
    assert_eq!(own.entries, marked.entries, "every row and mark recovered");

    // The near-cap mixed session: rows at the per-row encoded bound, one maximal
    // marked row, the clipping-boundary labels, and the two proposals the guard
    // refuses (a new row and a same-key update).
    let (_mixed_root, mixed_dir) = self::dir();
    let mixed = crate::refusal::tests::near_cap_mixed();
    // Pinned as the documented literal, not read back from the constant.
    assert_eq!(mixed.row_bound, 2_000);
    assert_eq!(
        mixed.snapshot.entries.len(),
        mixed.intended_rows,
        "every row the fixture meant to admit was admitted, at exactly the bound"
    );
    assert_eq!(mixed.admitted_row_bytes, mixed.row_bound);
    assert_eq!(
        mixed.unmarked_row_bytes,
        mixed.row_bound - crate::ignores::MAX_ENCODED_MARK_BYTES + 1
    );
    assert_eq!(
        mixed.marked_row_bytes,
        mixed.row_bound + 1,
        "the same row with a maximal mark would exceed the bound"
    );
    assert_eq!(
        mixed.lost, 2,
        "the over-limit new row and the over-limit update are both lost"
    );
    assert_eq!(
        mixed.accepted_before, mixed.accepted_after,
        "neither over-limit attempt changes an accepted row"
    );
    assert!(
        mixed.update_was_entryless,
        "a refused update publishes no row"
    );
    assert!(
        mixed.update_left_row_unchanged,
        "and leaves the row it aimed at byte for byte as it was"
    );
    assert!(mixed.widened_row_bytes > mixed.row_bound);
    assert_eq!(
        mixed.solo_lost, 1,
        "and with room the guard still refuses it"
    );
    assert_eq!(mixed.solo_entries, 0);
    mixed_dir.write(&mixed.snapshot, NOW).unwrap();
    let bytes = std::fs::read(mixed_dir.record()).unwrap();
    assert!(bytes.len() <= 1_048_398, "{} bytes", bytes.len());
    let loaded = match mixed_dir.load().unwrap() {
        Loaded::Current(log) => log,
        _ => panic!("the near-cap mixed log must read"),
    };
    let own = loaded
        .sessions
        .iter()
        .find(|session| session.info.id == mixed.snapshot.info.id)
        .expect("the writer's own session");
    assert_eq!(own.entries, mixed.snapshot.entries);
    assert_eq!(own.lost, mixed.snapshot.lost);
    assert!(
        own.entries.iter().any(|entry| entry.ignored.is_some()),
        "the maximal marked row is still marked"
    );
    // Every clipping-boundary label survives the persisted record exactly as the
    // mark clipped it: a prefix ending on byte 64, and one that lost its last
    // scalar.
    let marks: Vec<&str> = own
        .entries
        .iter()
        .filter_map(|entry| entry.ignored.as_ref().map(|mark| mark.tool.as_str()))
        .collect();
    for expected in &mixed.boundary_marks {
        assert!(
            marks.contains(&expected.as_str()),
            "the boundary label {expected:?} survived the log: {marks:?}"
        );
    }

    // The eviction loop again, with the mixed session in place: other sessions
    // evict, the writer's own never does.
    for index in 0..6u8 {
        let mut other = filled(session(&format!("0000001{index}"), true), 512, NOW - 100);
        other.ended_ms = Some(NOW - 50);
        mixed_dir.write(&other, NOW).unwrap();
    }
    let bytes = std::fs::read(mixed_dir.record()).unwrap();
    assert!(bytes.len() as u64 <= MAX_LOG_BYTES, "{} bytes", bytes.len());
}

/// A socket file for `id`, so the session that names it looks live. The prune
/// rule now drops an empty session whose socket is gone, which is the behaviour
/// the reservation's own write has to leave alone.
fn bind_socket(dir: &SessionsDir, id: &SessionId) -> std::io::Result<()> {
    std::os::unix::net::UnixListener::bind(dir.socket_path(id)).map(drop)
}

/// The three ways a candidate is refused — an ID the log already holds, a socket
/// name already on disk, and a bind that loses the race — are each *forced*
/// here. Left to `SessionId::generate`, none of them would happen often enough
/// to be evidence.
#[test]
fn sid_reservation_redraws_on_log_and_socket_collision() {
    let (_root, dir) = dir();
    // Candidates, in the order the draw returns them.
    let in_log = sid("0000000a");
    let socket_taken = sid("0000000b");
    let loses_the_race = sid("0000000c");
    let free = sid("0000000d");
    // `in_log` is in the log, and `socket_taken` has a socket file, but no log
    // entry: exactly the case the `exists` check exists for.
    dir.write(&filled(session("0000000a", true), 1, NOW), NOW)
        .unwrap();
    bind_socket(&dir, &in_log).unwrap();
    bind_socket(&dir, &socket_taken).unwrap();

    let mut script = [
        in_log.clone(),
        socket_taken.clone(),
        loses_the_race.clone(),
        free.clone(),
    ]
    .into_iter();
    let mut drawn = Vec::new();
    let mut binds = Vec::new();
    let reserved = dir
        .reserve_drawn(
            NOW,
            42,
            true,
            || {
                let id = script.next().expect("the draw ran out of candidates");
                drawn.push(id.as_str().to_owned());
                id
            },
            |id| {
                binds.push(id.as_str().to_owned());
                if *id == loses_the_race {
                    return Err(std::io::ErrorKind::AddrInUse.into());
                }
                bind_socket(&dir, id)
            },
        )
        .unwrap()
        .expect("the lock was free");

    assert_eq!(
        drawn,
        ["0000000a", "0000000b", "0000000c", "0000000d"],
        "each refused candidate costs exactly one redraw, in the order they happen"
    );
    assert_eq!(
        binds,
        ["0000000c", "0000000d"],
        "the candidate the log or the socket already names is never bound"
    );
    assert_eq!(reserved.snapshot.info.id, free);
    assert_eq!(reserved.snapshot.info.pid, 42);
    let log = dir.read().unwrap();
    let ids: Vec<&str> = log
        .sessions
        .iter()
        .map(|session| session.info.id.as_str())
        .collect();
    // The pre-written session and the reserved one; nothing was written for a
    // candidate that was refused.
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert!(ids.contains(&"0000000a"));
    assert!(ids.contains(&"0000000d"));
    assert!(
        dir.socket_path(&free).exists(),
        "the reserved socket is the one bound"
    );
}

/// A log written before the credential fields existed still loads and is still
/// written back. The fields are optional on purpose: an absent `Option` decodes as
/// `None`, and a non-optional one would fail the whole decode — a file this build
/// cannot decode is one it sets aside.
#[test]
fn an_entry_written_before_the_credential_fields_still_loads() {
    let (_root, dir) = dir();
    let older = serde_json::json!({
        "v": 1,
        "evicted_sessions": 0,
        "sessions": [{
            "info": {"id": "0a1b2c3d", "pid": 1, "started_ms": NOW - 1_000, "socket": true},
            "rev": 1, "ended_ms": null, "heartbeat_ms": null,
            "suppressed": 0, "lost": 0, "gap": false,
            "entries": [{
                "id": "46d712fd",
                "key": {"kind": "credential_refusal", "destination": {
                    "variant": "host", "protocol": "tcp",
                    "name": "api.deepseek.com", "port": 443}},
                "layer": "tenant", "last_site": "secret-violation", "last_ip": null,
                "name": null, "last_revision": 1, "count": 1,
                "first_ms": NOW - 500, "last_ms": NOW - 500
            }]
        }]
    });
    std::fs::write(dir.record(), serde_json::to_vec(&older).unwrap()).unwrap();

    let log = dir.read().unwrap();
    assert_eq!(log.damaged, None, "an older entry is not damage");
    assert_eq!(log.sessions.len(), 1);
    let entry = &log.sessions[0].entries[0];
    assert_eq!(entry.key.credential, None);
    assert_eq!(entry.last_location, None);
    assert_eq!(entry.last_reason, None);

    // The next write replaces the file rather than archiving it, and keeps the row.
    let own = filled(session("00000001", true), 1, NOW);
    let report = dir.write(&own, NOW).unwrap();
    assert_eq!(report.warning, None, "nothing to repair");
    assert!(
        !dir.path().join("refusals.json.damaged").exists(),
        "an old log is never set aside"
    );
    assert_eq!(dir.read().unwrap().sessions.len(), 2);
}

#[test]
fn a_damaged_log_is_set_aside() {
    let (_root, dir) = dir();
    std::fs::write(dir.record(), b"{not json").unwrap();
    // Reading reports the damage and leaves the file exactly where it is: a
    // reader that repaired would be a writer without the lock.
    let log = dir.read().unwrap();
    assert!(log.sessions.is_empty());
    assert_eq!(log.damaged, Some(Damage::Undecodable));
    assert_eq!(std::fs::read(dir.record()).unwrap(), b"{not json");
    assert!(
        !dir.path().join("refusals.json.damaged").exists(),
        "the read path created no `.damaged` file"
    );

    // Writing sets the damaged file aside and starts over.
    let own = filled(session("00000001", true), 1, NOW);
    let report = dir.write(&own, NOW).unwrap();
    assert!(
        report
            .warning
            .as_deref()
            .is_some_and(|warning| warning.contains("could not be used")),
        "{:?}",
        report.warning
    );
    assert!(dir.path().join("refusals.json.damaged").exists());
    assert_eq!(dir.read().unwrap().sessions.len(), 1);
}

/// The interleaving that made a read mutate the log: a damaged file exists, a
/// writer replaces it with a good one, and a reader that had already read the
/// damaged bytes renames what is *now* the writer's good file. The read path's
/// repair was a rename, so "a read leaves the record's identity alone" is
/// exactly what makes that impossible.
#[test]
fn a_reader_never_renames_the_log_out_from_under_a_writer() {
    use std::os::unix::fs::MetadataExt as _;
    let (_root, dir) = dir();
    std::fs::write(dir.record(), b"{not json").unwrap();
    let identity = |path: &Path| {
        let m = std::fs::metadata(path).unwrap();
        (m.dev(), m.ino())
    };
    let before = identity(&dir.record());
    let _ = dir.read().unwrap();
    assert_eq!(
        identity(&dir.record()),
        before,
        "a read must not replace or move the record"
    );
    assert!(!dir.path().join("refusals.json.damaged").exists());

    // The same under contention: a writer replacing a damaged file while readers
    // run cannot end with the writer's good file renamed away.
    let good = filled(session("00000002", true), 1, NOW);
    for _ in 0..20 {
        std::fs::write(dir.record(), b"{not json").unwrap();
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    for _ in 0..5 {
                        let _ = dir.read();
                    }
                })
            })
            .collect();
        dir.write(&good, NOW).unwrap();
        for reader in readers {
            reader.join().unwrap();
        }
        let log = dir.read().unwrap();
        assert_eq!(
            log.damaged, None,
            "the writer's good file was not renamed away"
        );
        assert_eq!(log.sessions.len(), 1);
        assert_eq!(log.sessions[0].info.id.as_str(), "00000002");
    }
}

/// A failure to *open* the file is not damage. EMFILE, EACCES and EIO say nothing
/// about the bytes, and setting such a file aside would destroy a good log.
#[test]
fn a_transient_read_failure_is_not_damage() {
    let (_root, dir) = dir();
    let own = filled(session("00000001", true), 1, NOW);
    dir.write(&own, NOW).unwrap();
    let bytes = std::fs::read(dir.record()).unwrap();
    std::fs::set_permissions(dir.record(), std::fs::Permissions::from_mode(0o000)).unwrap();

    let error = dir
        .read()
        .expect_err("an unreadable log is an error, not an answer");
    assert!(format!("{error:#}").contains("refusals.json"), "{error:#}");
    assert!(
        !dir.path().join("refusals.json.damaged").exists(),
        "an unreadable log is not renamed away"
    );
    std::fs::set_permissions(dir.record(), std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read(dir.record()).unwrap(), bytes);
    assert_eq!(dir.read().unwrap().sessions.len(), 1);
}

#[test]
fn a_newer_version_log_is_never_overwritten() {
    let (_root, dir) = dir();
    let newer = serde_json::json!({
        "v": 2,
        "evicted_sessions": 7,
        "sessions": [],
        "future_field": {"anything": true}
    });
    let bytes = serde_json::to_vec(&newer).unwrap();
    std::fs::write(dir.record(), &bytes).unwrap();
    // The read path must recognise it from `v` alone, before decoding the body.
    let read = dir.read().unwrap();
    assert_eq!(read.evicted_sessions, 7);
    let own = filled(session("00000001", true), 1, NOW);
    let report = dir.write(&own, NOW).unwrap();
    assert!(report.warning.is_some(), "one warning, once");
    assert_eq!(report.evicted_sessions, 7);
    assert_eq!(std::fs::read(dir.record()).unwrap(), bytes);
    assert!(
        !dir.path().join("refusals.json.damaged").exists(),
        "a newer log is never treated as damage"
    );
    assert!(
        dir.reserve(NOW, 1, true, |_| Ok::<_, std::io::Error>(()))
            .unwrap()
            .is_none(),
        "a newer log is not reserved into either"
    );
}

/// The case `v`-first decoding exists for: a newer build changes the snapshot
/// shape, so the body no longer decodes as this build's `LogFile`. Deciding from
/// the decode would call it damaged, and a damaged file is one this build
/// replaces — which is exactly what AC12 forbids for a newer version.
#[test]
fn a_newer_log_with_a_changed_shape_is_never_overwritten() {
    let (_root, dir) = dir();
    let newer = serde_json::json!({
        "v": 2,
        "evicted_sessions": 3,
        "sessions": [{"id": "0a1b2c3d", "entries": "this build cannot read it"}]
    });
    let bytes = serde_json::to_vec(&newer).unwrap();
    std::fs::write(dir.record(), &bytes).unwrap();

    let read = dir.read().unwrap();
    assert_eq!(read.damaged, None, "a newer version is not damage");
    assert_eq!(read.evicted_sessions, 3, "what still decodes is reported");
    assert!(read.sessions.is_empty(), "what does not decode is dropped");
    assert_eq!(std::fs::read(dir.record()).unwrap(), bytes);

    let own = filled(session("00000001", true), 1, NOW);
    let report = dir.write(&own, NOW).unwrap();
    assert!(report.warning.is_some(), "one warning, once");
    assert_eq!(
        std::fs::read(dir.record()).unwrap(),
        bytes,
        "never overwritten"
    );
    assert!(!dir.path().join("refusals.json.damaged").exists());
}

#[test]
fn a_loose_mode_dir_is_not_adopted() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("loose.sessions");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let error = SessionsDir::open(&path).unwrap_err().to_string();
    assert!(error.contains("not 0700"), "{error}");

    let tight = root.path().join("tight.sessions");
    std::fs::create_dir(&tight).unwrap();
    std::fs::set_permissions(&tight, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(SessionsDir::open(&tight).unwrap().is_some());

    // A symlink is not a directory agent-vm adopts, and a missing one is not
    // created by a reader.
    let link = root.path().join("link.sessions");
    std::os::unix::fs::symlink(&tight, &link).unwrap();
    assert!(
        SessionsDir::open(&link)
            .unwrap_err()
            .to_string()
            .contains("not a directory")
    );
    assert!(
        SessionsDir::open(&root.path().join("absent.sessions"))
            .unwrap()
            .is_none()
    );
    assert!(!root.path().join("absent.sessions").exists());
}

#[test]
fn prune_drops_history_and_keeps_the_writer() {
    let (_root, dir) = dir();
    let mut stale = filled(session("00000001", true), 1, NOW - RETENTION_MS - 1);
    // `activity_ms` is a maximum, so every cell has to be old for the session to
    // be idle.
    stale.info.started_ms = NOW - RETENTION_MS - 1;
    stale.entries[0].first_ms = NOW - RETENTION_MS - 1;
    stale.heartbeat_ms = Some(NOW - RETENTION_MS - 1);
    let own = filled(session("00000002", true), 1, NOW);
    // Written through `write` so prune runs with the writer's own record present.
    dir.write(&stale, NOW - RETENTION_MS - 1).unwrap();
    dir.write(&own, NOW).unwrap();
    let log = dir.read().unwrap();
    assert!(
        log.sessions
            .iter()
            .all(|s| s.info.id.as_str() != "00000001"),
        "an idle session past retention is pruned"
    );
    assert!(
        log.sessions
            .iter()
            .any(|s| s.info.id.as_str() == "00000002")
    );

    // An ended session with no entries is not worth a reader's attention.
    let mut quiet = session("00000003", true);
    quiet.ended_ms = Some(NOW);
    dir.write(&quiet, NOW).unwrap();
    // Pruning is the *next* writer's work: a session never prunes itself.
    dir.write(&own, NOW).unwrap();
    assert!(
        dir.read()
            .unwrap()
            .sessions
            .iter()
            .all(|s| s.info.id.as_str() != "00000003")
    );

    // An empty session that claims a socket whose file is gone is a pre-create
    // failure or a killed empty session: nothing to act on, and 30 days of the
    // 2 MiB bound. One whose socket is still there may still be reachable.
    std::os::unix::net::UnixListener::bind(dir.socket_path(&sid("00000005"))).unwrap();
    dir.write(&session("00000005", true), NOW).unwrap();
    dir.write(&session("00000004", true), NOW).unwrap();
    // A session that has reserved its ID and bound the hidden name but not yet
    // renamed it into place is not an empty session without a socket.
    std::os::unix::net::UnixListener::bind(dir.path().join("00000006.sock.tmp")).unwrap();
    dir.write(&session("00000006", true), NOW).unwrap();
    dir.write(&own, NOW).unwrap();
    let log = dir.read().unwrap();
    let ids: Vec<&str> = log
        .sessions
        .iter()
        .map(|session| session.info.id.as_str())
        .collect();
    assert!(!ids.contains(&"00000004"), "no socket, no entries: {ids:?}");
    assert!(ids.contains(&"00000005"), "its socket is live: {ids:?}");
    assert!(
        ids.contains(&"00000006"),
        "a socket bound but not yet renamed is not gone: {ids:?}"
    );
}

/// T-mark-4 (ADR-0088 B4): a log holding marks this build does not recognise is
/// still a `Current` log. Nothing is set aside, because a display record must not
/// be damaged by a field it can ignore.
#[test]
fn a_log_with_malformed_ignore_marks_is_not_set_aside() {
    let (_root, dir) = dir();
    let mut target = session("00000100", true);
    target.entries = vec![entry("0000000a", "dns-query", NOW)];
    let text = String::from_utf8(serde_json::to_vec(&target).unwrap()).unwrap();
    let marks = [
        "5",
        "\"x\"",
        "{}",
        "{\"tool\":\"\",\"count\":1}",
        "{\"tool\":\"has space\",\"count\":1}",
        "{\"tool\":\"has\\u001b[31m\",\"count\":1}",
        "{\"tool\":\"agy\",\"count\":1,\"extra\":2}",
        // Valid JSON nested past serde_json's recursion limit: a value the log
        // must *skip*, not buffer (ADR-0088 B4).
        &format!(
            "{{\"nested\":{}1{}}}",
            "{\"nested\":".repeat(200),
            "}".repeat(200)
        ),
        // Valid JSON numbers outside the float range: the direct parser rejects
        // them if anything *reads* them, so they are only ever skipped (B4).
        "1e500",
        "{\"tool\":1e500,\"count\":1}",
        "{\"tool\":\"agy\",\"count\":1e500}",
        // A repeated key is not the one shape this build writes.
        "{\"tool\":\"agy\",\"tool\":\"other\",\"count\":1}",
        "{\"tool\":\"agy\",\"count\":1,\"count\":2}",
        // A positional array is not an object: a derived struct would read it as
        // the fields in order, which is not the shape the log stores.
        "[\"agy\",1]",
        "[]",
    ];
    // One row per malformed mark, distinct IDs, and one row with the mark this
    // build *does* write — all in the same fixture, so the reader has to keep the
    // good one and give up only the bad ones.
    let mut document = String::from("{\"v\":1,\"evicted_sessions\":0,\"sessions\":[");
    for (index, mark) in marks.iter().enumerate() {
        // One session per mark, each with its own ID, so every mark decodes alone.
        let shaped = text
            .replacen(
                "\"count\":1",
                &format!("\"ignored\":{mark},\"count\":{}", index + 10),
                1,
            )
            .replacen(
                "\"id\":\"0000000a\"",
                &format!("\"id\":\"0000000{index}\""),
                1,
            )
            .replacen(
                "\"id\":\"00000100\"",
                &format!("\"id\":\"000001{index:02x}\""),
                1,
            );
        if index > 0 {
            document.push(',');
        }
        document.push_str(&shaped);
    }
    // The valid mark, in the same file.
    let mut control = session("00000200", true);
    control.entries = vec![entry("0000000f", "dns-query", NOW)];
    control.entries[0].count = 7;
    control.entries[0].ignored = Some(crate::ignores::Ignored {
        tool: "agy".into(),
        count: 3,
    });
    document.push(',');
    document.push_str(&String::from_utf8(serde_json::to_vec(&control).unwrap()).unwrap());
    // An unrelated session whose counters and rows must survive the writer.
    let mut other = session("00000201", true);
    other.entries = vec![
        entry("0000000c", "tcp-syn", NOW - 100),
        entry("0000000d", "dns-query", NOW - 200),
    ];
    other.entries[0].count = 11;
    other.suppressed = 4;
    other.lost = 2;
    document.push(',');
    document.push_str(&String::from_utf8(serde_json::to_vec(&other).unwrap()).unwrap());
    document.push_str("]}");
    std::fs::write(dir.record(), document.as_bytes()).unwrap();

    let log = match dir.load().unwrap() {
        Loaded::Current(log) => log,
        _ => panic!("a malformed mark must not damage the log"),
    };
    // One session per marked row (plus the valid one), so each mark is decoded on
    // its own.
    assert_eq!(log.sessions.len(), marks.len() + 2);
    fn session_of<'a>(log: &'a Log, id: &str) -> &'a SessionSnapshot {
        log.sessions
            .iter()
            .find(|session| session.info.id.as_str() == id)
            .unwrap_or_else(|| panic!("session {id} missing"))
    }
    for (index, entry) in log
        .sessions
        .iter()
        .filter(|session| session.info.id.as_str() != "00000201")
        .flat_map(|session| session.entries.iter())
        .filter(|entry| entry.id != "0000000f")
        .enumerate()
    {
        assert_eq!(entry.ignored, None);
        // Every other field of the row survives: the mark is the only thing the
        // decode gave up (§2.4's additive contract), including its count.
        assert_eq!(entry.id, format!("0000000{index}"));
        assert_eq!(entry.count, index as u64 + 10);
        assert_eq!(entry.last_site, "dns-query");
        assert_eq!(entry.key.kind, Kind::NetworkDenial);
    }
    let control = &session_of(&log, "00000200").entries[0];
    assert_eq!(
        control.ignored,
        Some(crate::ignores::Ignored {
            tool: "agy".into(),
            count: 3
        }),
        "a valid mark in the same file still decodes"
    );
    assert_eq!(control.count, 7);
    // The unrelated session's rows and counters survive the read.
    let untouched = session_of(&log, "00000201");
    assert_eq!(untouched.entries.len(), 2);
    assert_eq!(untouched.entries[0].count, 11);
    assert_eq!(untouched.suppressed, 4);
    assert_eq!(untouched.lost, 2);
    assert!(!dir.path().join("refusals.json.damaged").exists());

    // The writer, over **that same file**: no repair notice, and nothing the file
    // already held is lost.
    let mut own = session("00000202", true);
    own.entries = vec![entry("0000000e", "tls-sni", NOW)];
    let report = dir.write(&own, NOW).unwrap();
    assert_eq!(
        report.warning, None,
        "a log with unsupported marks needs no repair"
    );
    let log = match dir.load().unwrap() {
        Loaded::Current(log) => log,
        _ => panic!("the log a writer just wrote must read"),
    };
    assert_eq!(log.sessions.len(), marks.len() + 3);
    assert_eq!(session_of(&log, "00000201").entries, untouched.entries);
    assert_eq!(session_of(&log, "00000201").suppressed, 4);
    assert_eq!(session_of(&log, "00000201").lost, 2);
    // Every unsupported shape is *still* unmarked after the rewrite, and its row
    // still carries its own count: the mark was the only thing lost.
    let rewritten: Vec<&RefusalEntry> = log
        .sessions
        .iter()
        .filter(|session| session.info.id.as_str().starts_with("000001"))
        .flat_map(|session| session.entries.iter())
        .collect();
    assert_eq!(rewritten.len(), marks.len());
    for (index, entry) in rewritten.iter().enumerate() {
        assert_eq!(entry.ignored, None, "mark {index} stayed absent");
        assert_eq!(entry.count, index as u64 + 10, "row {index} kept its count");
    }
    let control = &session_of(&log, "00000200").entries[0];
    assert_eq!(
        control.ignored.as_ref().map(|mark| mark.tool.as_str()),
        Some("agy")
    );
    assert_eq!(control.count, 7);
    for entry in session_of(&log, "00000202").entries.iter() {
        assert_eq!(entry.id, "0000000e");
    }
}

/// T-mark-4's other half (ADR-0088 B4's accepted limitation): an *older* build
/// rewrites the record without the field. Every row and count survives; only the
/// marks are lost.
#[test]
fn an_older_writer_drops_ignore_marks_and_keeps_rows() {
    /// The pre-change log shape, restated locally.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct OldEntry {
        id: String,
        key: EntryKey,
        layer: String,
        last_site: String,
        last_ip: Option<std::net::IpAddr>,
        name: Option<crate::refusal::GuestName>,
        last_location: Option<String>,
        last_reason: Option<String>,
        last_revision: u64,
        count: u64,
        first_ms: i64,
        last_ms: i64,
    }
    #[derive(serde::Serialize, serde::Deserialize)]
    struct OldSnapshot {
        info: crate::refusal::SessionInfo,
        rev: u64,
        ended_ms: Option<i64>,
        heartbeat_ms: Option<i64>,
        suppressed: u64,
        lost: u64,
        gap: bool,
        entries: Vec<OldEntry>,
    }
    #[derive(serde::Serialize, serde::Deserialize)]
    struct OldLogFile {
        v: u32,
        evicted_sessions: u64,
        sessions: Vec<OldSnapshot>,
    }

    let (_root, dir) = dir();
    let mut snapshot = session("00000001", true);
    snapshot.entries = vec![
        entry("0000000a", "dns-query", NOW),
        entry("0000000b", "tls-sni", NOW),
    ];
    for (index, entry) in snapshot.entries.iter_mut().enumerate() {
        entry.count = index as u64 + 3;
        entry.ignored = Some(crate::ignores::Ignored {
            tool: "agy".into(),
            count: entry.count,
        });
    }
    dir.write(&snapshot, NOW).unwrap();

    // The older build's read-modify-write: decode with the old shape, re-encode.
    let bytes = std::fs::read(dir.record()).unwrap();
    let old: OldLogFile = serde_json::from_slice(&bytes).unwrap();
    std::fs::write(dir.record(), serde_json::to_vec(&old).unwrap()).unwrap();

    let log = match dir.load().unwrap() {
        Loaded::Current(log) => log,
        _ => panic!("an older writer's record must still read"),
    };
    assert_eq!(log.sessions.len(), 1);
    let reloaded = &log.sessions[0];
    assert_eq!(reloaded.entries.len(), snapshot.entries.len());
    for (before, after) in snapshot.entries.iter().zip(&reloaded.entries) {
        assert_eq!(after.id, before.id);
        assert_eq!(after.count, before.count);
        assert_eq!(after.key, before.key);
        assert_eq!(
            after.ignored, None,
            "the marks are what the limitation costs"
        );
    }
}

/// #904 R3: the legacy read keeps treating a post-stat disappearance as an empty,
/// undamaged log, exactly as it always did.
///
/// This is the oracle the new strict read must *not* change: `access ignores`
/// distinguishes the same race ([`SessionsDir::read_for_ignores`]), and every
/// existing command keeps this answer.
#[test]
fn legacy_read_keeps_post_stat_absence_empty() {
    let (_root, dir) = dir();
    let own = filled(session("00000001", true), 1, NOW);
    dir.write(&own, NOW).unwrap();
    // The stat classified a regular file; the open finds it gone.
    let hooked = SessionsDir::open(dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_open_for_test(remove_record);
    let log = hooked.read().expect("a post-stat absence is not an error");
    assert!(log.sessions.is_empty());
    assert!(log.damaged.is_none(), "absence is not damage");
    assert_eq!(log.evicted_sessions, 0);
    assert!(!hooked.record().exists(), "the fixture proved the race");

    // The same race, seen strictly: it is a disappearance, not initial absence.
    let (strict_root, strict_dir) = self::dir();
    let _ = strict_root;
    let own = filled(session("00000002", true), 1, NOW);
    strict_dir.write(&own, NOW).unwrap();
    let hooked = SessionsDir::open(strict_dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_open_for_test(remove_record);
    match hooked.read_for_ignores().expect("a read, not an error") {
        ObservedLog::Vanished => {}
        ObservedLog::MissingAtStat => panic!("the stat saw a file"),
        ObservedLog::Present(_) => panic!("the open found nothing"),
    }

    // A record that was never there is `MissingAtStat`, and stays absent for both.
    let (absent_root, absent) = self::dir();
    let _ = absent_root;
    assert!(matches!(
        absent.read_for_ignores().unwrap(),
        ObservedLog::MissingAtStat
    ));
    assert!(absent.read().unwrap().sessions.is_empty());
}

fn remove_record(path: &Path) {
    let _ = std::fs::remove_file(path);
}
